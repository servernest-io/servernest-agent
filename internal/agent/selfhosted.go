// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"servernest.io/agent/internal/helper"
	"servernest.io/agent/internal/localhttp"
)

// Self-hosted apps on this machine (#198): n8n, Nextcloud, Uptime Kuma and Qdrant, found and read over
// localhost HTTP like the AI model servers (#167), plus pgvector tables that the helper reads.
//
// Cheap and careful:
//   - Only ports where something listens are asked (finder.go), and only every 10 minutes.
//   - A port is trusted only when the answer proves what it is: n8n's own page config, Nextcloud's status.php
//     with its "extendedSupport" field (ownCloud has none), Uptime Kuma's entry-page answer, Qdrant's title.
//   - GET only, no credentials, 2 s per request, size limits. Nothing is sent on servers without one.
//   - All of it together takes at most selfHostedBudget per sample and stops when the agent stops. An app not
//     reached in time keeps its last result, so a slow app never holds up the agent's other work.
//   - Ports 80 and 8080 are not asked when ServerNest runs websites with this server's Nginx or Apache: the
//     port is then ServerNest's own web server, and asking it for status.php could run a customer's script.
//   - Only health and counts are read; never workflows, files, monitors' names or collection contents.
//     The checks that need a customer's API key run in the helper (helper/selfhosted.go), never here.

// vectorCollection is a Qdrant collection or a pgvector table.
type vectorCollection struct {
	Name   string `json:"name"`
	Points *int64 `json:"points,omitempty"`  // Qdrant: points; pgvector: rows (estimate)
	SizeMB *int64 `json:"size_mb,omitempty"` // pgvector only
	Status string `json:"status,omitempty"`  // Qdrant: green, yellow, grey or red
}

// selfHostedApp is one app as sent to the dashboard.
type selfHostedApp struct {
	Kind         string             `json:"kind"` // n8n, nextcloud, uptimekuma, qdrant, pgvector
	Port         int                `json:"port"`
	Name         string             `json:"name,omitempty"` // pgvector: the database
	Up           bool               `json:"up"`
	Version      string             `json:"version,omitempty"`
	Ready        *bool              `json:"ready,omitempty"`         // n8n: database connected; Qdrant: all shards ready
	Maintenance  *bool              `json:"maintenance,omitempty"`   // Nextcloud
	NeedsUpgrade *bool              `json:"needs_upgrade,omitempty"` // Nextcloud: needsDbUpgrade
	Locked       bool               `json:"locked,omitempty"`        // Qdrant with an API key: only health is known
	Collections  []vectorCollection `json:"collections,omitempty"`
	Count        *int               `json:"collection_count,omitempty"` // all collections, also those not listed
	SearchMS     *float64           `json:"search_ms,omitempty"`        // Qdrant: average search time over the last minute
	// From the helper, only when the customer gave an API key or a status page.
	Checked        bool   `json:"checked,omitempty"`
	FailedLastHour *int   `json:"failed_last_hour,omitempty"`
	FailedMore     bool   `json:"failed_more,omitempty"`
	MonitorsDown   *int   `json:"monitors_down,omitempty"`
	MonitorsTotal  *int   `json:"monitors_total,omitempty"`
	CheckError     string `json:"check_error,omitempty"`
}

var selfHostedPorts = map[int][]string{5678: {"n8n"}, 80: {"nextcloud"}, 8080: {"nextcloud"}, 3001: {"uptimekuma"}, 6333: {"qdrant"}}

const (
	maxCollections = 20 // asked one by one, so a few only; the total count is still sent
	shBodyMax      = 1 << 20
)

// selfHostedBudget is the most one sample of all self-hosted apps may take. A var for tests.
var selfHostedBudget = 5 * time.Second

// webPorts are the ports where Nextcloud is looked for that are also the web server's own ports.
var webPorts = map[int]bool{80: true, 8080: true}

// managedSites are the site files ServerNest writes for its apps (helper/apps.go, helper/webstack.go).
var managedSites = []string{"/etc/nginx/sites-enabled/servernest-*.conf", "/etc/apache2/sites-enabled/servernest-*.conf"}

// serverNestWeb is true when ServerNest runs websites with this server's Nginx or Apache.
func serverNestWeb() bool {
	for _, g := range managedSites {
		if m, _ := filepath.Glob(g); len(m) > 0 {
			return true
		}
	}
	return false
}

type searchTotals struct {
	count, micros float64
	at            time.Time
}

type selfHostedReader struct {
	now        func() time.Time
	get        func(ctx context.Context, url string, limit int64) (int, []byte, error)
	find       *portFinder
	search     map[int]searchTotals  // Qdrant search counters at the previous sample
	last       map[int]selfHostedApp // each app's last result, repeated when time runs out
	webManaged func() bool           // ServerNest runs websites with this server's web server
}

func newSelfHostedReader() *selfHostedReader {
	r := &selfHostedReader{now: time.Now, search: map[int]searchTotals{}, last: map[int]selfHostedApp{}, webManaged: serverNestWeb,
		get: func(ctx context.Context, u string, limit int64) (int, []byte, error) {
			return localhttp.Get(ctx, u, limit, nil)
		}}
	r.find = newPortFinder(selfHostedPorts, r.identify)
	return r
}

// read returns the self-hosted apps on this machine plus the helper's pgvector tables, or nil when there are
// none (nothing is sent then). It takes at most selfHostedBudget and stops early when ctx ends.
func (r *selfHostedReader) read(ctx context.Context, h *helper.SelfHostedReport) []selfHostedApp {
	if r == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, selfHostedBudget)
	defer cancel()
	now := r.now()
	if r.webManaged != nil && r.webManaged() {
		// ServerNest's own web server has these ports: stop asking them.
		for p := range webPorts {
			delete(r.find.known, p)
			delete(r.last, p)
		}
	}
	r.find.look(ctx, now)
	var out []selfHostedApp
	for _, p := range r.find.list() {
		s := r.find.known[p]
		var a selfHostedApp
		if ctx.Err() == nil {
			a = r.sample(ctx, p, s, now)
		}
		if ctx.Err() != nil && !a.Up {
			// Out of time before this app answered: repeat its last result rather than call it stopped.
			prev, ok := r.last[p]
			if !ok {
				continue
			}
			mergeCheck(&prev, h)
			out = append(out, prev)
			continue
		}
		if !r.find.answered(p, a.Up, now) {
			delete(r.last, p)
			continue
		}
		if a.Version == "" {
			a.Version = s.version
		}
		r.last[p] = a
		mergeCheck(&a, h)
		out = append(out, a)
	}
	if h != nil {
		for i, v := range h.PGVector {
			if i >= 16 {
				break
			}
			a := selfHostedApp{Kind: "pgvector", Port: 5432, Name: clipText(v.Database, 64), Up: true, Version: clipText(v.Version, 16)}
			for j, t := range v.Tables {
				if j >= maxCollections {
					break
				}
				rows, size := t.Rows, t.SizeMB
				a.Collections = append(a.Collections, vectorCollection{Name: clipText(t.Name, 128), Points: &rows, SizeMB: &size})
			}
			n := len(v.Tables)
			a.Count = &n
			out = append(out, a)
		}
	}
	return out
}

// mergeCheck adds the helper's key check for this app, if the customer set one up.
func mergeCheck(a *selfHostedApp, h *helper.SelfHostedReport) {
	if h == nil {
		return
	}
	for _, c := range h.Checks {
		if c.Kind != a.Kind || c.Port != a.Port {
			continue
		}
		a.Checked, a.CheckError = true, c.Error
		a.FailedLastHour, a.FailedMore = c.FailedLastHour, c.FailedMore
		a.MonitorsDown, a.MonitorsTotal = c.MonitorsDown, c.MonitorsTotal
		if c.Version != "" {
			a.Version = clipText(c.Version, 32)
		}
		return
	}
}

var (
	n8nMarker   = []byte(`name="n8n:config:rest-endpoint"`)
	n8nSentryRe = regexp.MustCompile(`name="n8n:config:sentry" content="([A-Za-z0-9+/=]{1,1000})"`)
	n8nVerRe    = regexp.MustCompile(`"release":"n8n@([0-9][0-9A-Za-z.+-]{0,31})"`)
)

// identify asks a listening port what it is, and only believes an answer that only that app gives.
func (r *selfHostedReader) identify(ctx context.Context, kind, base string) (string, bool) {
	ctx, cancel := context.WithTimeout(ctx, 2*localhttp.Timeout)
	defer cancel()
	switch kind {
	case "n8n":
		// /healthz says {"status":"ok"} like many apps; the editor page's config tags are n8n's own.
		code, b, err := r.get(ctx, base+"/", 256<<10)
		if err != nil || code != 200 || !isN8nPage(b) {
			return "", false
		}
		return n8nVersion(b), true
	case "nextcloud":
		if u, err := url.Parse(base); err != nil || (webPorts[portOf(u)] && r.webManaged != nil && r.webManaged()) {
			return "", false // ServerNest's own web server: never run a customer's status.php
		}
		code, b, err := r.get(ctx, base+"/status.php", 4096)
		if err != nil || code != 200 {
			return "", false
		}
		st, ok := parseNextcloudStatus(b)
		return st.VersionString, ok
	case "uptimekuma":
		code, b, err := r.get(ctx, base+"/api/entry-page", 4096)
		return "", err == nil && code == 200 && isKumaEntryPage(b)
	case "qdrant":
		code, b, err := r.get(ctx, base+"/", 4096)
		if err != nil || code != 200 {
			return "", false
		}
		return parseQdrantRoot(b)
	}
	return "", false
}

func isN8nPage(b []byte) bool { return strings.Contains(string(b), string(n8nMarker)) }

// n8nVersion reads the release from the editor page's Sentry config (base64 JSON), e.g. "n8n@1.123.5".
func n8nVersion(b []byte) string {
	m := n8nSentryRe.FindSubmatch(b)
	if m == nil {
		return ""
	}
	dec, err := base64.StdEncoding.DecodeString(string(m[1]))
	if err != nil {
		return ""
	}
	if v := n8nVerRe.FindSubmatch(dec); v != nil {
		return string(v[1])
	}
	return ""
}

type nextcloudStatus struct {
	Installed       *bool   `json:"installed"`
	Maintenance     *bool   `json:"maintenance"`
	NeedsDbUpgrade  *bool   `json:"needsDbUpgrade"`
	Version         *string `json:"version"`
	VersionString   string  `json:"versionstring"`
	ProductName     *string `json:"productname"`
	ExtendedSupport *bool   `json:"extendedSupport"`
}

// parseNextcloudStatus accepts only Nextcloud's status.php: all fields present. ownCloud's has the same
// fields except extendedSupport, and its productname is "ownCloud".
func parseNextcloudStatus(b []byte) (nextcloudStatus, bool) {
	var st nextcloudStatus
	if json.Unmarshal(b, &st) != nil || st.Installed == nil || st.Maintenance == nil || st.NeedsDbUpgrade == nil ||
		st.Version == nil || st.ProductName == nil || st.ExtendedSupport == nil || strings.EqualFold(*st.ProductName, "ownCloud") {
		return nextcloudStatus{}, false
	}
	st.VersionString = clipText(st.VersionString, 32)
	return st, true
}

func isKumaEntryPage(b []byte) bool {
	var v map[string]json.RawMessage
	if json.Unmarshal(b, &v) != nil || len(v) != 2 {
		return false
	}
	_, hasEntry := v["entryPage"]
	return string(v["type"]) == `"entryPage"` && hasEntry
}

func parseQdrantRoot(b []byte) (string, bool) {
	var v struct {
		Title   string `json:"title"`
		Version string `json:"version"`
	}
	if json.Unmarshal(b, &v) != nil || v.Title != "qdrant - vector search engine" {
		return "", false
	}
	return clipText(v.Version, 32), true
}

func portOf(u *url.URL) int {
	p, _ := strconv.Atoi(u.Port())
	return p
}

func (r *selfHostedReader) sample(ctx context.Context, p int, s *foundService, now time.Time) selfHostedApp {
	a := selfHostedApp{Kind: s.kind, Port: p}
	base := "http://" + s.host + ":" + strconv.Itoa(p)
	switch s.kind {
	case "n8n":
		code, b, err := r.get(ctx, base+"/healthz", 4096)
		a.Up = err == nil && code == 200 && strings.Contains(string(b), `"ok"`)
		if a.Up {
			// Readiness: n8n answers 503 when it can't reach its database.
			if code, _, err := r.get(ctx, base+"/healthz/readiness", 4096); err == nil && (code == 200 || code == 503) {
				ready := code == 200
				a.Ready = &ready
			}
		}
	case "nextcloud":
		code, b, err := r.get(ctx, base+"/status.php", 4096)
		if err != nil || code != 200 {
			return a
		}
		if st, ok := parseNextcloudStatus(b); ok {
			a.Up, a.Version, a.Maintenance, a.NeedsUpgrade = true, st.VersionString, st.Maintenance, st.NeedsDbUpgrade
		}
	case "uptimekuma":
		code, b, err := r.get(ctx, base+"/api/entry-page", 4096)
		a.Up = err == nil && code == 200 && isKumaEntryPage(b)
	case "qdrant":
		r.qdrant(ctx, base, p, now, &a)
	}
	return a
}

func (r *selfHostedReader) qdrant(ctx context.Context, base string, p int, now time.Time, a *selfHostedApp) {
	code, b, err := r.get(ctx, base+"/", 4096)
	if err != nil || code != 200 {
		return
	}
	v, ok := parseQdrantRoot(b)
	if !ok {
		return
	}
	a.Up, a.Version = true, v
	if code, _, err := r.get(ctx, base+"/readyz", 4096); err == nil {
		ready := code == 200
		a.Ready = &ready
	}
	code, b, err = r.get(ctx, base+"/collections", shBodyMax)
	if err == nil && (code == 401 || code == 403) {
		a.Locked = true // started with an API key: only health is open
		return
	}
	if err != nil || code != 200 {
		return
	}
	names, ok := parseQdrantCollections(b)
	if !ok {
		return
	}
	n := len(names)
	a.Count = &n
	for i, name := range names {
		if i >= maxCollections {
			break
		}
		c := vectorCollection{Name: clipText(name, 128)}
		if code, b, err := r.get(ctx, base+"/collections/"+url.PathEscape(name), shBodyMax); err == nil && code == 200 {
			c.Points, c.Status = parseQdrantCollection(b)
		}
		a.Collections = append(a.Collections, c)
	}
	if code, b, err := r.get(ctx, base+"/telemetry", shBodyMax); err == nil && code == 200 {
		if count, micros, ok := parseQdrantSearch(b); ok {
			prev, had := r.search[p]
			r.search[p] = searchTotals{count: count, micros: micros, at: now}
			if had && count > prev.count && micros >= prev.micros {
				ms := float64(int64((micros-prev.micros)/(count-prev.count)/100+0.5)) / 10
				a.SearchMS = &ms
			}
		}
	}
}

func parseQdrantCollections(b []byte) ([]string, bool) {
	var v struct {
		Result *struct {
			Collections []struct {
				Name string `json:"name"`
			} `json:"collections"`
		} `json:"result"`
	}
	if json.Unmarshal(b, &v) != nil || v.Result == nil {
		return nil, false
	}
	names := make([]string, 0, len(v.Result.Collections))
	for _, c := range v.Result.Collections {
		if c.Name != "" {
			names = append(names, c.Name)
		}
	}
	return names, true
}

var qdrantStatus = map[string]bool{"green": true, "yellow": true, "grey": true, "red": true}

func parseQdrantCollection(b []byte) (*int64, string) {
	var v struct {
		Result struct {
			Status      string `json:"status"`
			PointsCount *int64 `json:"points_count"`
		} `json:"result"`
	}
	if json.Unmarshal(b, &v) != nil {
		return nil, ""
	}
	st := v.Result.Status
	if !qdrantStatus[st] {
		st = ""
	}
	if v.Result.PointsCount != nil && *v.Result.PointsCount < 0 {
		return nil, st
	}
	return v.Result.PointsCount, st
}

// parseQdrantSearch adds up the search and query endpoints in Qdrant's telemetry: how many answered and
// their total time (count × average). Qdrant keeps these since it started, so a rate needs two samples.
func parseQdrantSearch(b []byte) (count, micros float64, ok bool) {
	var v struct {
		Result struct {
			Requests struct {
				REST struct {
					Responses map[string]map[string]struct {
						Count float64 `json:"count"`
						Avg   float64 `json:"avg_duration_micros"`
					} `json:"responses"`
				} `json:"rest"`
			} `json:"requests"`
		} `json:"result"`
	}
	if json.Unmarshal(b, &v) != nil || v.Result.Requests.REST.Responses == nil {
		return 0, 0, false
	}
	for endpoint, byCode := range v.Result.Requests.REST.Responses {
		if !strings.HasPrefix(endpoint, "POST /collections/{name}/points/search") && !strings.HasPrefix(endpoint, "POST /collections/{name}/points/query") {
			continue
		}
		for code, s := range byCode {
			if code != "200" || s.Count < 0 || s.Avg < 0 {
				continue
			}
			count += s.Count
			micros += s.Count * s.Avg
		}
	}
	return count, micros, true
}

// clipText cuts s to n bytes on a character boundary and drops control characters.
func clipText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
