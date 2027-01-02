// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"
	"servernest.io/agent/internal/localhttp"
	"servernest.io/agent/internal/ops"
)

// Self-hosted apps (#198): the agent finds n8n, Nextcloud, Uptime Kuma and Qdrant on localhost by itself and
// reads their health without any credentials. Two checks need more, and those run here, in the helper:
//
//   - n8n failed workflows and Uptime Kuma monitors that are down need an API key (or, for Uptime Kuma, the
//     name of a public status page). The customer gives the key in the dashboard; it arrives sealed to this
//     server's key, is opened here and kept in a root-only file (0600 in a 0700 folder). It never goes to the
//     agent, never into a log or a result, and is only ever sent to that app on 127.0.0.1 or [::1]. When the
//     key is saved we note which user runs the program on that port; the key is sent only while the
//     program listening there still runs as that user (or as root, like Docker's port forwarder). So if
//     the app stops and someone else takes its port, they never get the key.
//   - pgvector: tables with vector columns in the ServerNest PostgreSQL, which only root can read. One fixed
//     read-only query per database every 10 minutes; no new database login.
//
// The results go into the stats file the agent already reads.

// SelfHostedReport is what the helper adds to the stats file.
type SelfHostedReport struct {
	Checks   []AppCheck `json:"checks,omitempty"`
	PGVector []PGVector `json:"pgvector,omitempty"`
}

// AppCheck is the result of the key or status page check for one app.
type AppCheck struct {
	Kind           string `json:"kind"` // n8n, uptimekuma
	Port           int    `json:"port"`
	FailedLastHour *int   `json:"failed_last_hour,omitempty"` // n8n
	FailedMore     bool   `json:"failed_more,omitempty"`      // there were more than we counted
	MonitorsDown   *int   `json:"monitors_down,omitempty"`    // Uptime Kuma
	MonitorsTotal  *int   `json:"monitors_total,omitempty"`
	Version        string `json:"version,omitempty"`
	// Error is one of: key_rejected, no_answer, not_found (the status page), listener_changed (another
	// program now uses the port, so the key was not sent). Empty when the check worked.
	Error string `json:"error,omitempty"`
}

// PGVector is one database in the ServerNest PostgreSQL with the vector extension.
type PGVector struct {
	Database string          `json:"database"`
	Version  string          `json:"version"`
	Tables   []PGVectorTable `json:"tables"`
}

// PGVectorTable is a table with at least one vector column.
type PGVectorTable struct {
	Name   string `json:"name"`
	SizeMB int64  `json:"size_mb"`
	Rows   int64  `json:"rows"` // PostgreSQL's estimate
}

// selfHostedSetting is what the customer gave for one app.
type selfHostedSetting struct {
	Kind       string `json:"kind"`
	Port       int    `json:"port"`
	Key        string `json:"key,omitempty"`
	StatusPage string `json:"status_page,omitempty"`
	// UID is the user that ran the program on this port when the key was saved. The key is sent only while
	// every program listening on the port runs as this user or as root.
	UID *int `json:"uid,omitempty"`
}

var (
	selfHostedKinds = map[string]bool{"n8n": true, "uptimekuma": true}
	// An API key: printable ASCII without spaces. n8n keys are JWTs of about 200 characters.
	selfHostedKeyRe  = regexp.MustCompile(`^[\x21-\x7e]{8,512}$`)
	statusPageSlugRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)
	pgVectorVerRe    = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,4}){0,3}$`)
)

const (
	selfHostedEvery  = 5 * time.Minute // the key checks; an hour of failed workflows doesn't need more
	maxSelfHosted    = 16              // settings per server
	maxPGVectorDBs   = 50
	maxPGVectorTabs  = 50
	n8nExecutionsMax = 250 // the most n8n's API gives in one page
)

// selfHostedChecksMax is the most all key checks together may take, so one slow app can't hold up the stats
// file (the agent ignores it after 3 minutes). A var for tests.
var selfHostedChecksMax = 20 * time.Second

func (e *AppEnv) selfHostedDir() string { return filepath.Join(e.StateDir, "selfhosted") }

func (e *AppEnv) selfHostedFile(kind string, port int) string {
	return filepath.Join(e.selfHostedDir(), fmt.Sprintf("%s-%d.json", kind, port))
}

// SelfHostedActions returns the handlers that keep the keys for self-hosted app checks.
func SelfHostedActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"selfhosted.key":    e.selfHostedKey,
		"selfhosted.set":    e.selfHostedSet,
		"selfhosted.remove": e.selfHostedRemove,
	}
}

func validSelfHosted(kind string, port int) error {
	if !selfHostedKinds[kind] || port < 1 || port > 65535 {
		return errors.New("unknown app")
	}
	return nil
}

// selfhosted.key returns the public key the API seals an app's API key to.
func (e *AppEnv) selfHostedKey(_ context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Kind string `json:"kind"`
		Port int    `json:"port"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if err := validSelfHosted(p.Kind, p.Port); err != nil {
		return nil, err
	}
	pub, _, err := e.boxKey()
	if err != nil {
		return nil, err
	}
	return map[string]any{"public_key": base64.StdEncoding.EncodeToString(pub[:])}, nil
}

// selfhosted.set saves the key (sealed) and/or the status page name for one app. Remove clears both.
func (e *AppEnv) selfHostedSet(_ context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Kind       string `json:"kind"`
		Port       int    `json:"port"`
		Sealed     string `json:"sealed_secret"`
		StatusPage string `json:"status_page"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if err := validSelfHosted(p.Kind, p.Port); err != nil {
		return nil, err
	}
	if p.StatusPage != "" && (p.Kind != "uptimekuma" || !statusPageSlugRe.MatchString(p.StatusPage)) {
		return nil, errors.New("the status page name is not valid")
	}
	if p.Sealed == "" && p.StatusPage == "" {
		return nil, errors.New("give an API key or a status page")
	}
	// What is not given is kept: a new status page keeps the key, a new key keeps the status page.
	s := selfHostedSetting{Kind: p.Kind, Port: p.Port}
	for _, old := range e.selfHostedSettings() {
		if old.Kind == p.Kind && old.Port == p.Port {
			s = old
		}
	}
	if p.StatusPage != "" {
		s.StatusPage = p.StatusPage
	}
	if p.Sealed != "" {
		sealed, err := base64.StdEncoding.DecodeString(p.Sealed)
		if err != nil || len(sealed) > 1024 {
			return nil, errors.New("invalid sealed secret")
		}
		pub, priv, err := e.boxKey()
		if err != nil {
			return nil, err
		}
		key, ok := box.OpenAnonymous(nil, sealed, pub, priv)
		if !ok || !selfHostedKeyRe.Match(key) {
			return nil, errors.New("the API key could not be opened on this server")
		}
		s.Key = string(key)
		uid, err := e.listenerUID(p.Port)
		if err != nil {
			return nil, err
		}
		s.UID = &uid
	}
	if _, err := os.Stat(e.selfHostedFile(p.Kind, p.Port)); errors.Is(err, os.ErrNotExist) && len(e.selfHostedSettings()) >= maxSelfHosted {
		return nil, errors.New("too many apps with a key on this server")
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(e.selfHostedDir(), 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(e.selfHostedDir(), 0o700); err != nil {
		return nil, err
	}
	if err := writeAtomic(e.selfHostedFile(p.Kind, p.Port), string(b), 0o600); err != nil {
		return nil, err
	}
	return map[string]any{"kind": p.Kind, "port": p.Port, "has_key": s.Key != "", "status_page": s.StatusPage}, nil
}

func (e *AppEnv) selfHostedRemove(_ context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Kind string `json:"kind"`
		Port int    `json:"port"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if err := validSelfHosted(p.Kind, p.Port); err != nil {
		return nil, err
	}
	if err := os.Remove(e.selfHostedFile(p.Kind, p.Port)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return map[string]any{"kind": p.Kind, "port": p.Port}, nil
}

// selfHostedSettings reads the saved settings; anything odd in a file is skipped.
func (e *AppEnv) selfHostedSettings() []selfHostedSetting {
	files, _ := filepath.Glob(filepath.Join(e.selfHostedDir(), "*.json"))
	sort.Strings(files)
	var out []selfHostedSetting
	for _, f := range files {
		if len(out) >= maxSelfHosted {
			break
		}
		b, err := os.ReadFile(f)
		if err != nil || len(b) > 4096 {
			continue
		}
		var s selfHostedSetting
		if json.Unmarshal(b, &s) != nil || validSelfHosted(s.Kind, s.Port) != nil || filepath.Base(f) != fmt.Sprintf("%s-%d.json", s.Kind, s.Port) {
			continue
		}
		if (s.Key != "" && !selfHostedKeyRe.MatchString(s.Key)) || (s.StatusPage != "" && !statusPageSlugRe.MatchString(s.StatusPage)) || (s.UID != nil && *s.UID < 0) {
			continue
		}
		out = append(out, s)
	}
	return out
}

// listeners returns what listens on port and can be reached on 127.0.0.1 or [::1], with its user.
func (e *AppEnv) listeners(port int) []localhttp.Listener {
	return localhttp.Listeners(func(p string) (io.ReadCloser, error) { return os.Open(e.path(p)) }, port)
}

// listenerUID is the user that runs the program listening on port: root only when nothing else listens there.
func (e *AppEnv) listenerUID(port int) (int, error) {
	ls := e.listeners(port)
	if len(ls) == 0 {
		return 0, fmt.Errorf("nothing answers on port %d on this server right now; start the app and try again", port)
	}
	uid := 0
	for _, l := range ls {
		if l.UID == 0 || l.UID == uid {
			continue
		}
		if uid != 0 {
			return 0, fmt.Errorf("more than one program listens on port %d, so the key was not kept", port)
		}
		uid = l.UID
	}
	return uid, nil
}

// keyMayGo is true when every program listening on the port runs as the user noted with the key, or as root.
func keyMayGo(uid *int, ls []localhttp.Listener) bool {
	if uid == nil || len(ls) == 0 {
		return false
	}
	for _, l := range ls {
		if l.UID != 0 && l.UID != *uid {
			return false
		}
	}
	return true
}

// sampleSelfHosted runs the key checks every 5 minutes and the pgvector query when doVectors is set
// (every 10 minutes, with the disk count). Between runs it repeats the last result.
func (s *Stats) sampleSelfHosted(ctx context.Context, now time.Time, doVectors bool) *SelfHostedReport {
	if s.shAt.IsZero() || now.Sub(s.shAt) >= selfHostedEvery {
		s.shAt = now
		prev := map[string]AppCheck{}
		for _, c := range s.shChecks {
			prev[fmt.Sprintf("%s-%d", c.Kind, c.Port)] = c
		}
		cctx, cancel := context.WithTimeout(ctx, selfHostedChecksMax)
		s.shChecks = nil
		for _, set := range s.Env.selfHostedSettings() {
			old, had := prev[fmt.Sprintf("%s-%d", set.Kind, set.Port)]
			if cctx.Err() != nil {
				// Out of time: repeat the last result rather than report an app as not answering.
				if had {
					s.shChecks = append(s.shChecks, old)
				}
				continue
			}
			c := s.checkApp(cctx, set, now)
			if cctx.Err() != nil && c.Error == "no_answer" && had {
				c = old
			}
			s.shChecks = append(s.shChecks, c)
		}
		cancel()
	}
	if doVectors {
		s.shVectors = s.Env.pgVectors(ctx)
	}
	if len(s.shChecks) == 0 && len(s.shVectors) == 0 {
		return nil
	}
	return &SelfHostedReport{Checks: s.shChecks, PGVector: s.shVectors}
}

func (s *Stats) localGet(ctx context.Context, url string, limit int64, h http.Header) (int, []byte, error) {
	if s.Get != nil {
		return s.Get(ctx, url, limit, h)
	}
	return localhttp.Get(ctx, url, limit, h)
}

// checkApp asks one app with the customer's key, on 127.0.0.1 and/or [::1]: only where something listens.
func (s *Stats) checkApp(ctx context.Context, set selfHostedSetting, now time.Time) AppCheck {
	c := AppCheck{Kind: set.Kind, Port: set.Port, Error: "no_answer"}
	ls := s.Env.listeners(set.Port)
	withheld := false
	if set.Key != "" && len(ls) > 0 && !keyMayGo(set.UID, ls) {
		// Another program has the port now: never send it the key. A status page needs no key.
		set.Key, withheld = "", true
		if set.StatusPage == "" {
			c.Error = "listener_changed"
			return c
		}
	}
	var hosts []string
	for _, h := range []struct {
		name string
		ok   func(localhttp.Listener) bool
	}{{"127.0.0.1", func(l localhttp.Listener) bool { return l.V4 }}, {"[::1]", func(l localhttp.Listener) bool { return l.V6 }}} {
		for _, l := range ls {
			if h.ok(l) {
				hosts = append(hosts, h.name)
				break
			}
		}
	}
	for _, host := range hosts {
		if ctx.Err() != nil {
			break
		}
		base := fmt.Sprintf("http://%s:%d", host, set.Port)
		cctx, cancel := context.WithTimeout(ctx, 3*localhttp.Timeout)
		var done bool
		switch set.Kind {
		case "n8n":
			done = s.checkN8n(cctx, base, set.Key, now, &c)
		case "uptimekuma":
			done = s.checkKuma(cctx, base, set, &c)
		}
		cancel()
		if done {
			break
		}
	}
	if withheld && c.Error == "" {
		c.Error = "listener_changed" // the status page worked, but the key check could not run
	}
	return c
}

// checkN8n counts the failed workflow runs of the last hour. It returns false when nothing answered.
func (s *Stats) checkN8n(ctx context.Context, base, key string, now time.Time, c *AppCheck) bool {
	if key == "" {
		return true
	}
	code, b, err := s.localGet(ctx, base+"/api/v1/executions?status=error&limit="+strconv.Itoa(n8nExecutionsMax), 4<<20, http.Header{"X-N8n-Api-Key": {key}})
	if err != nil {
		return false
	}
	switch {
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		c.Error = "key_rejected"
	case code == http.StatusOK:
		if n, more, ok := parseN8nFailed(b, now.Add(-time.Hour)); ok {
			c.FailedLastHour, c.FailedMore, c.Error = &n, more, ""
		}
	}
	return true
}

// parseN8nFailed counts runs that started after since. n8n lists the newest first; more is true when the
// whole page is from the last hour and there is a next page.
func parseN8nFailed(b []byte, since time.Time) (n int, more, ok bool) {
	var res struct {
		Data []struct {
			StartedAt string `json:"startedAt"`
			Status    string `json:"status"`
		} `json:"data"`
		NextCursor *string `json:"nextCursor"`
	}
	if json.Unmarshal(b, &res) != nil || res.Data == nil {
		return 0, false, false
	}
	for _, x := range res.Data {
		t, err := time.Parse(time.RFC3339Nano, x.StartedAt)
		if err != nil || t.Before(since) || (x.Status != "" && x.Status != "error" && x.Status != "crashed") {
			continue
		}
		n++
	}
	return n, n == len(res.Data) && res.NextCursor != nil && *res.NextCursor != "", true
}

// checkKuma counts monitors that are down: from /metrics with an API key, else from a public status page.
func (s *Stats) checkKuma(ctx context.Context, base string, set selfHostedSetting, c *AppCheck) bool {
	if set.Key != "" {
		code, b, err := s.localGet(ctx, base+"/metrics", 4<<20, http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(":"+set.Key))}})
		if err != nil {
			return false
		}
		if code == http.StatusUnauthorized || code == http.StatusForbidden {
			c.Error = "key_rejected"
			return true
		}
		if code == http.StatusOK {
			if down, total, version, ok := parseKumaMetrics(b); ok {
				c.MonitorsDown, c.MonitorsTotal, c.Version, c.Error = &down, &total, version, ""
				return true
			}
		}
		if set.StatusPage == "" {
			return true
		}
	}
	if set.StatusPage == "" {
		return true
	}
	code, b, err := s.localGet(ctx, base+"/api/status-page/heartbeat/"+url.PathEscape(set.StatusPage), 4<<20, nil)
	if err != nil {
		return false
	}
	switch code {
	case http.StatusOK:
		if down, total, ok := parseKumaHeartbeats(b); ok {
			c.MonitorsDown, c.MonitorsTotal, c.Error = &down, &total, ""
		}
	case http.StatusNotFound:
		c.Error = "not_found"
	}
	return true
}

// parseKumaMetrics reads monitor_status (0 down, 1 up, 2 pending, 3 maintenance) and app_version from
// Uptime Kuma's Prometheus page. Monitor names and URLs (in the labels) are not kept.
func parseKumaMetrics(b []byte) (down, total int, version string, ok bool) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "monitor_status{"):
			i := strings.LastIndexByte(line, ' ')
			if i < 0 {
				continue
			}
			v, err := strconv.ParseFloat(line[i+1:], 64)
			if err != nil {
				continue
			}
			ok = true
			total++
			if v == 0 {
				down++
			}
		case strings.HasPrefix(line, "app_version{"):
			if _, rest, found := strings.Cut(line, `version="`); found {
				if v, _, found := strings.Cut(rest, `"`); found && pgVectorVerRe.MatchString(v) {
					version = v
				}
			}
		}
	}
	if strings.Contains(string(b), "# TYPE monitor_status") {
		ok = true // no monitors yet
	}
	return down, total, version, ok
}

// parseKumaHeartbeats reads a public status page: the latest heartbeat of each monitor (0 is down).
func parseKumaHeartbeats(b []byte) (down, total int, ok bool) {
	var res struct {
		HeartbeatList map[string][]struct {
			Status int    `json:"status"`
			Time   string `json:"time"`
		} `json:"heartbeatList"`
	}
	if json.Unmarshal(b, &res) != nil || res.HeartbeatList == nil {
		return 0, 0, false
	}
	for _, beats := range res.HeartbeatList {
		if len(beats) == 0 {
			continue
		}
		total++
		// Newest last, but don't rely on it: take the one with the latest time.
		last := beats[0]
		for _, x := range beats[1:] {
			if x.Time >= last.Time {
				last = x
			}
		}
		if last.Status == 0 {
			down++
		}
	}
	return down, total, true
}

// pgVectorQuery lists the vector extension and the tables with a vector column, with their size and rows.
// It only reads the catalog, never a row.
// It runs as the superuser inside each customer database, so every function and catalog names pg_catalog.
const pgVectorQuery = `SELECT 'v', extversion, 0, 0 FROM pg_catalog.pg_extension WHERE extname = 'vector'
UNION ALL
SELECT 't', pg_catalog.quote_ident(n.nspname) || '.' || pg_catalog.quote_ident(c.relname), pg_catalog.pg_total_relation_size(c.oid), GREATEST(c.reltuples, 0)::bigint
FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p', 'm') AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND EXISTS (
  SELECT 1 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
  WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped AND t.typname IN ('vector', 'halfvec', 'sparsevec'));`

// pgVectors looks for pgvector in each database of the ServerNest PostgreSQL. Nil without PostgreSQL.
func (e *AppEnv) pgVectors(ctx context.Context) []PGVector {
	if e.pgVersion() == "" || e.RunInput == nil {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := e.pgSQL(cctx, "postgres", "SELECT datname FROM pg_catalog.pg_database WHERE NOT datistemplate AND datallowconn ORDER BY datname;")
	if err != nil {
		return nil
	}
	var res []PGVector
	n := 0
	for _, name := range strings.Split(out, "\n") {
		name = strings.TrimSpace(name)
		if !validDBName(name) && name != "postgres" {
			continue
		}
		if n++; n > maxPGVectorDBs {
			break
		}
		rows, err := e.pgSQL(cctx, name, pgVectorQuery)
		if err != nil {
			continue
		}
		if v, ok := parsePGVector(name, rows); ok {
			res = append(res, v)
		}
	}
	return res
}

// parsePGVector reads the query's output (kind|text|bytes|rows per line). A table name may contain "|",
// so the numbers are taken from the end. ok is false when the database has no vector extension.
func parsePGVector(db, out string) (PGVector, bool) {
	v := PGVector{Database: db, Tables: []PGVectorTable{}}
	for _, line := range strings.Split(out, "\n") {
		kind, rest, found := strings.Cut(strings.TrimRight(line, "\r"), "|")
		if !found {
			continue
		}
		i := strings.LastIndexByte(rest, '|')
		if i < 0 {
			continue
		}
		rows, err1 := strconv.ParseInt(rest[i+1:], 10, 64)
		rest = rest[:i]
		j := strings.LastIndexByte(rest, '|')
		if j < 0 || err1 != nil {
			continue
		}
		size, err2 := strconv.ParseInt(rest[j+1:], 10, 64)
		text := rest[:j]
		if err2 != nil || size < 0 || rows < 0 {
			continue
		}
		switch kind {
		case "v":
			if pgVectorVerRe.MatchString(text) {
				v.Version = text
			}
		case "t":
			// Clean the name first: a name of invalid bytes only is dropped, never stored empty.
			name := strings.ToValidUTF8(text, "")
			if len(name) > 128 {
				name = strings.ToValidUTF8(name[:128], "")
			}
			if len(v.Tables) < maxPGVectorTabs && name != "" {
				v.Tables = append(v.Tables, PGVectorTable{Name: name, SizeMB: size >> 20, Rows: rows})
			}
		}
	}
	if v.Version == "" {
		return PGVector{}, false
	}
	sort.Slice(v.Tables, func(a, b int) bool { return v.Tables[a].SizeMB > v.Tables[b].SizeMB })
	return v, true
}
