// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/helper"
)

// Recorded from the real apps (testdata/selfhosted): n8n 1.123.5, Nextcloud 31.0.14, ownCloud 10.15.3,
// Uptime Kuma 1.23.16 and Qdrant 1.15.5, each run in a container and asked with curl.
func recorded(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "selfhosted", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type fakeApps struct {
	listen  map[int]bool
	answers map[string]struct {
		code int
		body string
	}
	asked []string
}

func (f *fakeApps) set(url string, code int, body string) {
	f.answers[url] = struct {
		code int
		body string
	}{code, body}
}

func newFakeSelfHosted() (*selfHostedReader, *fakeApps, *time.Time) {
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	f := &fakeApps{listen: map[int]bool{}, answers: map[string]struct {
		code int
		body string
	}{}}
	r := newSelfHostedReader()
	r.now = func() time.Time { return now }
	r.webManaged = func() bool { return false }
	r.find.open = func(p string) (io.ReadCloser, error) {
		if p != "/proc/net/tcp" {
			return nil, errors.New("missing")
		}
		var b strings.Builder
		b.WriteString("  sl  local_address rem_address   st\n")
		for port := range f.listen {
			fmt.Fprintf(&b, "   0: 0100007F:%04X 00000000:0000 0A 00000000:00000000\n", port)
		}
		return io.NopCloser(strings.NewReader(b.String())), nil
	}
	r.get = func(_ context.Context, url string, limit int64) (int, []byte, error) {
		f.asked = append(f.asked, url)
		var port int
		_, _ = fmt.Sscanf(url[strings.LastIndex(url, ":")+1:], "%d", &port)
		if !f.listen[port] {
			return 0, nil, errors.New("connection refused")
		}
		a, ok := f.answers[url]
		if !ok {
			return 404, []byte("Not Found"), nil
		}
		if int64(len(a.body)) > limit {
			return a.code, nil, errors.New("answer too large")
		}
		return a.code, []byte(a.body), nil
	}
	return r, f, &now
}

func TestSelfHostedNothingListening(t *testing.T) {
	r, f, _ := newFakeSelfHosted()
	if got := r.read(context.Background(), nil); got != nil {
		t.Fatalf("read() = %+v, want nil", got)
	}
	if len(f.asked) != 0 {
		t.Fatalf("asked %v with nothing listening", f.asked)
	}
}

func TestSelfHostedRecordedApps(t *testing.T) {
	r, f, _ := newFakeSelfHosted()
	for _, p := range []int{5678, 8080, 3001, 6333} {
		f.listen[p] = true
	}
	f.set("http://127.0.0.1:5678/", 200, recorded(t, "n8n-home.html"))
	f.set("http://127.0.0.1:5678/healthz", 200, recorded(t, "n8n-healthz.json"))
	f.set("http://127.0.0.1:5678/healthz/readiness", 200, recorded(t, "n8n-readiness.json"))
	f.set("http://127.0.0.1:8080/status.php", 200, recorded(t, "nextcloud-status.json"))
	f.set("http://127.0.0.1:3001/api/entry-page", 200, recorded(t, "uptimekuma-entry-page.json"))
	f.set("http://127.0.0.1:6333/", 200, recorded(t, "qdrant-root.json"))
	f.set("http://127.0.0.1:6333/readyz", 200, recorded(t, "qdrant-readyz.txt"))
	f.set("http://127.0.0.1:6333/collections", 200, recorded(t, "qdrant-collections.json"))
	f.set("http://127.0.0.1:6333/collections/docs", 200, recorded(t, "qdrant-collection-docs.json"))
	f.set("http://127.0.0.1:6333/telemetry", 200, recorded(t, "qdrant-telemetry.json"))

	got := r.read(context.Background(), nil)
	if len(got) != 4 {
		t.Fatalf("read() found %d apps, want 4: %+v", len(got), got)
	}
	byKind := map[string]selfHostedApp{}
	for _, a := range got {
		byKind[a.Kind] = a
	}
	n8n := byKind["n8n"]
	if !n8n.Up || n8n.Port != 5678 || n8n.Version != "1.123.5" || n8n.Ready == nil || !*n8n.Ready {
		t.Errorf("n8n = %+v", n8n)
	}
	nc := byKind["nextcloud"]
	if !nc.Up || nc.Port != 8080 || nc.Version != "31.0.14" || nc.Maintenance == nil || *nc.Maintenance || nc.NeedsUpgrade == nil || *nc.NeedsUpgrade {
		t.Errorf("nextcloud = %+v", nc)
	}
	if k := byKind["uptimekuma"]; !k.Up || k.Port != 3001 || k.Checked {
		t.Errorf("uptimekuma = %+v", k)
	}
	q := byKind["qdrant"]
	if !q.Up || q.Version != "1.15.5" || q.Ready == nil || !*q.Ready || q.Count == nil || *q.Count != 1 || len(q.Collections) != 1 ||
		q.Collections[0].Name != "docs" || q.Collections[0].Points == nil || *q.Collections[0].Points != 3 || q.Collections[0].Status != "green" {
		t.Errorf("qdrant = %+v", q)
	}
	if q.SearchMS != nil {
		t.Errorf("qdrant search time on the first sample = %v, want none", *q.SearchMS)
	}
	// Nothing but GETs on the known paths; no workflow, file or monitor list was asked for.
	for _, u := range f.asked {
		for _, bad := range []string{"/rest/workflows", "/api/v1/", "/remote.php", "/ocs/", "/metrics", "/points"} {
			if strings.Contains(u, bad) {
				t.Errorf("asked %s", u)
			}
		}
	}
}

func TestSelfHostedNextcloudStates(t *testing.T) {
	for _, tc := range []struct {
		file                 string
		maintenance, upgrade bool
	}{
		{"nextcloud-status-maintenance.json", true, false},
		{"nextcloud-status-upgrade.json", false, true},
	} {
		t.Run(tc.file, func(t *testing.T) {
			r, f, _ := newFakeSelfHosted()
			f.listen[80] = true
			f.set("http://127.0.0.1:80/status.php", 200, recorded(t, tc.file))
			got := r.read(context.Background(), nil)
			if len(got) != 1 || !got[0].Up || *got[0].Maintenance != tc.maintenance || *got[0].NeedsUpgrade != tc.upgrade {
				t.Fatalf("read() = %+v", got)
			}
		})
	}
}

// Other services on the same ports must not be taken for these apps.
func TestSelfHostedLookAlikes(t *testing.T) {
	for _, tc := range []struct {
		name string
		port int
		set  map[string]struct {
			code int
			body string
		}
	}{
		{"ownCloud status.php", 8080, map[string]struct {
			code int
			body string
		}{"/status.php": {200, recorded(t, "owncloud-status.json")}}},
		{"partial status.php", 80, map[string]struct {
			code int
			body string
		}{"/status.php": {200, `{"installed":true,"maintenance":false,"version":"1.0"}`}}},
		{"PHP site with a status.php page", 80, map[string]struct {
			code int
			body string
		}{"/status.php": {200, `<html><body>All good</body></html>`}}},
		{"another app with /healthz on 5678", 5678, map[string]struct {
			code int
			body string
		}{"/": {200, `<!doctype html><title>My dashboard</title>`}, "/healthz": {200, `{"status":"ok"}`}}},
		{"n8n named in text only", 5678, map[string]struct {
			code int
			body string
		}{"/": {200, `<p>We use n8n:config:rest-endpoint here</p>`}, "/healthz": {200, `{"status":"ok"}`}}},
		{"a Node app on 3001", 3001, map[string]struct {
			code int
			body string
		}{"/api/entry-page": {200, `{"type":"page","entryPage":"home"}`}}},
		{"entry page with more fields", 3001, map[string]struct {
			code int
			body string
		}{"/api/entry-page": {200, `{"type":"entryPage","entryPage":null,"user":"x"}`}}},
		{"another API on 6333", 6333, map[string]struct {
			code int
			body string
		}{"/": {200, `{"title":"my vector api","version":"1.0"}`}, "/healthz": {200, "healthz check passed"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, f, _ := newFakeSelfHosted()
			f.listen[tc.port] = true
			for path, a := range tc.set {
				f.set(fmt.Sprintf("http://127.0.0.1:%d%s", tc.port, path), a.code, a.body)
				f.set(fmt.Sprintf("http://[::1]:%d%s", tc.port, path), a.code, a.body)
			}
			if got := r.read(context.Background(), nil); got != nil {
				t.Fatalf("read() = %+v, want nothing", got)
			}
			// Not asked again within the hour.
			n := len(f.asked)
			r.find.lookedAt = time.Time{}
			r.read(context.Background(), nil)
			if len(f.asked) != n {
				t.Errorf("a port that is not ours was asked again: %v", f.asked[n:])
			}
		})
	}
}

func TestSelfHostedStoppedThenForgotten(t *testing.T) {
	r, f, now := newFakeSelfHosted()
	f.listen[6333] = true
	f.set("http://127.0.0.1:6333/", 200, recorded(t, "qdrant-root.json"))
	if got := r.read(context.Background(), nil); len(got) != 1 || !got[0].Up {
		t.Fatalf("first read() = %+v", got)
	}
	f.listen[6333] = false
	*now = now.Add(time.Minute)
	if got := r.read(context.Background(), nil); len(got) != 1 || got[0].Up || got[0].Kind != "qdrant" || got[0].Version != "1.15.5" {
		t.Fatalf("read() after stop = %+v, want qdrant stopped", got)
	}
	*now = now.Add(25 * time.Hour)
	if got := r.read(context.Background(), nil); got != nil {
		t.Fatalf("read() a day later = %+v, want nothing", got)
	}
}

func TestSelfHostedQdrantLockedAndSearchSpeed(t *testing.T) {
	r, f, now := newFakeSelfHosted()
	f.listen[6333] = true
	f.set("http://127.0.0.1:6333/", 200, recorded(t, "qdrant-locked-root.txt"))
	f.set("http://127.0.0.1:6333/readyz", 503, "some shards are not ready")
	f.set("http://127.0.0.1:6333/collections", 401, "Must provide an API key or an Authorization bearer token")
	got := r.read(context.Background(), nil)
	if len(got) != 1 || !got[0].Locked || got[0].Ready == nil || *got[0].Ready || got[0].Count != nil {
		t.Fatalf("locked qdrant = %+v", got)
	}

	f.set("http://127.0.0.1:6333/collections", 200, `{"result":{"collections":[]},"status":"ok"}`)
	tel := func(count, avg float64) string {
		return fmt.Sprintf(`{"result":{"requests":{"rest":{"responses":{"POST /collections/{name}/points/search":{"200":{"count":%v,"avg_duration_micros":%v}},"POST /collections/{name}/points/query":{"200":{"count":0,"avg_duration_micros":0}},"GET /healthz":{"200":{"count":100,"avg_duration_micros":10}}}}}}}`, count, avg)
	}
	f.set("http://127.0.0.1:6333/telemetry", 200, tel(10, 2000))
	*now = now.Add(time.Minute)
	r.read(context.Background(), nil)
	// 10 more searches, 10 × 2 ms + 10 × 6 ms = 80 ms in all for 20: the new ones took 6 ms on average.
	f.set("http://127.0.0.1:6333/telemetry", 200, tel(20, 4000))
	*now = now.Add(time.Minute)
	got = r.read(context.Background(), nil)
	if len(got) != 1 || got[0].SearchMS == nil || *got[0].SearchMS != 6 {
		t.Fatalf("search time = %+v, want 6 ms", got)
	}
	// Qdrant restarted: the totals went down, so no number rather than a wrong one.
	f.set("http://127.0.0.1:6333/telemetry", 200, tel(2, 1000))
	*now = now.Add(time.Minute)
	if got = r.read(context.Background(), nil); got[0].SearchMS != nil {
		t.Fatalf("search time after a restart = %v, want none", *got[0].SearchMS)
	}
}

func TestSelfHostedHelperChecksAndPGVector(t *testing.T) {
	r, f, _ := newFakeSelfHosted()
	f.listen[5678] = true
	f.set("http://127.0.0.1:5678/", 200, recorded(t, "n8n-home.html"))
	f.set("http://127.0.0.1:5678/healthz", 200, `{"status":"ok"}`)
	two := 2
	h := &helper.SelfHostedReport{
		Checks: []helper.AppCheck{{Kind: "n8n", Port: 5678, FailedLastHour: &two}, {Kind: "n8n", Port: 9999, Error: "no_answer"}},
		PGVector: []helper.PGVector{{Database: "shop", Version: "0.8.1", Tables: []helper.PGVectorTable{
			{Name: "public.items", SizeMB: 12, Rows: 5000}}}},
	}
	got := r.read(context.Background(), h)
	if len(got) != 2 {
		t.Fatalf("read() = %+v", got)
	}
	if a := got[0]; a.Kind != "n8n" || !a.Checked || a.FailedLastHour == nil || *a.FailedLastHour != 2 {
		t.Errorf("n8n = %+v", a)
	}
	if a := got[1]; a.Kind != "pgvector" || a.Name != "shop" || a.Version != "0.8.1" || len(a.Collections) != 1 || *a.Collections[0].SizeMB != 12 || *a.Collections[0].Points != 5000 {
		t.Errorf("pgvector = %+v", a)
	}
	// The JSON the API reads.
	b, _ := json.Marshal(got[0])
	if !strings.Contains(string(b), `"failed_last_hour":2`) || strings.Contains(string(b), "monitors_down") {
		t.Errorf("json = %s", b)
	}
}

func TestN8nVersion(t *testing.T) {
	if v := n8nVersion([]byte(recorded(t, "n8n-home.html"))); v != "1.123.5" {
		t.Errorf("n8nVersion(recorded) = %q, want 1.123.5", v)
	}
	for _, page := range []string{"", `<meta name="n8n:config:sentry" content="!!!">`, `<meta name="n8n:config:sentry" content="eyJ4IjoxfQ==">`} {
		if v := n8nVersion([]byte(page)); v != "" {
			t.Errorf("n8nVersion(%q) = %q, want empty", page, v)
		}
	}
}

func TestClipText(t *testing.T) {
	for in, want := range map[string]string{"abc": "abc", "a\nb\x00c": "abc", "ééé": "é", "abcdef": "abc", "\xff\xfeab": "ab"} {
		if got := clipText(in, 3); got != want {
			t.Errorf("clipText(%q, 3) = %q, want %q", in, got, want)
		}
	}
}

func FuzzSelfHostedParsers(f *testing.F) {
	for _, name := range []string{"nextcloud-status.json", "owncloud-status.json", "uptimekuma-entry-page.json", "qdrant-root.json",
		"qdrant-collections.json", "qdrant-collection-docs.json", "qdrant-telemetry.json"} {
		f.Add(recorded(f, name))
	}
	f.Add(`{"result":{"requests":{"rest":{"responses":{"POST /collections/{name}/points/search":{"200":{"count":-1,"avg_duration_micros":1e308}}}}}}}`)
	f.Fuzz(func(t *testing.T, s string) {
		b := []byte(s)
		if st, ok := parseNextcloudStatus(b); ok && (len(st.VersionString) > 32 || st.Maintenance == nil || st.NeedsDbUpgrade == nil) {
			t.Fatalf("parseNextcloudStatus(%q) = %+v", s, st)
		}
		_ = isKumaEntryPage(b)
		if v, ok := parseQdrantRoot(b); ok && len(v) > 32 {
			t.Fatalf("parseQdrantRoot(%q) = %q", s, v)
		}
		_, _ = parseQdrantCollections(b)
		if p, st := parseQdrantCollection(b); (p != nil && *p < 0) || (st != "" && !qdrantStatus[st]) {
			t.Fatalf("parseQdrantCollection(%q) = %v %q", s, p, st)
		}
		if c, m, ok := parseQdrantSearch(b); ok && (c < 0 || m < 0) {
			t.Fatalf("parseQdrantSearch(%q) = %v %v", s, c, m)
		}
		if v := n8nVersion(b); len(v) > 32 {
			t.Fatalf("n8nVersion(%q) = %q", s, v)
		}
		if c := clipText(s, 16); len(c) > 16 || strings.ContainsAny(c, "\n\r\x00") {
			t.Fatalf("clipText(%q) = %q", s, c)
		}
	})
}
