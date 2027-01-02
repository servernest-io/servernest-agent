// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
	"servernest.io/agent/internal/ops"
)

// Recorded from the real apps (testdata/selfhosted): n8n 1.123.5's executions API, Uptime Kuma 1.23.16's
// /metrics (with an API key) and a public status page, and the pgvector query on PostgreSQL 17 + pgvector 0.8.
func recordedHelper(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "selfhosted", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// procListen is one listening socket for fakeProc: port, owner and address family.
type procListen struct {
	port, uid int
	v6        bool
}

// fakeProc writes /proc/net/tcp and /proc/net/tcp6 under env.Root with these listeners (127.0.0.1 or ::1).
func fakeProc(t testing.TB, env *AppEnv, ls ...procListen) {
	t.Helper()
	if env.Root == "" {
		env.Root = t.TempDir()
	}
	head := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	v4, v6 := head, head
	for i, l := range ls {
		if l.v6 {
			v6 += fmt.Sprintf("%4d: 00000000000000000000000001000000:%04X 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 %5d 0 %d\n", i, l.port, l.uid, 100+i)
		} else {
			v4 += fmt.Sprintf("%4d: 0100007F:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000 %5d 0 %d\n", i, l.port, l.uid, 100+i)
		}
	}
	_ = os.MkdirAll(filepath.Join(env.Root, "proc", "net"), 0o755)
	if err := os.WriteFile(filepath.Join(env.Root, "proc", "net", "tcp"), []byte(v4), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.Root, "proc", "net", "tcp6"), []byte(v6), 0o644); err != nil {
		t.Fatal(err)
	}
}

func uidPtr(n int) *int { return &n }

func shOp(typ, payload string) *ops.Operation {
	return &ops.Operation{ID: "op_sh", Type: typ, Payload: json.RawMessage(payload)}
}

func sealTo(t *testing.T, env *AppEnv, secret string) string {
	t.Helper()
	out, err := SelfHostedActions(env)["selfhosted.key"](context.Background(), shOp("selfhosted.key", `{"kind":"n8n","port":5678}`))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(out.(map[string]any)["public_key"].(string))
	var pub [32]byte
	copy(pub[:], raw)
	sealed, err := box.SealAnonymous(nil, []byte(secret), &pub, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sealed)
}

func TestSelfHostedSetAndRemove(t *testing.T) {
	env := &AppEnv{StateDir: t.TempDir()}
	fakeProc(t, env, procListen{port: 5678, uid: 1000}, procListen{port: 3001, uid: 0}, procListen{port: 3001, uid: 998, v6: true})
	acts := SelfHostedActions(env)
	key := "n8n_api_" + strings.Repeat("k", 40)
	res, err := acts["selfhosted.set"](context.Background(), shOp("selfhosted.set", `{"kind":"n8n","port":5678,"sealed_secret":"`+sealTo(t, env, key)+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	// The result says a key is kept, never the key.
	if b, _ := json.Marshal(res); strings.Contains(string(b), key) || !strings.Contains(string(b), `"has_key":true`) {
		t.Fatalf("result = %s", b)
	}
	p := env.selfHostedFile("n8n", 5678)
	st, err := os.Stat(p)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %v %v, want 0600", st, err)
	}
	if d, _ := os.Stat(filepath.Dir(p)); d.Mode().Perm() != 0o700 {
		t.Fatalf("folder mode = %v, want 0700", d.Mode().Perm())
	}
	got := env.selfHostedSettings()
	if len(got) != 1 || got[0].Key != key || got[0].Port != 5678 || got[0].UID == nil || *got[0].UID != 1000 {
		t.Fatalf("settings = %+v", got)
	}
	// A status page alone, for Uptime Kuma.
	if _, err := acts["selfhosted.set"](context.Background(), shOp("selfhosted.set", `{"kind":"uptimekuma","port":3001,"status_page":"public-status"}`)); err != nil {
		t.Fatal(err)
	}
	if got := env.selfHostedSettings(); len(got) != 2 {
		t.Fatalf("settings = %+v", got)
	}
	// A key later keeps the status page; a new status page keeps the key.
	if _, err := acts["selfhosted.set"](context.Background(), shOp("selfhosted.set", `{"kind":"uptimekuma","port":3001,"sealed_secret":"`+sealTo(t, env, "uk1_secret")+`"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := acts["selfhosted.set"](context.Background(), shOp("selfhosted.set", `{"kind":"uptimekuma","port":3001,"status_page":"other"}`)); err != nil {
		t.Fatal(err)
	}
	// Root (Docker's port forwarder) and the app's own user listen on 3001: the app's user is noted.
	if got := env.selfHostedSettings(); got[1].Kind != "uptimekuma" || got[1].Key != "uk1_secret" || got[1].StatusPage != "other" || got[1].UID == nil || *got[1].UID != 998 {
		t.Fatalf("merged setting = %+v", got[1])
	}
	if _, err := acts["selfhosted.remove"](context.Background(), shOp("selfhosted.remove", `{"kind":"n8n","port":5678}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("key file still there: %v", err)
	}
	// Removing twice is fine.
	if _, err := acts["selfhosted.remove"](context.Background(), shOp("selfhosted.remove", `{"kind":"n8n","port":5678}`)); err != nil {
		t.Fatal(err)
	}
}

func TestSelfHostedSetRefuses(t *testing.T) {
	env := &AppEnv{StateDir: t.TempDir()}
	acts := SelfHostedActions(env)
	good := sealTo(t, env, "goodkey123")
	other, _, _ := box.GenerateKey(rand.Reader)
	wrongKey, _ := box.SealAnonymous(nil, []byte("goodkey123"), other, rand.Reader)
	for name, payload := range map[string]string{
		"unknown kind":            `{"kind":"wordpress","port":80,"sealed_secret":"` + good + `"}`,
		"port zero":               `{"kind":"n8n","port":0,"sealed_secret":"` + good + `"}`,
		"port too high":           `{"kind":"n8n","port":70000,"sealed_secret":"` + good + `"}`,
		"nothing given":           `{"kind":"n8n","port":5678}`,
		"status page for n8n":     `{"kind":"n8n","port":5678,"status_page":"x"}`,
		"bad status page":         `{"kind":"uptimekuma","port":3001,"status_page":"../admin"}`,
		"not base64":              `{"kind":"n8n","port":5678,"sealed_secret":"%%%"}`,
		"sealed to another key":   `{"kind":"n8n","port":5678,"sealed_secret":"` + base64.StdEncoding.EncodeToString(wrongKey) + `"}`,
		"key with a line break":   `{"kind":"n8n","port":5678,"sealed_secret":"` + sealTo(t, env, "abc\ndefghij") + `"}`,
		"key too short":           `{"kind":"n8n","port":5678,"sealed_secret":"` + sealTo(t, env, "abc") + `"}`,
		"unknown field":           `{"kind":"n8n","port":5678,"sealed_secret":"` + good + `","url":"http://evil"}`,
		"path in kind":            `{"kind":"../n8n","port":5678,"sealed_secret":"` + good + `"}`,
		"key action unknown kind": ``,
	} {
		t.Run(name, func(t *testing.T) {
			if payload == "" {
				if _, err := acts["selfhosted.key"](context.Background(), shOp("selfhosted.key", `{"kind":"x","port":1}`)); err == nil {
					t.Fatal("selfhosted.key accepted an unknown kind")
				}
				return
			}
			if _, err := acts["selfhosted.set"](context.Background(), shOp("selfhosted.set", payload)); err == nil {
				t.Fatalf("selfhosted.set(%s) worked, want an error", payload)
			}
		})
	}
	if got := env.selfHostedSettings(); len(got) != 0 {
		t.Fatalf("settings after refusals = %+v", got)
	}
}

func TestSelfHostedSettingsSkipOddFiles(t *testing.T) {
	env := &AppEnv{StateDir: t.TempDir()}
	_ = os.MkdirAll(env.selfHostedDir(), 0o700)
	for name, body := range map[string]string{
		"n8n-5678.json":       `{"kind":"n8n","port":5678,"key":"goodkey123"}`,
		"n8n-1.json":          `{"kind":"n8n","port":2,"key":"goodkey123"}`, // name and content differ
		"uptimekuma-80.json":  `{"kind":"uptimekuma","port":80,"status_page":"a b"}`,
		"other-5.json":        `{"kind":"other","port":5}`,
		"n8n-6000.json":       `not json`,
		"uptimekuma-81.json":  `{"kind":"uptimekuma","port":81,"key":"bad key with spaces"}`,
		"uptimekuma-82.json":  `{"kind":"uptimekuma","port":82,"status_page":"ok-page"}`,
		"n8n-5679.json.tmp":   `{"kind":"n8n","port":5679,"key":"goodkey123"}`,
		"uptimekuma-3001.txt": `{}`,
	} {
		_ = os.WriteFile(filepath.Join(env.selfHostedDir(), name), []byte(body), 0o600)
	}
	got := env.selfHostedSettings()
	if len(got) != 2 || got[0].Kind != "n8n" || got[1].StatusPage != "ok-page" {
		t.Fatalf("settings = %+v", got)
	}
}

type fakeAppAnswer struct {
	code int
	body string
}

func statsWithApps(t *testing.T, answers map[string]fakeAppAnswer, seen *[]http.Header) (*Stats, *AppEnv) {
	env := &AppEnv{StateDir: t.TempDir()}
	s := &Stats{Env: env, Now: func() time.Time { return time.Date(2026, 11, 15, 20, 30, 0, 0, time.UTC) },
		Get: func(_ context.Context, url string, _ int64, h http.Header) (int, []byte, error) {
			if seen != nil {
				*seen = append(*seen, h)
			}
			a, ok := answers[url]
			if !ok {
				return 0, nil, errors.New("connection refused")
			}
			return a.code, []byte(a.body), nil
		}}
	return s, env
}

func TestSelfHostedChecks(t *testing.T) {
	var headers []http.Header
	s, env := statsWithApps(t, map[string]fakeAppAnswer{
		"http://127.0.0.1:5678/api/v1/executions?status=error&limit=250": {200, recordedHelper(t, "n8n-executions-error.json")},
		"http://127.0.0.1:3001/metrics":                                  {200, recordedHelper(t, "uptimekuma-metrics.txt")},
		"http://[::1]:3002/api/status-page/heartbeat/public-status":      {200, recordedHelper(t, "uptimekuma-heartbeat.json")},
		"http://127.0.0.1:3003/metrics":                                  {401, ""},
		"http://127.0.0.1:3004/api/status-page/heartbeat/gone":           {404, `{"ok":false,"msg":"Not Found"}`},
	}, &headers)
	// Uptime Kuma on 3002 listens on ::1 only; nothing listens on 5999.
	fakeProc(t, env, procListen{port: 5678, uid: 1000}, procListen{port: 3001, uid: 0}, procListen{port: 3002, uid: 998, v6: true},
		procListen{port: 3003, uid: 998}, procListen{port: 3004, uid: 998})
	_ = os.MkdirAll(env.selfHostedDir(), 0o700)
	for _, set := range []selfHostedSetting{
		{Kind: "n8n", Port: 5678, Key: "n8nkey12345", UID: uidPtr(1000)},
		{Kind: "uptimekuma", Port: 3001, Key: "uk1_secret", UID: uidPtr(998)},
		{Kind: "uptimekuma", Port: 3002, StatusPage: "public-status"},
		{Kind: "uptimekuma", Port: 3003, Key: "uk1_wrong1", UID: uidPtr(998)},
		{Kind: "uptimekuma", Port: 3004, StatusPage: "gone"},
		{Kind: "n8n", Port: 5999, Key: "n8nkey12345", UID: uidPtr(1000)},
	} {
		b, _ := json.Marshal(set)
		_ = os.WriteFile(env.selfHostedFile(set.Kind, set.Port), b, 0o600)
	}
	rep := s.sampleSelfHosted(context.Background(), s.Now(), false)
	if rep == nil || len(rep.Checks) != 6 {
		t.Fatalf("report = %+v", rep)
	}
	byPort := map[int]AppCheck{}
	for _, c := range rep.Checks {
		byPort[c.Port] = c
	}
	// The recorded runs started at 20:27, three minutes before "now".
	if c := byPort[5678]; c.Error != "" || c.FailedLastHour == nil || *c.FailedLastHour != 3 || c.FailedMore {
		t.Errorf("n8n = %+v", c)
	}
	if c := byPort[3001]; c.Error != "" || *c.MonitorsDown != 1 || *c.MonitorsTotal != 2 || c.Version != "1.23.16" {
		t.Errorf("uptime kuma with key = %+v", c)
	}
	if c := byPort[3002]; c.Error != "" || *c.MonitorsDown != 1 || *c.MonitorsTotal != 2 {
		t.Errorf("uptime kuma status page = %+v", c)
	}
	if c := byPort[3003]; c.Error != "key_rejected" || c.MonitorsDown != nil {
		t.Errorf("rejected key = %+v", c)
	}
	if c := byPort[3004]; c.Error != "not_found" {
		t.Errorf("missing status page = %+v", c)
	}
	if c := byPort[5999]; c.Error != "no_answer" {
		t.Errorf("nothing listening = %+v", c)
	}
	// Keys go only in headers, and the report never carries them.
	if b, _ := json.Marshal(rep); strings.Contains(string(b), "n8nkey") || strings.Contains(string(b), "uk1_") {
		t.Errorf("report carries a key: %s", b)
	}
	var sawKey bool
	for _, h := range headers {
		if h.Get("X-N8N-API-KEY") == "n8nkey12345" {
			sawKey = true
		}
	}
	if !sawKey {
		t.Errorf("n8n key was not sent in its header: %v", headers)
	}
	// Repeated, not asked again, within 5 minutes.
	n := len(headers)
	if again := s.sampleSelfHosted(context.Background(), s.Now().Add(time.Minute), false); again == nil || len(headers) != n {
		t.Errorf("asked again within 5 minutes (%d → %d)", n, len(headers))
	}
}

func TestParseN8nFailed(t *testing.T) {
	since := time.Date(2026, 11, 15, 19, 30, 0, 0, time.UTC)
	full := `{"data":[` + strings.TrimSuffix(strings.Repeat(`{"status":"error","startedAt":"2026-11-15T20:00:00.000Z"},`, 3), ",") + `],"nextCursor":"abc"}`
	for _, tc := range []struct {
		name       string
		body       string
		n          int
		more, okay bool
	}{
		{"recorded", recordedHelper(t, "n8n-executions-error.json"), 3, false, true},
		{"older runs", `{"data":[{"status":"error","startedAt":"2026-11-15T20:00:00Z"},{"status":"error","startedAt":"2026-11-15T10:00:00Z"}],"nextCursor":"x"}`, 1, false, true},
		{"full page", full, 3, true, true},
		{"success is not counted", `{"data":[{"status":"success","startedAt":"2026-11-15T20:00:00Z"}]}`, 0, false, true},
		{"none", `{"data":[],"nextCursor":null}`, 0, false, true},
		{"not json", `<html>`, 0, false, false},
		{"other json", `{"message":"unauthorized"}`, 0, false, false},
	} {
		n, more, ok := parseN8nFailed([]byte(tc.body), since)
		if n != tc.n || more != tc.more || ok != tc.okay {
			t.Errorf("%s: parseN8nFailed = %d %v %v, want %d %v %v", tc.name, n, more, ok, tc.n, tc.more, tc.okay)
		}
	}
}

func TestParseKuma(t *testing.T) {
	down, total, v, ok := parseKumaMetrics([]byte(recordedHelper(t, "uptimekuma-metrics.txt")))
	if !ok || down != 1 || total != 2 || v != "1.23.16" {
		t.Errorf("parseKumaMetrics(recorded) = %d %d %q %v", down, total, v, ok)
	}
	if _, _, _, ok := parseKumaMetrics([]byte("# HELP go_info\ngo_info 1\n")); ok {
		t.Error("parseKumaMetrics accepted another app's metrics")
	}
	if d, n, _, ok := parseKumaMetrics([]byte("# HELP monitor_status x\n# TYPE monitor_status gauge\n")); !ok || d != 0 || n != 0 {
		t.Errorf("no monitors = %d %d %v", d, n, ok)
	}
	if _, _, v, _ := parseKumaMetrics([]byte(`app_version{version="1.0; rm -rf /"} 1`)); v != "" {
		t.Errorf("odd version kept: %q", v)
	}
	down, total, ok = parseKumaHeartbeats([]byte(recordedHelper(t, "uptimekuma-heartbeat.json")))
	if !ok || down != 1 || total != 2 {
		t.Errorf("parseKumaHeartbeats(recorded) = %d %d %v", down, total, ok)
	}
	// Recovered: the newest beat counts, whatever the order.
	down, _, _ = parseKumaHeartbeats([]byte(`{"heartbeatList":{"1":[{"status":1,"time":"2026-11-15 20:25:00"},{"status":0,"time":"2026-11-15 20:24:00"}]}}`))
	if down != 0 {
		t.Errorf("recovered monitor counted as down")
	}
}

func TestParsePGVector(t *testing.T) {
	v, ok := parsePGVector("shop", recordedHelper(t, "pgvector-shop.txt"))
	if !ok || v.Version != "0.8.7" || len(v.Tables) != 2 || v.Tables[0].Name != "public.items" || v.Tables[0].Rows != 5000 ||
		v.Tables[1].Name != `rag."doc chunks"` {
		t.Fatalf("parsePGVector(recorded) = %+v %v", v, ok)
	}
	if _, ok := parsePGVector("plain", ""); ok {
		t.Error("a database without the extension was reported")
	}
	v, _ = parsePGVector("x", "v|0.8.0|0|0\nt|public.\"a|b\"|1048576|10\nt|broken\nt|x|-5|1\n")
	if len(v.Tables) != 1 || v.Tables[0].Name != `public."a|b"` || v.Tables[0].SizeMB != 1 {
		t.Fatalf("table with | in its name = %+v", v)
	}
}

func TestPGVectorsRunsFixedQuery(t *testing.T) {
	_, env, _ := pgSys(t)
	if env.pgVectors(context.Background()) != nil {
		t.Fatal("pgVectors without PostgreSQL")
	}
	if _, err := createDB(t, env, map[string]any{"postgresql_version": "18"}); err != nil {
		t.Fatal(err)
	}
	var asked []string
	env.RunInput = func(_ context.Context, stdin, name string, args ...string) (string, error) {
		db := pgTestDB(t, args)
		asked = append(asked, db+": "+stdin)
		switch {
		case strings.HasPrefix(stdin, "SELECT datname"):
			return "postgres\nshop\nplain\nbad name\n", nil
		case db == "shop":
			return recordedHelper(t, "pgvector-shop.txt"), nil
		}
		return "", nil
	}
	got := env.pgVectors(context.Background())
	if len(got) != 1 || got[0].Database != "shop" || len(got[0].Tables) != 2 {
		t.Fatalf("pgVectors() = %+v", got)
	}
	// One list, then the same fixed query in each valid database; "bad name" is never used.
	if len(asked) != 4 {
		t.Fatalf("asked %d times: %q", len(asked), asked)
	}
	for _, q := range asked[1:] {
		if !strings.HasSuffix(q, pgVectorQuery+"\n") || strings.Contains(q, "bad name") {
			t.Errorf("query = %q", q)
		}
	}
}

func FuzzSelfHostedHelperParsers(f *testing.F) {
	for _, n := range []string{"n8n-executions-error.json", "uptimekuma-metrics.txt", "uptimekuma-heartbeat.json", "pgvector-shop.txt"} {
		f.Add(recordedHelper(f, n))
	}
	f.Add("v|1.0|0|0\nt||||\nt|a|b|c|1|2\n")
	f.Fuzz(func(t *testing.T, s string) {
		b := []byte(s)
		if n, _, _ := parseN8nFailed(b, time.Time{}); n < 0 {
			t.Fatal("negative count")
		}
		if d, n, v, _ := parseKumaMetrics(b); d < 0 || d > n || len(v) > 32 {
			t.Fatalf("parseKumaMetrics = %d %d %q", d, n, v)
		}
		if d, n, _ := parseKumaHeartbeats(b); d < 0 || d > n {
			t.Fatalf("parseKumaHeartbeats = %d %d", d, n)
		}
		if v, ok := parsePGVector("db", s); ok {
			if !pgVectorVerRe.MatchString(v.Version) || len(v.Tables) > maxPGVectorTabs {
				t.Fatalf("parsePGVector = %+v", v)
			}
			for _, tb := range v.Tables {
				if tb.Name == "" || len(tb.Name) > 128 || tb.Rows < 0 || tb.SizeMB < 0 || strings.ContainsRune(tb.Name, '\n') {
					t.Fatalf("table = %+v", tb)
				}
			}
		}
	})
}

// The key goes only to a program that runs as the user noted when the key was saved, or as root (#198 review):
// if the app stops and another user takes its port, that user must never get the key.
func TestSelfHostedKeyOnlyToSameListener(t *testing.T) {
	var asked []string
	env := &AppEnv{StateDir: t.TempDir()}
	s := &Stats{Env: env, Now: func() time.Time { return time.Date(2026, 11, 15, 20, 30, 0, 0, time.UTC) },
		Get: func(_ context.Context, url string, _ int64, h http.Header) (int, []byte, error) {
			asked = append(asked, url+" key="+h.Get("X-N8n-Api-Key")+h.Get("Authorization"))
			if strings.Contains(url, "/heartbeat/") {
				return 200, []byte(`{"heartbeatList":{"1":[{"status":1,"time":"2026-11-15 20:29:00"}]}}`), nil
			}
			return 200, []byte(`{"data":[],"nextCursor":null}`), nil
		}}
	_ = os.MkdirAll(env.selfHostedDir(), 0o700)
	for _, set := range []selfHostedSetting{
		{Kind: "n8n", Port: 5678, Key: "n8nkey12345", UID: uidPtr(1000)},
		{Kind: "uptimekuma", Port: 3001, Key: "uk1_secret", StatusPage: "public", UID: uidPtr(998)},
		{Kind: "n8n", Port: 5679, Key: "n8nkey12345"}, // saved without a user: never sent
	} {
		b, _ := json.Marshal(set)
		_ = os.WriteFile(env.selfHostedFile(set.Kind, set.Port), b, 0o600)
	}
	// Someone else (uid 1500) now listens on both ports, next to root.
	fakeProc(t, env, procListen{port: 5678, uid: 1500}, procListen{port: 3001, uid: 0}, procListen{port: 3001, uid: 1500, v6: true},
		procListen{port: 5679, uid: 1000})
	rep := s.sampleSelfHosted(context.Background(), s.Now(), false)
	for _, a := range asked {
		if strings.Contains(a, "n8nkey") || strings.Contains(a, "Basic") {
			t.Errorf("key sent to another program: %s", a)
		}
	}
	byPort := map[int]AppCheck{}
	for _, c := range rep.Checks {
		byPort[c.Port] = c
	}
	if c := byPort[5678]; c.Error != "listener_changed" {
		t.Errorf("n8n on a taken port = %+v, want listener_changed", c)
	}
	if c := byPort[5679]; c.Error != "listener_changed" {
		t.Errorf("n8n key without a user = %+v, want listener_changed", c)
	}
	// The public status page needs no key, so it is still read, and the note says the key was held back.
	if c := byPort[3001]; c.Error != "listener_changed" || len(asked) != 1 || !strings.Contains(asked[0], "/api/status-page/heartbeat/public") {
		t.Errorf("uptime kuma = %+v, asked %v", c, asked)
	}

	// The same user (and root) again: the key is sent, on 127.0.0.1 only since nothing listens on ::1.
	asked = nil
	fakeProc(t, env, procListen{port: 5678, uid: 1000}, procListen{port: 5678, uid: 0})
	s.shAt = time.Time{}
	s.sampleSelfHosted(context.Background(), s.Now(), false)
	if len(asked) == 0 || !strings.HasPrefix(asked[0], "http://127.0.0.1:5678/") || !strings.Contains(asked[0], "key=n8nkey12345") {
		t.Errorf("asked %v, want the key sent to 127.0.0.1:5678", asked)
	}
	for _, a := range asked {
		if strings.Contains(a, "[::1]") {
			t.Errorf("asked [::1] where nothing listens: %s", a)
		}
	}
}

func TestSelfHostedSetNeedsOneListener(t *testing.T) {
	env := &AppEnv{StateDir: t.TempDir()}
	acts := SelfHostedActions(env)
	set := func() error {
		_, err := acts["selfhosted.set"](context.Background(), shOp("selfhosted.set", `{"kind":"n8n","port":5678,"sealed_secret":"`+sealTo(t, env, "n8nkey12345")+`"}`))
		return err
	}
	fakeProc(t, env)
	if err := set(); err == nil || !strings.Contains(err.Error(), "nothing answers on port 5678") {
		t.Errorf("set with nothing listening: %v", err)
	}
	fakeProc(t, env, procListen{port: 5678, uid: 1000}, procListen{port: 5678, uid: 1001, v6: true})
	if err := set(); err == nil || !strings.Contains(err.Error(), "more than one program") {
		t.Errorf("set with two users listening: %v", err)
	}
	if got := env.selfHostedSettings(); len(got) != 0 {
		t.Errorf("settings = %+v, want none", got)
	}
}

// One app that accepts but never answers must not hold up the stats file: all key checks together stop
// after selfHostedChecksMax, and apps not reached keep their last result (#198 review).
func TestSelfHostedChecksTimeBudget(t *testing.T) {
	old := selfHostedChecksMax
	selfHostedChecksMax = 300 * time.Millisecond
	defer func() { selfHostedChecksMax = old }()
	env := &AppEnv{StateDir: t.TempDir()}
	now := time.Date(2026, 11, 15, 20, 30, 0, 0, time.UTC)
	hang := true
	s := &Stats{Env: env, Now: func() time.Time { return now },
		Get: func(ctx context.Context, url string, _ int64, _ http.Header) (int, []byte, error) {
			if hang && strings.Contains(url, ":5678/") {
				<-ctx.Done()
				return 0, nil, ctx.Err()
			}
			return 200, []byte(`{"data":[],"nextCursor":null}`), nil
		}}
	_ = os.MkdirAll(env.selfHostedDir(), 0o700)
	for _, p := range []int{5678, 5680} {
		b, _ := json.Marshal(selfHostedSetting{Kind: "n8n", Port: p, Key: "n8nkey12345", UID: uidPtr(1000)})
		_ = os.WriteFile(env.selfHostedFile("n8n", p), b, 0o600)
	}
	fakeProc(t, env, procListen{port: 5678, uid: 1000}, procListen{port: 5678, uid: 1000, v6: true}, procListen{port: 5680, uid: 1000})

	// First a normal run, so there is a last result to repeat.
	hang = false
	if rep := s.sampleSelfHosted(context.Background(), now, false); rep == nil || len(rep.Checks) != 2 {
		t.Fatalf("first run = %+v", rep)
	}
	hang = true
	now = now.Add(selfHostedEvery)
	start := time.Now()
	rep := s.sampleSelfHosted(context.Background(), now, false)
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("key checks took %v with a hanging app, want about %v", took, selfHostedChecksMax)
	}
	if rep == nil || len(rep.Checks) != 2 {
		t.Fatalf("report = %+v", rep)
	}
	for _, c := range rep.Checks {
		if c.Error != "" || c.FailedLastHour == nil {
			t.Errorf("check %+v: want the last good result repeated, not no_answer", c)
		}
	}
}
