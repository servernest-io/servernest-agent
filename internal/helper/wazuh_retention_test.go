// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

var retentionNow = time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC)

// retentionServer is a Wazuh server with a fake search database listing the given indexes.
func retentionServer(t *testing.T, indexes []string) (*AppEnv, *[]string) {
	t.Helper()
	_, e := newFakeSys(t, false, false)
	e.Now = func() time.Time { return retentionNow }
	e.StateDir = filepath.Join(e.Root, "/var/lib/servernest-helper")
	e.Self = "/usr/bin/servernest-agent"
	mustWrite(t, e.path(wazuhAnalysisd), "")
	mustWrite(t, e.path(wazuhIndexerYML), "x")
	var mu sync.Mutex
	deleted := &[]string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/_cat/indices/"):
			rows := []map[string]string{}
			for _, i := range indexes {
				rows = append(rows, map[string]string{"index": i})
			}
			_ = json.NewEncoder(w).Encode(rows)
		case r.Method == http.MethodDelete:
			mu.Lock()
			*deleted = append(*deleted, r.URL.Path)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"acknowledged":true}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)
	oldBase, oldHTTP := wazuhIndexerBase, wazuhIndexerHTTP
	wazuhIndexerBase = srv.URL
	wazuhIndexerHTTP = func(*AppEnv) (*http.Client, error) { return srv.Client(), nil }
	t.Cleanup(func() { wazuhIndexerBase, wazuhIndexerHTTP = oldBase, oldHTTP })
	return e, deleted
}

func setRetention(e *AppEnv, payload string) error {
	_, err := e.wazuhRetentionSet(context.Background(), &ops.Operation{Payload: json.RawMessage(payload)})
	return err
}

func TestWazuhRetentionRefusesOddChoices(t *testing.T) {
	e, _ := retentionServer(t, nil)
	for _, p := range []string{`{}`, `{"days":7}`, `{"days":-1}`, `{"days":"90"}`, `{"days":90,"path":"/"}`, `{"days":3650}`} {
		if err := setRetention(e, p); err == nil {
			t.Errorf("%s was accepted", p)
		}
	}
	_ = os.Remove(e.path(wazuhAnalysisd))
	if err := setRetention(e, `{"days":90}`); err == nil || !strings.Contains(err.Error(), "not a Wazuh server") {
		t.Fatalf("got %v", err)
	}
}

func TestWazuhRetentionRemovesOnlyOldDailyFilesAndIndexes(t *testing.T) {
	e, deleted := retentionServer(t, []string{
		"wazuh-alerts-4.x-2026.08.01",   // old
		"wazuh-archives-4.x-2026.08.27", // old (cut-off is 2026-08-28 for 90 days)
		"wazuh-alerts-4.x-2026.08.28",   // kept: the oldest
		"wazuh-alerts-4.x-2026.11.26",   // today
		"wazuh-alerts-4.x-2026.02.30",   // not a date
		"wazuh-alerts-4.x-*",            // a pattern, never
		"wazuh-statistics-2026.01w01",   // not ours to remove
		".opendistro-job-scheduler-lock",
		"wazuh-alerts-4.x-2026.01.01,_all",
	})
	logs := e.path(wazuhLogsDir)
	old := []string{"alerts/2026/Aug/ossec-alerts-01.json.gz", "alerts/2026/Aug/ossec-alerts-01.log.gz", "alerts/2026/Aug/ossec-alerts-01.json.sum",
		"archives/2025/Dec/ossec-archive-31.json.gz", "alerts/2026/Aug/ossec-alerts-27.json.gz"}
	kept := []string{"alerts/2026/Aug/ossec-alerts-28.json.gz", "alerts/2026/Nov/ossec-alerts-25.json.gz", "alerts/alerts.json", "alerts/alerts.log",
		"alerts/2026/Aug/notes.txt", "alerts/2026/Feb/ossec-alerts-30.json.gz"}
	for _, f := range append(slices.Clone(old), kept...) {
		mustWrite(t, filepath.Join(logs, f), "x")
	}
	// A log folder that is a link to somewhere else is never followed.
	elsewhere := t.TempDir()
	mustWrite(t, filepath.Join(elsewhere, "ossec-alerts-01.json.gz"), "not ours")
	_ = os.MkdirAll(filepath.Join(logs, "archives/2026"), 0o755)
	_ = os.Symlink(elsewhere, filepath.Join(logs, "archives/2026/Jan"))
	// A link with an old name is never followed or removed.
	_ = os.Symlink("/etc/passwd", filepath.Join(logs, "alerts/2026/Aug/ossec-alerts-02.json.gz"))
	if err := setRetention(e, `{"days":90}`); err != nil {
		t.Fatal(err)
	}
	for _, f := range old {
		if _, err := os.Stat(filepath.Join(logs, f)); !os.IsNotExist(err) {
			t.Errorf("%s was kept", f)
		}
	}
	for _, f := range kept {
		if _, err := os.Stat(filepath.Join(logs, f)); err != nil {
			t.Errorf("%s was removed", f)
		}
	}
	if _, err := os.Stat(filepath.Join(elsewhere, "ossec-alerts-01.json.gz")); err != nil {
		t.Error("a file outside the logs was removed through a folder link")
	}
	if _, err := os.Lstat(filepath.Join(logs, "alerts/2026/Aug/ossec-alerts-02.json.gz")); err != nil {
		t.Error("the link was removed")
	}
	if _, err := os.Stat(filepath.Join(logs, "archives/2025")); !os.IsNotExist(err) {
		t.Error("an empty folder was left")
	}
	if want := []string{"/wazuh-alerts-4.x-2026.08.01", "/wazuh-archives-4.x-2026.08.27"}; !slices.Equal(*deleted, want) {
		t.Fatalf("deleted %q, want %q", *deleted, want)
	}
	st := e.wazuhRetentionStatus()
	if st["days"] != 90 || st["removed"] != 7 || st["oldest"] != "2026-08-28" || st["error"] != "" {
		t.Fatalf("status = %v", st)
	}
	b, _ := os.ReadFile(e.path(filepath.Join(unitDir, wazuhRetentionSvc)))
	if !strings.Contains(string(b), "ExecStart=/usr/bin/servernest-agent wazuh-retention -state-dir ") || !strings.Contains(string(b), "ProtectSystem=strict") {
		t.Fatalf("unit:\n%s", b)
	}
	if fi, _ := os.Stat(e.path(wazuhRetentionConf)); fi == nil || fi.Mode().Perm() != 0o600 {
		t.Fatal("the choice is not stored root-only")
	}
}

func TestWazuhRetentionForeverRemovesNothingAndStopsTheTimer(t *testing.T) {
	e, deleted := retentionServer(t, []string{"wazuh-alerts-4.x-2020.01.01"})
	var calls []string
	run := e.Run
	e.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return run(ctx, name, args...)
	}
	mustWrite(t, filepath.Join(e.path(wazuhLogsDir), "alerts/2020/Jan/ossec-alerts-01.json.gz"), "x")
	if err := setRetention(e, `{"days":30}`); err != nil {
		t.Fatal(err)
	}
	if err := setRetention(e, `{"days":0}`); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(calls, "systemctl disable --now "+wazuhRetentionTimer) {
		t.Fatalf("timer not stopped: %q", calls)
	}
	if _, err := os.Stat(e.path(filepath.Join(unitDir, wazuhRetentionTimer))); !os.IsNotExist(err) {
		t.Fatal("the timer file is still there")
	}
	// The timer may still fire once: with "keep everything" it removes nothing.
	*deleted = nil
	mustWrite(t, filepath.Join(e.path(wazuhLogsDir), "alerts/2020/Feb/ossec-alerts-01.json.gz"), "x")
	if err := e.WazuhRetentionRun(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(*deleted) != 0 {
		t.Fatalf("removed %q while keeping everything", *deleted)
	}
	if _, err := os.Stat(filepath.Join(e.path(wazuhLogsDir), "alerts/2020/Feb/ossec-alerts-01.json.gz")); err != nil {
		t.Fatal("a file was removed while keeping everything")
	}
}

func TestWazuhRetentionReportsASearchDatabaseError(t *testing.T) {
	e, _ := retentionServer(t, nil)
	wazuhIndexerHTTP = func(*AppEnv) (*http.Client, error) { return nil, os.ErrNotExist }
	mustWrite(t, filepath.Join(e.path(wazuhLogsDir), "alerts/2020/Jan/ossec-alerts-01.json.gz"), "x")
	if err := setRetention(e, `{"days":30}`); err != nil {
		t.Fatal(err) // the choice is saved; the card shows the error
	}
	st := e.wazuhRetentionStatus()
	if !strings.Contains(st["error"].(string), "did not finish") || st["removed"] != 1 {
		t.Fatalf("status = %v", st)
	}
}

func FuzzWazuhDailyNames(f *testing.F) {
	for _, s := range []string{"wazuh-alerts-4.x-2026.11.26", "alerts/2026/Nov/ossec-alerts-26.json.gz", "../x", "wazuh-alerts-4.x-2026.11.26/../_all"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if wazuhDailyIndex.MatchString(s) && strings.ContainsAny(s, "/,*?&# %") {
			t.Fatalf("unsafe index name matched: %q", s)
		}
		if wazuhDailyFile.MatchString(s) && (strings.Contains(s, "..") || strings.HasPrefix(s, "/")) {
			t.Fatalf("unsafe file name matched: %q", s)
		}
	})
}
