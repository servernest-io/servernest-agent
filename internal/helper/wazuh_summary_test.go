// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeDay(t *testing.T, e *AppEnv, day time.Time, lines []string, zip bool) {
	t.Helper()
	p := e.path(filepath.Join(wazuhLogsDir, "alerts", day.Format("2006"), day.Format("Jan"), "ossec-alerts-"+day.Format("02")+".json"))
	body := strings.Join(lines, "\n") + "\n"
	if zip {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = w.Write([]byte(body))
		_ = w.Close()
		mustWrite(t, p+".gz", b.String())
		return
	}
	mustWrite(t, p, body)
}

func TestWazuhYesterdayCountsByLevelOnce(t *testing.T) {
	_, e := newFakeSys(t, false, false)
	e.StateDir = t.TempDir()
	now := time.Date(2026, 11, 26, 7, 0, 0, 0, time.UTC)
	old := wazuhSummaryNow
	wazuhSummaryNow = func() time.Time { return now }
	t.Cleanup(func() { wazuhSummaryNow = old })
	day := now.AddDate(0, 0, -1)
	lines := []string{
		`{"rule":{"level":5,"id":"5710","description":"sshd: attempt to login using a non-existent user"}}`,
		`{"rule":{"level":10,"id":"5712","description":"sshd: brute force trying to get access\u0007 <b>"}}`,
		`{"rule":{"level":10,"id":"5712","description":"sshd: brute force trying to get access"}}`,
		`{"rule":{"level":12,"id":"100903","description":"ClamAV found malware"}}`,
		`{"rule":{"level":7,"id":"x1","description":"odd id"}}`,
		`not json`,
		`{"rule":{"level":99,"id":"1","description":"bad level"}}`,
	}
	writeDay(t, e, day, lines, true)
	s := e.wazuhYesterday()
	if s.Date != "2026-11-25" || s.Total != 5 || s.Levels["10"] != 2 || s.Levels["5"] != 1 || s.Levels["12"] != 1 || s.Partial || s.Missing {
		t.Fatalf("summary = %+v", s)
	}
	if len(s.Top) != 2 || s.Top[0].Rule != "100903" || s.Top[1].Count != 2 || strings.ContainsAny(s.Top[1].Text, "<>\a") {
		t.Fatalf("top = %+v", s.Top)
	}
	// Read once: a changed file doesn't change the kept counts for that day.
	writeDay(t, e, day, lines[:1], true)
	if again := e.wazuhYesterday(); again.Total != 5 {
		t.Fatalf("read again: %+v", again)
	}
	if fi, _ := os.Stat(filepath.Join(e.StateDir, wazuhSummaryFile)); fi == nil || fi.Mode().Perm() != 0o600 {
		t.Fatal("not kept root-only")
	}
	// The next day: a plain (not compressed) file is read too; no file says missing.
	now = now.AddDate(0, 0, 1)
	writeDay(t, e, now.AddDate(0, 0, -1), lines[:2], false)
	if s := e.wazuhYesterday(); s.Total != 2 || s.Missing {
		t.Fatalf("plain file: %+v", s)
	}
	now = now.AddDate(0, 0, 1)
	if s := e.wazuhYesterday(); !s.Missing || s.Total != 0 {
		t.Fatalf("no file: %+v", s)
	}
}

func TestWazuhYesterdayNeverFollowsALink(t *testing.T) {
	_, e := newFakeSys(t, false, false)
	e.StateDir = t.TempDir()
	now := time.Date(2026, 11, 26, 7, 0, 0, 0, time.UTC)
	old := wazuhSummaryNow
	wazuhSummaryNow = func() time.Time { return now }
	t.Cleanup(func() { wazuhSummaryNow = old })
	day := now.AddDate(0, 0, -1)
	outside := filepath.Join(t.TempDir(), "secret.json")
	mustWrite(t, outside, `{"rule":{"level":12,"id":"1","description":"outside"}}`+"\n")
	p := e.path(filepath.Join(wazuhLogsDir, "alerts", day.Format("2006"), day.Format("Jan"), "ossec-alerts-"+day.Format("02")+".json"))
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	_ = os.Symlink(outside, p)
	if s := e.wazuhYesterday(); s.Total != 0 || !s.Missing {
		t.Fatalf("followed a link: %+v", s)
	}
}

func TestCountAlertsStopsAtTheDeadline(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 30_000; i++ {
		b.WriteString(`{"rule":{"level":3,"id":"1","description":"x"}}` + "\n")
	}
	s := &wazuhDaySummary{Levels: map[string]int{}}
	countAlerts(strings.NewReader(b.String()), s, time.Now().Add(-time.Second))
	if !s.Partial || s.Total >= 30_000 {
		t.Fatalf("not stopped: %+v", s.Total)
	}
	// A line longer than the buffer stops it, marked partial.
	s = &wazuhDaySummary{Levels: map[string]int{}}
	countAlerts(strings.NewReader(`{"rule":{"level":3}}`+"\n"+strings.Repeat("a", 5<<20)+"\n"), s, time.Now().Add(time.Minute))
	if !s.Partial || s.Total != 1 {
		t.Fatalf("long line: %+v", s)
	}
}
