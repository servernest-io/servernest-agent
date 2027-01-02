// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

const aptLogSample = `
Start-Date: 2026-12-02  06:25:13
Commandline: /usr/bin/unattended-upgrade
Upgrade: openssh-server:amd64 (1:8.2p1-4ubuntu0.11, 1:8.2p1-4ubuntu0.12), openssh-client:amd64 (1:8.2p1-4ubuntu0.11, 1:8.2p1-4ubuntu0.12)
End-Date: 2026-12-02  06:25:40

Start-Date: 2026-12-08  14:39:02
Commandline: apt-get install -y linux-image-5.4.0-200-generic
Requested-By: alice (1000)
Install: linux-image-5.4.0-200-generic:amd64 (5.4.0-200.220), linux-modules-5.4.0-200-generic:amd64 (5.4.0-200.220, automatic)
Remove: nano:amd64 (4.8-1ubuntu1)
Error: Sub-process /usr/bin/dpkg returned an error code (1)
End-Date: 2026-12-08  14:40:11
`

func TestParseAptHistory(t *testing.T) {
	loc := time.FixedZone("CET", 3600)
	evs := parseAptHistory(strings.NewReader(aptLogSample), loc)
	if len(evs) != 2 {
		t.Fatalf("want 2 runs, got %d: %+v", len(evs), evs)
	}
	a, b := evs[0], evs[1]
	for _, tc := range []struct {
		name      string
		got, want any
	}{
		{"local time to UTC", a.At, "2026-12-02T05:25:13Z"},
		{"end", a.End, "2026-12-02T05:25:40Z"},
		{"unattended", a.By, "unattended-upgrades"},
		{"no user", a.RequestedBy, ""},
		{"upgrade name without arch", a.Changes[0].Name, "openssh-server"},
		{"upgrade from", a.Changes[0].From, "1:8.2p1-4ubuntu0.11"},
		{"upgrade to", a.Changes[0].To, "1:8.2p1-4ubuntu0.12"},
		{"total", a.ChangesTotal, 2},
		{"no kernel", a.Kernel, false},
		{"user", b.By, "user"},
		{"requested by", b.RequestedBy, "alice"},
		{"kernel", b.Kernel, true},
		{"install version", b.Changes[1].To, "5.4.0-200.220"},
		{"remove", b.Changes[2].Action, "remove"},
		{"remove version", b.Changes[2].From, "4.8-1ubuntu1"},
		{"error", b.Error, "Sub-process /usr/bin/dpkg returned an error code (1)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("got %v, want %v", tc.got, tc.want)
			}
		})
	}
}

func TestParseAptHistoryOddInput(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want int
	}{
		{"empty", "", 0},
		{"bad date", "Start-Date: yesterday\nUpgrade: a:amd64 (1, 2)\nEnd-Date: 2026-12-01  01:00:00\n", 0},
		{"no end date still counts", "Start-Date: 2026-12-01  01:00:00\nUpgrade: a:amd64 (1, 2)\n", 1},
		{"lines outside a run", "Upgrade: a:amd64 (1, 2)\nCommandline: x\n", 0},
		{"single space date", "Start-Date: 2026-12-01 01:00:00\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := len(parseAptHistory(strings.NewReader(tc.in), time.UTC)); got != tc.want {
				t.Fatalf("got %d runs, want %d", got, tc.want)
			}
		})
	}
}

func TestAptHistoryCapsChanges(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("Start-Date: 2026-12-01  01:00:00\nUpgrade: ")
	for i := 0; i < historyMaxChanges+20; i++ {
		if i > 0 {
			sb.WriteString(", ")
		}
		sb.WriteString("pkg" + strings.Repeat("x", i%5) + ":amd64 (1, 2)")
	}
	sb.WriteString("\nEnd-Date: 2026-12-01  01:00:05\n")
	evs := parseAptHistory(strings.NewReader(sb.String()), time.UTC)
	if len(evs) != 1 || len(evs[0].Changes) != historyMaxChanges || evs[0].ChangesTotal != historyMaxChanges+20 {
		t.Fatalf("caps not applied: %d listed, %d total", len(evs[0].Changes), evs[0].ChangesTotal)
	}
}

func writeGz(t *testing.T, path, text string) {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func historyEnv(t *testing.T, run Exec) (*AppEnv, string) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, historyAptDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if run == nil {
		run = func(context.Context, string, ...string) (string, error) { return "", errors.New("no journal") }
	}
	return &AppEnv{Root: root, Run: run}, dir
}

func TestAptHistoryRotatedFiles(t *testing.T) {
	e, dir := historyEnv(t, nil)
	run := func(day int) string {
		return "Start-Date: 2026-11-" + string(rune('0'+day/10)) + string(rune('0'+day%10)) + "  01:00:00\nCommandline: apt upgrade\nUpgrade: a:amd64 (1, 2)\nEnd-Date: 2026-11-01  01:00:01\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "history.log"), []byte(run(20)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "history.log.1"), []byte(run(10)+"\n"+run(20)), 0o600); err != nil {
		t.Fatal(err)
	}
	writeGz(t, filepath.Join(dir, "history.log.2.gz"), run(5))
	// Look-alikes and links are never read.
	writeGz(t, filepath.Join(dir, "history.log.x.gz"), run(1))
	if err := os.WriteFile(filepath.Join(dir, "history.log.bak"), []byte(run(2)), 0o600); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte(run(3)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(dir, "history.log.3")); err != nil {
		t.Fatal(err)
	}
	evs := e.aptHistory(time.Time{}, time.UTC)
	var days []string
	for _, ev := range evs {
		days = append(days, ev.At[8:10])
	}
	if got := strings.Join(days, ","); got != "20,10,05" {
		t.Fatalf("got days %s, want 20,10,05 (no duplicate, no look-alike, no link)", got)
	}
	since, _ := time.Parse(time.RFC3339, "2026-11-10T01:00:00Z")
	if got := len(e.aptHistory(since, time.UTC)); got != 2 {
		t.Fatalf("since: got %d runs, want 2 (the edge is kept)", got)
	}
}

const bootsNew = `IDX BOOT ID                          FIRST ENTRY                 LAST ENTRY
 -2 5b3f0c9a1d2e4f60718293a4b5c6d7e8 Thu 2026-11-26 22:01:00 UTC Fri 2026-11-28 22:03:10 UTC
 -1 0123456789abcdef0123456789abcdef Fri 2026-11-28 22:05:44 UTC Mon 2026-12-08 14:39:50 UTC
  0 fedcba9876543210fedcba9876543210 Mon 2026-12-08 14:40:42 UTC Thu 2026-12-10 16:00:00 UTC
`

// systemd 245 (Ubuntu 20.04): no header, an em dash between the times.
const bootsOld = ` -1 0123456789abcdef0123456789abcdef Fri 2026-11-28 22:05:44 UTC—Mon 2026-12-08 14:39:50 UTC
  0 fedcba9876543210fedcba9876543210 Mon 2026-12-08 14:40:42 UTC—Thu 2026-12-10 16:00:00 UTC
`

func TestParseBoots(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		want     int
	}{
		{"new format", bootsNew, 3},
		{"old format", bootsOld, 2},
		{"garbage", "No journal files were found.\n-1 nothex Mon 2026-12-08 14:40:42 UTC\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := parseBoots(tc.in)
			if len(b) != tc.want {
				t.Fatalf("got %d boots, want %d", len(b), tc.want)
			}
			if tc.want > 0 && (!b[len(b)-1].Current || b[0].Current) {
				t.Fatalf("only index 0 is the current boot: %+v", b)
			}
		})
	}
	b := parseBoots(bootsOld)
	if b[0].At != "2026-11-28T22:05:44Z" || b[0].End != "2026-12-08T14:39:50Z" {
		t.Fatalf("times: %+v", b[0])
	}
}

func TestBootHistoryCleanAndCrash(t *testing.T) {
	var calls []string
	run := func(_ context.Context, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name != "journalctl" {
			return "", errors.New("unexpected")
		}
		if args[0] == "--list-boots" {
			return bootsNew, nil
		}
		// Only the -1 boot shut down cleanly; -2 ended in a crash or power loss.
		return `{"_BOOT_ID":"0123456789abcdef0123456789abcdef"}` + "\nnot json\n", nil
	}
	e, _ := historyEnv(t, run)
	boots, persistent := e.bootHistory(context.Background(), time.Time{})
	if !persistent || len(boots) != 3 {
		t.Fatalf("persistent %v, %d boots", persistent, len(boots))
	}
	if boots[0].Clean == nil || *boots[0].Clean {
		t.Fatalf("boot -2 should be unclean: %+v", boots[0])
	}
	if boots[1].Clean == nil || !*boots[1].Clean {
		t.Fatalf("boot -1 should be clean: %+v", boots[1])
	}
	if boots[2].Clean != nil || boots[2].End != "" || !boots[2].Current {
		t.Fatalf("current boot has no end and no clean flag: %+v", boots[2])
	}
	for _, c := range calls {
		if !strings.HasPrefix(c, "journalctl ") {
			t.Fatalf("only journalctl may run: %s", c)
		}
	}
	since, _ := time.Parse(time.RFC3339, "2026-12-01T00:00:00Z")
	boots, _ = e.bootHistory(context.Background(), since)
	if len(boots) != 2 {
		t.Fatalf("since: want the boot that ended after it and the current one, got %d", len(boots))
	}
}

func TestBootHistoryNotPersistent(t *testing.T) {
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		return "  0 fedcba9876543210fedcba9876543210 Mon 2026-12-08 14:40:42 UTC Thu 2026-12-10 16:00:00 UTC\n", nil
	}
	e, _ := historyEnv(t, run)
	boots, persistent := e.bootHistory(context.Background(), time.Time{})
	if persistent || len(boots) != 1 {
		t.Fatalf("persistent %v, %d boots", persistent, len(boots))
	}
}

func historyOp(payload string) *ops.Operation {
	return &ops.Operation{Type: "history.read", Payload: json.RawMessage(payload)}
}

func TestHistoryReadPayload(t *testing.T) {
	e, _ := historyEnv(t, nil)
	h := HistoryActions(e)["history.read"]
	for _, tc := range []struct {
		name, payload string
		ok            bool
	}{
		{"empty", `{}`, true},
		{"since", `{"since":"2026-12-01T00:00:00Z"}`, true},
		{"null", `null`, false},
		{"unknown key", `{"since":"","path":"/etc/shadow"}`, false},
		{"bad time", `{"since":"yesterday"}`, false},
		{"array", `[]`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := h(context.Background(), historyOp(tc.payload))
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok %v", err, tc.ok)
			}
		})
	}
}

func TestHistoryReadMergesAndCaps(t *testing.T) {
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		if args[0] == "--list-boots" {
			return bootsNew, nil
		}
		return "", nil
	}
	e, dir := historyEnv(t, run)
	var sb strings.Builder
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < historyMaxEvents+5; i++ {
		sb.WriteString("Start-Date: " + start.Add(time.Duration(i)*time.Hour).Local().Format("2006-01-02  15:04:05") + "\nUpgrade: a:amd64 (1, 2)\n\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "history.log"), []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := HistoryActions(e)["history.read"](context.Background(), historyOp(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	m := res.(map[string]any)
	evs := m["events"].([]HistoryEvent)
	if len(evs) != historyMaxEvents || m["more"] != true || m["packages_supported"] != true {
		t.Fatalf("got %d events, more %v", len(evs), m["more"])
	}
	for i := 1; i < len(evs); i++ {
		if evs[i].At < evs[i-1].At {
			t.Fatalf("events not oldest first at %d", i)
		}
	}
}

func TestHistoryReadWithoutApt(t *testing.T) {
	oldR, oldS := rhelLayout, suseLayout
	t.Cleanup(func() { rhelLayout, suseLayout = oldR, oldS })
	rhelLayout, suseLayout = true, false
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		if args[0] == "--list-boots" {
			return bootsOld, nil
		}
		return "", nil
	}
	e, dir := historyEnv(t, run)
	if err := os.WriteFile(filepath.Join(dir, "history.log"), []byte(aptLogSample), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := HistoryActions(e)["history.read"](context.Background(), historyOp(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	m := res.(map[string]any)
	evs := m["events"].([]HistoryEvent)
	if m["packages_supported"] != false || len(evs) != 2 || evs[0].Kind != "boot" {
		t.Fatalf("want only the 2 boots: %+v", m)
	}
	if !previewActions["history.read"] {
		t.Fatal("history.read must run on systems without apt")
	}
}

func FuzzParseAptHistory(f *testing.F) {
	f.Add(aptLogSample)
	f.Add("Start-Date: 2026-12-01  01:00:00\nUpgrade: (((, ,)\n")
	f.Fuzz(func(t *testing.T, in string) {
		for _, ev := range parseAptHistory(strings.NewReader(in), time.UTC) {
			if len(ev.Changes) > historyMaxChanges || len(ev.Command) > historyMaxText {
				t.Fatalf("caps broken: %+v", ev)
			}
			if _, err := time.Parse(time.RFC3339, ev.At); err != nil {
				t.Fatalf("bad time %q", ev.At)
			}
		}
	})
}

func FuzzParseBoots(f *testing.F) {
	f.Add(bootsNew)
	f.Add(bootsOld)
	f.Fuzz(func(t *testing.T, in string) {
		for _, b := range parseBoots(in) {
			if len(b.BootID) != 32 {
				t.Fatalf("bad boot id %q", b.BootID)
			}
		}
	})
}
