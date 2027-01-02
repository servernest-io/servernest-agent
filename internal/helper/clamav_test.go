// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

type clamSys struct {
	*fakeSys
	env    *AppEnv
	log    string
	active bool
	result string
}

func clamOp(typ, p string) *ops.Operation {
	return &ops.Operation{ID: "op_1", Type: typ, Payload: json.RawMessage(p)}
}

func newClamSys(t *testing.T, installed bool) *clamSys {
	t.Helper()
	f, env := newFakeSys(t, false, false)
	s := &clamSys{fakeSys: f, env: env}
	bin := filepath.Join(f.root, clamBin)
	_ = os.MkdirAll(filepath.Dir(bin), 0o755)
	if installed {
		_ = os.WriteFile(bin, nil, 0o755)
	}
	_ = os.MkdirAll(filepath.Join(f.root, "proc"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, "proc/meminfo"), []byte("MemTotal:  4096000 kB\n"), 0o644)
	run := func(_ context.Context, name string, args ...string) (string, error) {
		c := strings.TrimSpace(name + " " + strings.Join(args, " "))
		f.calls = append(f.calls, c)
		switch {
		case strings.HasPrefix(c, "apt-get install"):
			_ = os.WriteFile(bin, nil, 0o755)
		case c == "systemctl is-active "+clamScanSvc:
			if s.active {
				return "active\n", nil
			}
			return "inactive\n", errors.New("exit 3")
		case strings.HasPrefix(c, "systemctl show -p Result"):
			return s.result + "\n", nil
		case strings.HasPrefix(c, "clamscan "):
			logArg := ""
			for _, a := range args {
				if v, ok := strings.CutPrefix(a, "--log="); ok {
					logArg = v
				}
			}
			_ = os.WriteFile(logArg, []byte(s.log), 0o600)
			if strings.Contains(s.log, " FOUND") {
				return "", exec.Command("sh", "-c", "exit 1").Run()
			}
		}
		return "", nil
	}
	env.Run, env.RunLarge = run, run
	s.env = env
	return s
}

func (s *clamSys) addApp(t *testing.T, name string, files ...string) {
	t.Helper()
	_ = os.MkdirAll(filepath.Join(s.env.StateDir, "apps"), 0o755)
	b, _ := json.Marshal(appRecord{Name: name, SystemUser: appUser(name)})
	_ = os.WriteFile(filepath.Join(s.env.StateDir, "apps", name+".json"), b, 0o600)
	for _, f := range files {
		p := filepath.Join(s.root, appsDir, name, f)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte("x"), 0o644)
	}
}

func TestClamUnitAndTimer(t *testing.T) {
	u := clamUnit("/usr/local/bin/servernest-agent", "/var/lib/servernest-helper", 1600)
	for _, want := range []string{"ExecStart=/usr/local/bin/servernest-agent clamav-scan -state-dir /var/lib/servernest-helper", "Nice=19", "IOSchedulingClass=idle", "MemoryMax=1600M", "ProtectSystem=strict", "ReadWritePaths=-/var/lib/clamav -/var/log/clamav /var/lib/servernest-helper/clamav"} {
		if !strings.Contains(u, want) {
			t.Errorf("unit misses %q:\n%s", want, u)
		}
	}
	if !strings.Contains(u, "CPUQuota=50%\n") {
		t.Error("percent escaping")
	}
	if c := clamTimer(3, 7); !strings.Contains(c, "OnCalendar=*-*-* 03:07:00") {
		t.Errorf("timer:\n%s", c)
	}
	if got := clamMemoryLimit(1024); got != 874 {
		t.Errorf("limit %d", got)
	}
	if got := clamMemoryLimit(8192); got != clamMaxMemMB {
		t.Errorf("limit %d", got)
	}
}

func TestClamEscape(t *testing.T) {
	if got := clamEscape("/srv/apps/a/normal.php"); got != "/srv/apps/a/normal.php" {
		t.Errorf("%q", got)
	}
	for in, want := range map[string]string{"a\nb": `a\x0ab`, "a\x1b[31m": `a\x1b[31m`, "a\xffb": `a\xffb`, "a\u202eb": `a\xe2\x80\xaeb`} {
		if got := clamEscape(in); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
	if got := clamEscape(strings.Repeat("a", 1000)); len(got) > clamMaxPathBytes+4 {
		t.Errorf("not capped: %d", len(got))
	}
	if got := clamEscape(strings.Repeat("\x01", 600)); !strings.HasSuffix(got, "…") || len(got) > clamMaxPathBytes+4 {
		t.Errorf("not capped when escaped: %d", len(got))
	}
}

func TestClamParseLogHostileNames(t *testing.T) {
	s := newClamSys(t, true)
	s.addApp(t, "shop", "good.php", "a: Evil FOUND")
	s.addApp(t, "blog", "x.php")
	dirs := map[string]string{"/srv/apps/shop": "shop", "/srv/apps/blog": "blog"}
	log := strings.Join([]string{
		"/srv/apps/shop/good.php: Win.Test.EICAR_HDB-1 FOUND",
		// A real file whose name looks like a result.
		"/srv/apps/shop/a: Evil FOUND: Php.Malware-2 FOUND",
		// A name with a newline: the part after the newline pretends to be a result for another app.
		"/srv/apps/blog/x.php\n/srv/apps/shop/ghost.php: Fake.Sig-1 FOUND",
		// Outside app folders, or an impossible signature.
		"/etc/passwd: Fake-1 FOUND",
		"/srv/apps/shop/good.php: bad sig! FOUND",
		"----------- SCAN SUMMARY -----------",
		"Infected files: 1",
		"Scanned files: 42",
	}, "\n") + "\n"
	p := s.env.clamParseLog(strings.NewReader(log), dirs)
	if p.Total != 2 || p.Scanned != 42 || !p.Summary {
		t.Fatalf("parsed %+v", p)
	}
	if p.Infected[0].Path != "/srv/apps/shop/good.php" || p.Infected[1].Path != "/srv/apps/shop/a: Evil FOUND" {
		t.Errorf("infected %+v", p.Infected)
	}
	// A hostile name cannot fake the summary: only what follows the last marker counts.
	log = "/srv/apps/shop/x\n----------- SCAN SUMMARY -----------\nScanned files: 999999\n----------- SCAN SUMMARY -----------\nScanned files: 7\n"
	if p := s.env.clamParseLog(strings.NewReader(log), dirs); p.Scanned != 7 {
		t.Errorf("scanned %d", p.Scanned)
	}
	// A symlink is not counted, even if a line names it.
	_ = os.Symlink("/etc/passwd", filepath.Join(s.root, appsDir, "shop", "link"))
	if p := s.env.clamParseLog(strings.NewReader("/srv/apps/shop/link: Fake-1 FOUND\n"), dirs); p.Total != 0 {
		t.Error("symlink counted")
	}
}

func TestClamParseCaps(t *testing.T) {
	s := newClamSys(t, true)
	s.addApp(t, "shop")
	var b strings.Builder
	for i := 0; i < clamMaxInfected+5; i++ {
		n := "f" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + ".php"
		s.addApp(t, "shop", n)
		b.WriteString("/srv/apps/shop/" + n + ": Sig-1 FOUND\n")
	}
	p := s.env.clamParseLog(strings.NewReader(b.String()), map[string]string{"/srv/apps/shop": "shop"})
	if len(p.Infected) != clamMaxInfected || !p.Truncated || p.Total < clamMaxInfected {
		t.Fatalf("%d %v %d", len(p.Infected), p.Truncated, p.Total)
	}
	apps := []appRecord{{Name: "shop"}}
	r := s.env.clamBuildResult(p, apps, map[string]string{"/srv/apps/shop": "shop"}, map[string]int{"shop": 3})
	if len(r.Apps[0].Infected) != clamMaxPerApp || !r.Truncated {
		t.Errorf("per-app cap: %d %v", len(r.Apps[0].Infected), r.Truncated)
	}
	if r.Apps[0].Infected[0].Path != clamEscape(r.Apps[0].Infected[0].Path) {
		t.Error("paths must be escaped")
	}
}

func TestClamScanRunReportsOnlyAndWritesResult(t *testing.T) {
	s := newClamSys(t, true)
	s.addApp(t, "shop", "good.php", "sub/ok.php")
	_ = os.MkdirAll(filepath.Join(s.root, clamDBDir), 0o755)
	_ = os.WriteFile(filepath.Join(s.root, clamDBDir, "main.cvd"), nil, 0o644)
	s.log = "/srv/apps/shop/good.php: Win.Test.EICAR_HDB-1 FOUND\n----------- SCAN SUMMARY -----------\nScanned files: 2\n"
	if err := s.env.ClamScanRun(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := s.env.clamLastScan()
	if r == nil || !r.OK || r.ScannedFiles != 2 || r.InfectedFiles != 1 || r.Apps[0].Files != 2 || r.Apps[0].Infected[0].Path != "/srv/apps/shop/good.php" {
		t.Fatalf("result %+v", r)
	}
	calls := strings.Join(s.calls, "\n")
	if !strings.Contains(calls, "freshclam --quiet") || !strings.Contains(calls, "--recursive") || !strings.Contains(calls, "--follow-dir-symlinks=0") || !strings.Contains(calls, "/srv/apps/shop") {
		t.Errorf("calls:\n%s", calls)
	}
	for _, c := range s.calls {
		if strings.Contains(c, "--remove") || strings.Contains(c, "--move") || strings.Contains(c, "--copy") {
			t.Errorf("must never touch files: %s", c)
		}
	}
	// The infected file is still there.
	if _, err := os.Stat(filepath.Join(s.root, appsDir, "shop/good.php")); err != nil {
		t.Error("file was removed")
	}
}

func TestClamScanRunWithoutSignaturesFails(t *testing.T) {
	s := newClamSys(t, true)
	s.addApp(t, "shop", "a.php")
	if err := s.env.ClamScanRun(context.Background()); err == nil {
		t.Fatal("no signatures accepted")
	}
	if r := s.env.clamLastScan(); r == nil || r.OK || !strings.Contains(r.Error, "signatures") {
		t.Errorf("result %+v", r)
	}
	for _, c := range s.calls {
		if strings.HasPrefix(c, "clamscan ") {
			t.Error("scanned without signatures")
		}
	}
}

func TestClamSetInstallRefuseOff(t *testing.T) {
	s := newClamSys(t, false)
	h := ClamAVActions(s.env)
	ctx := context.Background()
	// Too little memory: refused before installing.
	_ = os.WriteFile(filepath.Join(s.root, "proc/meminfo"), []byte("MemTotal:  512000 kB\n"), 0o644)
	if _, err := h["clamav.set"](ctx, clamOp("clamav.set", `{"enabled":true,"scheduled":true,"scan_hour":3,"scan_minute":0}`)); err == nil || !strings.Contains(err.Error(), "1 GB") {
		t.Fatalf("got %v", err)
	}
	if slices.ContainsFunc(s.calls, func(c string) bool { return strings.HasPrefix(c, "apt-get") }) {
		t.Error("installed on a small server")
	}
	// Small but allowed.
	_ = os.WriteFile(filepath.Join(s.root, "proc/meminfo"), []byte("MemTotal:  1536000 kB\n"), 0o644)
	if st := s.env.clamStatus(ctx); st["memory_low"] != true || st["memory_too_small"] != false {
		t.Errorf("status %v", st)
	}
	out, err := h["clamav.set"](ctx, clamOp("clamav.set", `{"enabled":true,"scheduled":true,"scan_hour":3,"scan_minute":15}`))
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["installed"] != true {
		t.Errorf("out %v", out)
	}
	calls := strings.Join(s.calls, "\n")
	for _, want := range []string{"apt-get install -y --no-install-recommends clamav clamav-freshclam", "systemctl disable --now clamav-freshclam", "systemctl enable --now " + clamScanTimer} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in\n%s", want, calls)
		}
	}
	if !strings.Contains(s.read(t, filepath.Join(unitDir, clamScanTimer)), "OnCalendar=*-*-* 03:15:00") {
		t.Error("timer")
	}
	if !strings.Contains(s.read(t, filepath.Join(unitDir, clamScanSvc)), "MemoryMax=1350M") {
		t.Error("memory limit")
	}
	// Scan on demand, and refused while one is running.
	if _, err := h["clamav.scan"](ctx, clamOp("clamav.scan", `{}`)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(s.calls, "\n"), "systemctl start --no-block "+clamScanSvc) {
		t.Error("not started")
	}
	s.active = true
	if _, err := h["clamav.scan"](ctx, clamOp("clamav.scan", `{}`)); err == nil {
		t.Error("two scans at once")
	}
	s.active = false
	if _, err := h["clamav.set"](ctx, clamOp("clamav.set", `{"enabled":false,"scheduled":true,"scan_hour":3,"scan_minute":0}`)); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.calls, "systemctl disable --now "+clamScanTimer) || !slices.Contains(s.calls, "systemctl stop "+clamScanSvc) {
		t.Error("not turned off")
	}
	if _, err := h["clamav.scan"](ctx, clamOp("clamav.scan", `{}`)); err == nil {
		t.Error("scan while off")
	}
	for _, p := range []string{`{"enabled":true,"scheduled":true,"scan_hour":24,"scan_minute":0}`, `{"enabled":true,"scheduled":true,"scan_hour":3,"scan_minute":60}`, `{"enabled":true,"scheduled":true,"scan_hour":3,"scan_minute":0,"x":1}`} {
		if _, err := h["clamav.set"](ctx, clamOp("clamav.set", p)); err == nil {
			t.Errorf("%s accepted", p)
		}
	}
}

func TestClamStatusSignaturesAndOom(t *testing.T) {
	s := newClamSys(t, true)
	st := s.env.clamStatus(context.Background())
	if st["signature_age_hours"] != -1 || st["scanning"] != false {
		t.Errorf("status %v", st)
	}
	_ = os.MkdirAll(filepath.Join(s.root, clamDBDir), 0o755)
	_ = os.WriteFile(filepath.Join(s.root, clamDBDir, "daily.cld"), nil, 0o644)
	s.result = "oom-kill"
	s.active = true
	st = s.env.clamStatus(context.Background())
	if st["signature_age_hours"].(int) < 0 || st["scan_problem"] == "" || st["scanning"] != true {
		t.Errorf("status %v", st)
	}
}

func TestFindingsStayWithTheirAppWhenThereAreSeveralApps(t *testing.T) {
	e := &AppEnv{}
	apps := []appRecord{{Name: "one"}, {Name: "two"}, {Name: "three"}, {Name: "four"}, {Name: "five"}}
	dirs := map[string]string{}
	for _, a := range apps {
		dirs["/srv/apps/"+a.Name] = a.Name
	}
	p := clamParsed{Summary: true, Total: 2, Infected: []clamInfected{{Path: "/srv/apps/one/a.php", Signature: "X"}, {Path: "/srv/apps/three/b.php", Signature: "Y"}}}
	res := e.clamBuildResult(p, apps, dirs, map[string]int{})
	got := map[string]int{}
	for _, a := range res.Apps {
		got[a.Name] = len(a.Infected)
	}
	if got["one"] != 1 || got["three"] != 1 || got["two"] != 0 {
		t.Fatalf("findings lost: %v", got)
	}
}

// clamReady gives the fake ClamAV signatures and a fixed clock.
func (s *clamSys) clamReady(t *testing.T, now time.Time) {
	t.Helper()
	_ = os.MkdirAll(filepath.Join(s.root, clamDBDir), 0o755)
	_ = os.WriteFile(filepath.Join(s.root, clamDBDir, "main.cvd"), nil, 0o644)
	s.env.Now = func() time.Time { return now }
}

func (s *clamSys) scans() []string {
	var out []string
	for _, c := range s.calls {
		if strings.HasPrefix(c, "clamscan ") {
			out = append(out, c)
		}
	}
	return out
}

// write adds or changes a file in an app. ctime can't be set back, so tests move "since" instead.
func (s *clamSys) write(t *testing.T, app, name string) {
	t.Helper()
	p := filepath.Join(s.root, appsDir, app, name)
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte("y"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// servernest.io#422: the nightly scan reads only new and changed files, all files once a week.
func TestClamNightlyScanReadsOnlyChangedFiles(t *testing.T) {
	s := newClamSys(t, true)
	s.addApp(t, "shop", "old.php", "uploads/old.jpg")
	// A Wednesday; the full scan is on Sunday (the default).
	wed := time.Now().Add(time.Hour)
	for wed.Weekday() != time.Wednesday {
		wed = wed.Add(24 * time.Hour)
	}
	s.clamReady(t, wed)
	s.log = "----------- SCAN SUMMARY -----------\nScanned files: 2\n"

	// First run: everything.
	if err := s.env.ClamScanRun(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := s.env.clamLastScan()
	if r == nil || !r.OK || !r.Full || r.LastFullAt == "" || len(s.scans()) != 1 || !strings.Contains(s.scans()[0], "--recursive") {
		t.Fatalf("first run must be full: %+v %v", r, s.scans())
	}

	// Nothing changed since: no clamscan at all (it loads about 1 GB of signatures).
	s.calls = nil
	since := filepath.Join(s.env.clamDir(), "nightly-since")
	_ = os.WriteFile(since, []byte(strconv.FormatInt(time.Now().Add(time.Minute).Unix(), 10)), 0o600)
	s.env.Now = func() time.Time { return wed.Add(24 * time.Hour) } // Thursday
	if err := s.env.ClamScanRun(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := s.env.clamLastScan(); r == nil || !r.OK || r.Full || r.LastFullAt == "" || len(s.scans()) != 0 {
		t.Fatalf("quiet night: %+v %v", r, s.scans())
	}

	// A new upload: only that file is read, through a file list, never the whole folder.
	s.calls = nil
	_ = os.WriteFile(since, []byte(strconv.FormatInt(time.Now().Add(-time.Minute).Unix(), 10)), 0o600)
	s.write(t, "shop", "uploads/new.php")
	s.log = "/srv/apps/shop/uploads/new.php: Php.Malware-1 FOUND\n----------- SCAN SUMMARY -----------\nScanned files: 3\n"
	if err := s.env.ClamScanRun(context.Background()); err != nil {
		t.Fatal(err)
	}
	r = s.env.clamLastScan()
	if r == nil || !r.OK || r.Full || r.InfectedFiles != 1 || r.Apps[0].Infected[0].Path != "/srv/apps/shop/uploads/new.php" {
		t.Fatalf("changed files: %+v", r)
	}
	sc := s.scans()
	if len(sc) != 1 || strings.Contains(sc[0], "--recursive") || strings.Contains(sc[0], " /srv/apps/shop") || !strings.Contains(sc[0], "--file-list=") {
		t.Fatalf("must scan a list, not the folder: %v", sc)
	}
	list, _ := os.ReadFile(s.env.clamListFile())
	if !strings.Contains(string(list), "/srv/apps/shop/uploads/new.php\n") {
		t.Errorf("list:\n%s", list)
	}
}

func TestClamFullScanOnItsDayOnScanNowAndWhenOverdue(t *testing.T) {
	cases := []struct {
		name     string
		day      time.Weekday
		setup    func(s *clamSys, now time.Time)
		lastFull time.Duration // before now; 0 = none
		want     bool
	}{
		{"other day", time.Tuesday, nil, 2 * 24 * time.Hour, false},
		{"its day", time.Sunday, nil, 2 * 24 * time.Hour, true},
		{"scan now", time.Tuesday, func(s *clamSys, _ time.Time) { _ = os.WriteFile(s.env.clamFullFile(), []byte("1\n"), 0o600) }, 2 * 24 * time.Hour, true},
		{"overdue (server was off on Sunday)", time.Tuesday, nil, 9 * 24 * time.Hour, true},
		{"never full", time.Tuesday, nil, 0, true},
		{"since in the future", time.Tuesday, func(s *clamSys, now time.Time) {
			_ = os.WriteFile(s.env.clamSinceFile(), []byte(strconv.FormatInt(now.Add(48*time.Hour).Unix(), 10)), 0o600)
		}, 2 * 24 * time.Hour, true},
		{"since unreadable", time.Tuesday, func(s *clamSys, _ time.Time) { _ = os.WriteFile(s.env.clamSinceFile(), []byte("x"), 0o600) }, 2 * 24 * time.Hour, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newClamSys(t, true)
			now := time.Now()
			for now.Weekday() != tc.day {
				now = now.Add(24 * time.Hour)
			}
			_ = os.MkdirAll(s.env.clamDir(), 0o700)
			_ = os.WriteFile(s.env.clamSinceFile(), []byte(strconv.FormatInt(now.Add(-time.Hour).Unix(), 10)), 0o600)
			if tc.setup != nil {
				tc.setup(s, now)
			}
			var last *clamResult
			if tc.lastFull > 0 {
				last = &clamResult{LastFullAt: now.Add(-tc.lastFull).UTC().Format(time.RFC3339)}
			}
			full, since := s.env.clamWantFull(now, clamSettings{FullScanDay: 0}, last)
			if full != tc.want {
				t.Fatalf("full = %v, want %v", full, tc.want)
			}
			if !full && since.IsZero() {
				t.Error("no since time")
			}
		})
	}
}

func TestClamScanNowAsksForAFullScan(t *testing.T) {
	s := newClamSys(t, true)
	_ = os.MkdirAll(s.env.clamDir(), 0o700)
	_ = os.WriteFile(s.env.clamStateFile(), []byte(`{"enabled":true,"scheduled":true,"scan_hour":3}`), 0o600)
	if _, err := s.env.clamScanNow(context.Background(), clamOp("clamav.scan", `{}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.env.clamFullFile()); err != nil {
		t.Fatal("scan now must read every file")
	}
	// A finished full scan clears the request; a failed one keeps it.
	s.addApp(t, "shop", "a.php")
	s.clamReady(t, time.Now())
	s.log = "no summary"
	_ = s.env.ClamScanRun(context.Background())
	if _, err := os.Stat(s.env.clamFullFile()); err != nil {
		t.Fatal("a failed scan must keep the full-scan request")
	}
	if _, err := os.Stat(s.env.clamSinceFile()); err == nil {
		t.Fatal("a failed scan must not move since")
	}
	s.log = "----------- SCAN SUMMARY -----------\nScanned files: 1\n"
	if err := s.env.ClamScanRun(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.env.clamFullFile()); err == nil {
		t.Fatal("the request stays after a finished full scan")
	}
}

func TestClamTooManyChangesReadsEverything(t *testing.T) {
	s := newClamSys(t, true)
	s.addApp(t, "shop", "a.php", "b.php", "c.php")
	files, perApp, truncated := s.env.changedAppFiles(s.env.allApps(), time.Now().Add(-time.Hour), 2)
	if !truncated || len(files) != 2 || perApp["shop"] != 2 {
		t.Fatalf("cap: %v %v %v", files, perApp, truncated)
	}
}

func TestClamChangedFilesSkipLinksAndOddNames(t *testing.T) {
	s := newClamSys(t, true)
	s.addApp(t, "shop", "ok.php", "node_modules/x.js", "img/a.jpg")
	dir := filepath.Join(s.root, appsDir, "shop")
	_ = os.Symlink("/etc/passwd", filepath.Join(dir, "link.php"))
	_ = os.WriteFile(filepath.Join(dir, "bad\nname.php"), nil, 0o644)
	files, _, _ := s.env.changedAppFiles(s.env.allApps(), time.Now().Add(-time.Hour), 100)
	got := strings.Join(files, ",")
	for _, want := range []string{"/srv/apps/shop/ok.php", "/srv/apps/shop/node_modules/x.js", "/srv/apps/shop/img/a.jpg"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s (the nightly scan skips no folder or type): %s", want, got)
		}
	}
	if strings.Contains(got, "link.php") || strings.Contains(got, "bad") {
		t.Errorf("links and names with a newline must be left out: %s", got)
	}
}

func TestClamFullScanDayValidated(t *testing.T) {
	for _, d := range []int{-1, 7, 100} {
		if _, err := clamValidate(clamSettings{FullScanDay: d}); err == nil {
			t.Errorf("day %d accepted", d)
		}
	}
	s := newClamSys(t, true)
	_ = os.MkdirAll(s.env.clamDir(), 0o700)
	// An older agent's saved settings have no full_scan_day: Sunday.
	_ = os.WriteFile(s.env.clamStateFile(), []byte(`{"enabled":true,"scheduled":true,"scan_hour":2,"scan_minute":5}`), 0o600)
	if got := s.env.clamSaved(); got.FullScanDay != 0 || got.ScanHour != 2 {
		t.Errorf("old settings: %+v", got)
	}
	if _, err := s.env.clamSet(context.Background(), clamOp("clamav.set", `{"enabled":false,"scheduled":true,"scan_hour":3,"scan_minute":0,"full_scan_day":9}`)); err == nil {
		t.Error("bad day accepted by clamav.set")
	}
}
