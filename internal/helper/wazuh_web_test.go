// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const wazuhTestConf = "<ossec_config>\n  <client><address>10.0.0.5</address></client>\n</ossec_config>\n"

// newWazuhWebSys is a server with the Wazuh agent, ClamAV and two apps.
func newWazuhWebSys(t *testing.T) (*clamSys, *string) {
	t.Helper()
	s := newClamSys(t, true)
	// A Wazuh agent host has root and the wazuh group; ossec.conf is written root:wazuh (servernest.io#517).
	s.users["root"], s.users["wazuh"] = true, true
	for _, p := range []string{wazuhControl, wazuhConf} {
		_ = os.MkdirAll(filepath.Join(s.root, filepath.Dir(p)), 0o755)
	}
	_ = os.WriteFile(filepath.Join(s.root, wazuhControl), nil, 0o755)
	_ = os.WriteFile(filepath.Join(s.root, wazuhConf), []byte(wazuhTestConf), 0o640)
	_ = os.WriteFile(filepath.Join(s.root, wazuhAgentTests[0]), nil, 0o755)
	s.addApp(t, "shop", "public/index.php")
	s.addApp(t, "blog", "public/index.php")
	failTest := new(string)
	inner := s.env.Run
	run := func(ctx context.Context, name string, args ...string) (string, error) {
		if *failTest != "" && len(args) == 1 && args[0] == "-t" {
			s.calls = append(s.calls, name+" -t")
			return *failTest, errors.New("exit 1")
		}
		return inner(ctx, name, args...)
	}
	s.env.Run, s.env.RunLarge = run, run
	return s, failTest
}

func (s *clamSys) conf(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(s.root, wazuhConf))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (s *clamSys) count(prefix string) int {
	n := 0
	for _, c := range s.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func TestWazuhWebOnByDefaultAndOnlyOnce(t *testing.T) {
	s, _ := newWazuhWebSys(t)
	if err := s.env.wazuhWebSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := s.conf(t)
	for _, want := range []string{wazuhTestConf, wazuhWebBegin, `realtime="yes"`, ">/srv/apps/shop</directories>", ">/srv/apps/blog</directories>",
		"<ignore>/srv/apps/shop/logs</ignore>", "/var/log/nginx/servernest-*.access.log", wazuhWebLog, wazuhWebEnd} {
		if !strings.Contains(c, want) {
			t.Fatalf("missing %q in\n%s", want, c)
		}
	}
	if s.count("systemctl restart wazuh-agent") != 1 {
		t.Fatalf("calls %v", s.calls)
	}
	// Nothing changed: no second restart.
	if err := s.env.wazuhWebSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.count("systemctl restart wazuh-agent") != 1 || strings.Count(s.conf(t), wazuhWebBegin) != 1 {
		t.Fatalf("restarted again or block doubled: %v", s.calls)
	}
}

func TestWazuhWebOffAppAndOffForAll(t *testing.T) {
	s, _ := newWazuhWebSys(t)
	if _, err := s.env.wazuhWebSet(context.Background(), clamOp("wazuh.websites.set", `{"enabled":true,"off":["blog"]}`)); err != nil {
		t.Fatal(err)
	}
	c := s.conf(t)
	if strings.Contains(c, ">/srv/apps/blog</directories>") || !strings.Contains(c, ">/srv/apps/shop</directories>") ||
		!strings.Contains(c, "<exclude>/var/log/nginx/servernest-blog.access.log</exclude>") {
		t.Fatalf("blog should be off:\n%s", c)
	}
	if _, err := s.env.wazuhWebSet(context.Background(), clamOp("wazuh.websites.set", `{"enabled":false,"off":[]}`)); err != nil {
		t.Fatal(err)
	}
	if got := s.conf(t); got != wazuhTestConf {
		t.Fatalf("turning off must leave the file as it was:\n%s", got)
	}
}

func TestWazuhWebRejectsBadInputAndKeepsOldFileOnFailedCheck(t *testing.T) {
	s, failTest := newWazuhWebSys(t)
	for _, bad := range []string{`{"enabled":true,"off":["../etc"]}`, `{"enabled":true,"off":["a</directories>"]}`, `{"enabled":true,"extra":1}`} {
		if _, err := s.env.wazuhWebSet(context.Background(), clamOp("wazuh.websites.set", bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	*failTest = "syntax error"
	if _, err := s.env.wazuhWebSet(context.Background(), clamOp("wazuh.websites.set", `{"enabled":true,"off":[]}`)); err == nil || !strings.Contains(err.Error(), "nothing changed") {
		t.Fatalf("got %v", err)
	}
	if got := s.conf(t); got != wazuhTestConf {
		t.Fatalf("old file must stay:\n%s", got)
	}
	if s.count("systemctl restart wazuh-agent") != 0 {
		t.Fatal("restarted with bad settings")
	}
	// The saved setting went back too.
	if !s.env.wazuhWebSaved().Enabled {
		t.Fatal("setting not restored")
	}
}

func TestWazuhWebReadsOneAccessLogPerRequest(t *testing.T) {
	b := wazuhWebBlock([]string{"shop", "blog"}, []string{"shop", "blog"}, map[string]bool{"shop": true}, nil, false)
	if !strings.Contains(b, "<exclude>/var/log/apache2/servernest-shop.access.log</exclude>") || strings.Contains(b, "servernest-blog.access.log") ||
		strings.Contains(b, "<exclude>/var/log/nginx/servernest-shop") || strings.Contains(b, "<exclude>/var/log/apache2/servernest-shop.error.log") {
		t.Fatalf("block:\n%s", b)
	}
	if !strings.Contains(b, "<ignore>/srv/apps/shop/sessions</ignore>") {
		t.Fatal("PHP sessions change on every visit and must be skipped")
	}
}

func TestWazuhWebKeepsOtherSettings(t *testing.T) {
	in := []byte("<a/>\n" + wazuhWebBegin + "\nold\n" + wazuhWebEnd + "\n<b/>\n")
	if got := string(withoutWebBlock(in)); got != "<a/>\n<b/>\n" {
		t.Fatalf("got %q", got)
	}
	half := []byte("<a/>\n" + wazuhWebBegin + "\n<b/>\n")
	if got := string(withoutWebBlock(half)); got != string(half) {
		t.Fatal("a broken block must not eat the rest of the file")
	}
}

func TestWebScanOnlyChangedFilesAndReportsForWazuh(t *testing.T) {
	s, _ := newWazuhWebSys(t)
	_ = os.MkdirAll(filepath.Join(s.root, clamDBDir), 0o755)
	_ = os.WriteFile(filepath.Join(s.root, clamDBDir, "main.cvd"), nil, 0o644)
	s.addApp(t, "shop", "public/wp-content/uploads/x.php", "node_modules/big.js")
	_ = os.Symlink("/etc/shadow", filepath.Join(s.root, appsDir, "shop/public/link"))
	ctx := context.Background()

	// First run only remembers the time.
	if err := s.env.WebScanRun(ctx); err != nil {
		t.Fatal(err)
	}
	if s.count("clamscan") != 0 {
		t.Fatal("first run scanned")
	}
	// Nothing changed since: no scan, so no 1 GB signature load.
	_ = os.WriteFile(s.env.webScanSinceFile(), []byte(strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)), 0o600)
	if err := s.env.WebScanRun(ctx); err != nil {
		t.Fatal(err)
	}
	if s.count("clamscan") != 0 {
		t.Fatal("scanned with nothing changed")
	}

	_ = os.WriteFile(s.env.webScanSinceFile(), []byte(strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10)), 0o600)
	s.log = "/srv/apps/shop/public/wp-content/uploads/x.php: Php.Webshell-1 FOUND\n----------- SCAN SUMMARY -----------\nScanned files: 4\n"
	if err := s.env.WebScanRun(ctx); err != nil {
		t.Fatal(err)
	}
	list, _ := os.ReadFile(s.env.webScanListFile())
	if !strings.Contains(string(list), "/srv/apps/shop/public/wp-content/uploads/x.php\n") || strings.Contains(string(list), "node_modules") ||
		strings.Contains(string(list), "link") || strings.Contains(string(list), s.root) {
		t.Fatalf("file list:\n%s", list)
	}
	log, err := os.ReadFile(filepath.Join(s.root, wazuhWebLog))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), " clamd[") || !strings.HasSuffix(string(log), ": /srv/apps/shop/public/wp-content/uploads/x.php: Php.Webshell-1 FOUND\n") {
		t.Fatalf("log line %q", log)
	}
	r := s.env.webScanLast()
	if r == nil || !r.OK || len(r.Infected) != 1 {
		t.Fatalf("result %+v", r)
	}
	if _, err := os.Stat(filepath.Join(s.root, appsDir, "shop/public/wp-content/uploads/x.php")); err != nil {
		t.Fatal("report only: the file must stay")
	}
}

// #125: images, fonts, caches and logs don't start ClamAV; ClamAV starts at most once per webScanGap and
// changes made in between are checked together on the next run.
func TestWebScanIsLightOnTheServer(t *testing.T) {
	s, _ := newWazuhWebSys(t)
	for _, a := range []string{"shop", "blog"} { // only the files added below count
		_ = os.Remove(filepath.Join(s.root, appsDir, a, "public/index.php"))
	}
	_ = os.MkdirAll(filepath.Join(s.root, clamDBDir), 0o755)
	_ = os.WriteFile(filepath.Join(s.root, clamDBDir, "main.cvd"), nil, 0o644)
	s.addApp(t, "shop", "public/wp-content/uploads/photo.JPG", "public/wp-content/uploads/font.woff2", "public/style.css",
		"public/wp-content/cache/page.php", "storage/framework/views/v.php", "bootstrap/cache/packages.php", "var/cache/prod/c.php")
	ctx := context.Background()
	if err := s.env.WebScanRun(ctx); err != nil { // first run only remembers the time
		t.Fatal(err)
	}
	old := strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10)
	_ = os.WriteFile(s.env.webScanSinceFile(), []byte(old), 0o600)
	if err := s.env.WebScanRun(ctx); err != nil {
		t.Fatal(err)
	}
	if s.count("clamscan") != 0 {
		l, _ := os.ReadFile(s.env.webScanListFile())
		t.Fatalf("ClamAV started for images, fonts, CSS and caches:\n%s", l)
	}

	// A script changes: one scan. Another change right after waits for the gap, and nothing is lost.
	s.addApp(t, "shop", "public/wp-content/uploads/x.php", "public/logo.svg", "public/backdoor")
	_ = os.WriteFile(s.env.webScanSinceFile(), []byte(old), 0o600)
	s.log = "----------- SCAN SUMMARY -----------\nScanned files: 3\n"
	if err := s.env.WebScanRun(ctx); err != nil {
		t.Fatal(err)
	}
	list, _ := os.ReadFile(s.env.webScanListFile())
	for _, want := range []string{"uploads/x.php\n", "logo.svg\n", "backdoor\n"} {
		if !strings.Contains(string(list), want) {
			t.Fatalf("missing %s in:\n%s", want, list)
		}
	}
	if strings.Contains(string(list), "photo") || strings.Contains(string(list), "cache") || strings.Contains(string(list), "framework") {
		t.Fatalf("inert files in the list:\n%s", list)
	}
	if s.count("clamscan") != 1 {
		t.Fatalf("scans = %d", s.count("clamscan"))
	}
	_ = os.WriteFile(s.env.webScanSinceFile(), []byte(old), 0o600)
	before, _ := os.ReadFile(s.env.webScanSinceFile())
	if err := s.env.WebScanRun(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(s.env.webScanSinceFile())
	if s.count("clamscan") != 1 || string(before) != string(after) {
		t.Fatal("scanned again within the gap, or moved past changes that were not checked")
	}
	// After the gap the waiting changes are checked.
	_ = os.WriteFile(s.env.webScanRanFile(), []byte(strconv.FormatInt(time.Now().Add(-webScanGap-time.Minute).Unix(), 10)), 0o600)
	if err := s.env.WebScanRun(ctx); err != nil {
		t.Fatal(err)
	}
	if s.count("clamscan") != 2 {
		t.Fatalf("scans after the gap = %d", s.count("clamscan"))
	}
}

func TestWazuhFullFileCheckRunsDaily(t *testing.T) {
	if b := wazuhWebBlock([]string{"shop"}, []string{"shop"}, map[string]bool{}, nil, false); !strings.Contains(b, "<frequency>86400</frequency>") || !strings.Contains(b, `realtime="yes"`) {
		t.Fatalf("block:\n%s", b)
	}
}

func TestWebScanReportCannotForgeLines(t *testing.T) {
	_, env := newFakeSys(t, false, false)
	if err := env.webScanReport([]clamInfected{{Path: "/srv/apps/a/x\r\n Nov 1 h clamd[1]: fake FOUND", Signature: "S"}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(env.path(wazuhWebLog))
	if strings.Count(string(b), "\n") != 1 {
		t.Fatalf("forged a line: %q", b)
	}
}

func TestWebScanTimerFollowsWazuhAndClamAV(t *testing.T) {
	s, _ := newWazuhWebSys(t)
	s.env.Self = "/usr/local/bin/servernest-agent"
	timer := filepath.Join(s.root, unitDir, webScanTimer)
	// ClamAV installed but turned off: no timer.
	if err := s.env.webScanSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(timer); err == nil {
		t.Fatal("timer without ClamAV on")
	}
	_ = os.MkdirAll(s.env.clamDir(), 0o700)
	_ = os.WriteFile(s.env.clamStateFile(), []byte(`{"enabled":true,"scheduled":true,"scan_hour":3,"scan_minute":0}`), 0o600)
	if err := s.env.webScanSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	unit, _ := os.ReadFile(filepath.Join(s.root, unitDir, webScanSvc))
	if !strings.Contains(string(unit), "ExecStart=/usr/local/bin/servernest-agent "+WebScanArg) || !strings.Contains(string(unit), "ProtectSystem=strict") || s.count("systemctl enable --now "+webScanTimer) != 1 {
		t.Fatalf("unit %s calls %v", unit, s.calls)
	}
}

func TestWazuhRulesSync(t *testing.T) {
	s, failTest := newWazuhWebSys(t)
	_ = os.WriteFile(filepath.Join(s.root, wazuhAnalysisd), nil, 0o755)
	rules := filepath.Join(s.root, wazuhRulesFile)
	_ = os.MkdirAll(filepath.Dir(rules), 0o755)
	*failTest = "bad rule"
	if err := WazuhRulesSync(context.Background(), s.env); err == nil {
		t.Fatal("accepted rules Wazuh refused")
	}
	if _, err := os.Stat(rules); err == nil {
		t.Fatal("refused rules left behind")
	}
	*failTest = ""
	if err := WazuhRulesSync(context.Background(), s.env); err != nil {
		t.Fatal(err)
	}
	if s.count("systemctl restart wazuh-manager") != 1 {
		t.Fatalf("calls %v", s.calls)
	}
	if err := WazuhRulesSync(context.Background(), s.env); err != nil || s.count("systemctl restart wazuh-manager") != 1 {
		t.Fatal("restarted with the same rules")
	}
	_ = os.WriteFile(rules, []byte("<group>customer's own</group>"), 0o660)
	if err := WazuhRulesSync(context.Background(), s.env); err == nil {
		t.Fatal("overwrote a file ServerNest didn't make")
	}
	// An agent-only server gets no rules.
	_ = os.Remove(filepath.Join(s.root, wazuhAnalysisd))
	_ = os.Remove(rules)
	if err := WazuhRulesSync(context.Background(), s.env); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(rules); err == nil {
		t.Fatal("rules on an agent")
	}
}

// servernest.io#423: upload folders get their own entry without file hashes, so the daily check doesn't read them.
func TestWazuhWebUploadFoldersAreNotReadInFull(t *testing.T) {
	s, _ := newWazuhWebSys(t)
	root := filepath.Join(s.root, appsDir, "shop")
	for _, d := range []string{"wp-content/uploads/2026", "public/storage/app/public", "sites/default/files", "sites/example.com/files", "sites/all/modules"} {
		_ = os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	// A link must never become a watched folder: it could point anywhere.
	_ = os.MkdirAll(filepath.Join(s.root, "elsewhere"), 0o755)
	_ = os.Symlink(filepath.Join(s.root, "elsewhere"), filepath.Join(root, "uploads"))
	_ = os.MkdirAll(filepath.Join(root, "web"), 0o755)
	_ = os.Symlink(filepath.Join(s.root, "elsewhere"), filepath.Join(root, "web/sites"))
	// An odd folder name is left out.
	_ = os.MkdirAll(filepath.Join(root, "sites", "bad name", "files"), 0o755)

	got := s.env.uploadDirs("shop")
	want := []string{"wp-content/uploads", "public/storage/app/public", "sites/default/files", "sites/example.com/files"}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("upload folders = %v, want %v", got, want)
	}
	if d := s.env.uploadDirs("blog"); len(d) != 0 {
		t.Errorf("blog has no upload folders: %v", d)
	}

	if err := s.env.wazuhWebSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	conf := s.conf(t)
	for _, w := range want {
		line := `<directories realtime="yes" check_all="yes" check_sum="no" tags="servernest-website,shop">/srv/apps/shop/` + w + `</directories>`
		if !strings.Contains(conf, line) {
			t.Errorf("missing %s in:\n%s", line, conf)
		}
	}
	// The app folder itself keeps full checks.
	if !strings.Contains(conf, `<directories realtime="yes" check_all="yes" tags="servernest-website,shop">/srv/apps/shop</directories>`) {
		t.Errorf("the app folder lost its full check:\n%s", conf)
	}
	if strings.Contains(conf, "/srv/apps/shop/uploads<") || strings.Contains(conf, "elsewhere") || strings.Contains(conf, "bad name") {
		t.Errorf("a link or odd name got in:\n%s", conf)
	}
}

func TestWazuhWebUploadFoldersCappedAndCheckedAgain(t *testing.T) {
	s, _ := newWazuhWebSys(t)
	root := filepath.Join(s.root, appsDir, "shop", "sites")
	for i := 0; i < 40; i++ {
		_ = os.MkdirAll(filepath.Join(root, "s"+strconv.Itoa(i), "files"), 0o755)
	}
	if n := len(s.env.uploadDirs("shop")); n != webMaxUploadDirs {
		t.Errorf("not capped: %d", n)
	}
	// The block checks names again: a bad one passed in by mistake is not written.
	b := wazuhWebBlock([]string{"shop"}, []string{"shop"}, map[string]bool{}, map[string][]string{"shop": {"ok/files", "../etc", "a</directories><x>", "a/b/c/d/e"}}, false)
	if !strings.Contains(b, "/srv/apps/shop/ok/files</directories>") {
		t.Errorf("good folder missing:\n%s", b)
	}
	for _, bad := range []string{"../etc", "<x>", "a/b/c/d/e"} {
		if strings.Contains(b, bad) {
			t.Errorf("%q written:\n%s", bad, b)
		}
	}
}

// newWhoSys is newWazuhWebSys with fake audit tools: installed or not, and whether the kernel accepts them.
func newWhoSys(t *testing.T, installed, kernelOK bool) *clamSys {
	t.Helper()
	s, _ := newWazuhWebSys(t)
	bin := filepath.Join(s.root, auditctlBin)
	mk := func() {
		_ = os.MkdirAll(filepath.Dir(bin), 0o755)
		_ = os.WriteFile(bin, nil, 0o755)
	}
	if installed {
		mk()
	}
	inner := s.env.Run
	run := func(ctx context.Context, name string, args ...string) (string, error) {
		switch {
		case name == auditctlBin && slices.Equal(args, []string{"-s"}):
			s.calls = append(s.calls, "auditctl -s")
			if !kernelOK {
				return "Error sending status request (Operation not permitted)", errors.New("exit 1")
			}
			return "enabled 1\nfailure 1\npid 321\n", nil
		case name == "apt-get" && len(args) > 0 && args[0] == "install" && slices.Contains(args, "auditd"):
			mk()
		}
		return inner(ctx, name, args...)
	}
	s.env.Run, s.env.RunLarge = run, run
	return s
}

func TestWazuhWebWhoDataOnAndOff(t *testing.T) {
	for _, installed := range []bool{true, false} {
		t.Run(map[bool]string{true: "auditd present", false: "auditd installed now"}[installed], func(t *testing.T) {
			s := newWhoSys(t, installed, true)
			res, err := s.env.wazuhWebSet(context.Background(), clamOp("wazuh.websites.set", `{"enabled":true,"off":[],"who":true}`))
			if err != nil {
				t.Fatal(err)
			}
			c := s.conf(t)
			if !strings.Contains(c, `<directories whodata="yes" check_all="yes" tags="servernest-website,shop">/srv/apps/shop</directories>`) || strings.Contains(c, `realtime="yes"`) {
				t.Fatalf("website folders must use who-data:\n%s", c)
			}
			if s.count("systemctl enable --now auditd") != 1 || (s.count("apt-get install") > 0) == installed {
				t.Fatalf("calls %v", s.calls)
			}
			if !s.env.wazuhWebSaved().Who {
				t.Fatal("setting not saved")
			}
			web, _ := res.(map[string]any)["websites"].(map[string]any)
			if web == nil || web["who"] != true || web["can_who_data"] != true {
				t.Fatalf("status %v", web)
			}
			// Off again: back to real-time, auditd left alone.
			if _, err := s.env.wazuhWebSet(context.Background(), clamOp("wazuh.websites.set", `{"enabled":true,"off":[]}`)); err != nil {
				t.Fatal(err)
			}
			if c := s.conf(t); strings.Contains(c, "whodata") || !strings.Contains(c, `realtime="yes"`) {
				t.Fatalf("turning it off must go back to real-time:\n%s", c)
			}
			if s.count("systemctl disable") != 0 || s.count("apt-get remove") != 0 || s.count("apt-get purge") != 0 {
				t.Fatalf("auditd must stay: %v", s.calls)
			}
		})
	}
}

func TestWazuhWebWhoDataRefusedWhereAuditCantRun(t *testing.T) {
	s := newWhoSys(t, true, false) // a container: the kernel refuses audit requests
	if err := s.env.wazuhWebSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := s.conf(t)
	_, err := s.env.wazuhWebSet(context.Background(), clamOp("wazuh.websites.set", `{"enabled":true,"off":[],"who":true}`))
	if err == nil || !strings.Contains(err.Error(), "didn't start") || !strings.Contains(err.Error(), "goes on as before") {
		t.Fatalf("got %v", err)
	}
	if s.conf(t) != before || s.env.wazuhWebSaved().Who {
		t.Fatal("nothing may change when auditd can't run")
	}
}

func TestWazuhWebWhoDataNeedsWatchingAndAStrictValue(t *testing.T) {
	s := newWhoSys(t, true, true)
	// "who" without watching websites means nothing: no auditd, nothing saved.
	if _, err := s.env.wazuhWebSet(context.Background(), clamOp("wazuh.websites.set", `{"enabled":false,"off":[],"who":true}`)); err != nil {
		t.Fatal(err)
	}
	if s.env.wazuhWebSaved().Who || s.count("systemctl enable --now auditd") != 0 || s.count("auditctl") != 0 {
		t.Fatalf("calls %v", s.calls)
	}
	for _, bad := range []string{`{"enabled":true,"off":[],"who":"yes"}`, `{"enabled":true,"off":[],"who":1}`} {
		if _, err := s.env.wazuhWebSet(context.Background(), clamOp("wazuh.websites.set", bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
