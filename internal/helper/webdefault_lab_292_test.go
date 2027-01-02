// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build labweb

package helper

// Lab-only proof for the #280 follow-ups (servernest.io#292), on a real system in a
// throwaway container (infrastructure/testlab/run-webdefault-292.sh):
//
//	go test -c -tags labweb -o webtry ./internal/helper
//	SN_LAB_WEB=1 SN_LAB_STACK=nginx SN_LAB_292=delete ./webtry -test.run TestLab292 -test.v
//
// SN_LAB_292 picks the part:
//
//	delete  item 3: delete the only HTTPS app, then the last app. Port 443 must close
//	        (Nginx stacks) and our Nginx file must go; no app leaks on the way.
//	switch  item 1: switch Nginx -> Nginx in front of Apache while the Nginx default
//	        site fails its config test (a fault put in front of `nginx -t`). Only the
//	        Nginx part may be left out; Apache's default stays and its own site stays off.
//	        Then Apache alone with Apache's default failing: the change must roll back.
//	hash    item 4: a hand-made file holds 443 as default_server behind
//	        `return 301 https://.../#top;` on the same line. It must be seen, so no
//	        second default_server is added and nothing is "left out".
//
// Item 2 (warnings in the result) is checked along the way: each part reads the
// operation's default-site list.

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLab292(t *testing.T) {
	if os.Getenv("SN_LAB_WEB") != "1" {
		t.Skip("lab only")
	}
	if HasZypper("/") {
		UseSUSELayout()
	} else if !HasAPT("/") {
		UseRHELLayout()
	}
	ctx := context.Background()
	stack := os.Getenv("SN_LAB_STACK")
	if stack == "" {
		stack = stackNginx
	}
	var fault func(name string, args []string) bool // true: this command fails (lab fault injection)
	run := func(ctx context.Context, name string, args ...string) (string, error) {
		if fault != nil && fault(name, args) {
			t.Logf("lab fault: %s %s fails", name, strings.Join(args, " "))
			return "lab fault: config test failed", errLabFault
		}
		out, err := SystemExecLarge(ctx, name, args...)
		if err != nil {
			t.Logf("$ %s %s -> %v\n%s", name, strings.Join(args, " "), err, labTail(out))
		}
		return out, err
	}
	env := &AppEnv{Run: run, RunLarge: SystemExecLarge, StateDir: "/var/lib/servernest-labweb", Lookup: LookupUser}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "PRETTY_NAME=") {
				t.Logf("system: %s, stack: %s, part: %s", strings.Trim(l[12:], `"`), stack, os.Getenv("SN_LAB_292"))
			}
		}
	}
	op := func(h string, typ, payload string) []string {
		t.Helper()
		octx, notes := withSiteNotes(ctx)
		actions := AppActions(env)
		if strings.HasPrefix(typ, "web.stack") {
			actions = StackActions(env)
		}
		if _, err := actions[typ](octx, phpOp(typ, payload)); err != nil {
			t.Fatalf("%s %s: %v", h, typ, err)
		}
		list, set := notes.result()
		t.Logf("| %s | default_site set=%v: %q |", h, set, list)
		return list
	}
	if os.Getenv("SN_LAB_292") != "switch" && stack != stackNginx {
		op("set up", "web.stack.set", `{"stack":"`+stack+`"}`)
	}

	switch os.Getenv("SN_LAB_292") {
	case "delete":
		lab292Delete(ctx, t, env, stack, op)
	case "switch":
		lab292Switch(ctx, t, env, &fault)
	case "hash":
		lab292Hash(ctx, t, env, op)
	default:
		t.Fatal("SN_LAB_292 must be delete, switch or hash")
	}
}

type labFaultError struct{}

func (labFaultError) Error() string { return "lab fault" }

var errLabFault = labFaultError{}

// lab292Apps makes alpha (HTTPS) and beta (HTTP only).
func lab292Apps(ctx context.Context, t *testing.T, env *AppEnv, stack string, op func(h, typ, payload string) []string) {
	t.Helper()
	for _, a := range labApps {
		op("create "+a.name, "app.create", `{"name":"`+a.name+`","domain":"`+a.domain+`","runtime":"static"}`)
	}
	ver, _ := env.Run(ctx, "nginx", "-v")
	rec, err := env.readApp("alpha")
	if err != nil {
		t.Fatal(err)
	}
	labCert(t, filepath.Join(letsencrypt, "live", certName("alpha")), "alpha.lab.test")
	rec.SSL = &appSSL{HTTP2Directive: stackUsesNginx(stack) && nginxHTTP2Directive(ver)}
	labRewrite(ctx, t, env, rec)
	if err := env.saveApp(rec); err != nil {
		t.Fatal(err)
	}
	labWaitCert(t, "alpha.lab.test")
}

func labWaitCert(t *testing.T, domain string) {
	t.Helper()
	for i := 0; i < 30 && !strings.Contains(labProbe("127.0.0.1:443", true, domain, domain, false).cert, domain); i++ {
		time.Sleep(500 * time.Millisecond)
	}
}

// labPort443Open says whether anything accepts a connection on 127.0.0.1:443.
func labPort443Open() bool {
	c, err := net.DialTimeout("tcp", "127.0.0.1:443", 2*time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// labWait443 waits up to 15 s for port 443 to reach the wanted state (a reload lands late).
func labWait443(want bool) bool {
	for i := 0; i < 30; i++ {
		if labPort443Open() == want {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

func lab292Delete(ctx context.Context, t *testing.T, env *AppEnv, stack string, op func(h, typ, payload string) []string) {
	lab292Apps(ctx, t, env, stack, op)
	ours := filepath.Join(nginxAvail, nginxDefaultSite)
	if stackUsesNginx(stack) {
		b, _ := os.ReadFile(ours)
		if !strings.Contains(string(b), "443") {
			t.Fatalf("before the delete our default site has no 443:\n%s", b)
		}
	}
	if !labPort443Open() {
		t.Fatal("before the delete nothing listens on 443")
	}
	op("delete alpha (the only HTTPS app)", "app.delete", `{"name":"alpha"}`)
	ip := labIP(t)
	if stackUsesNginx(stack) {
		b, _ := os.ReadFile(ours)
		t.Logf("| our Nginx default after deleting alpha | %s |", strings.Join(strings.Fields(lab292Listens(string(b))), " "))
		if strings.Contains(string(b), "443") {
			t.Errorf("our default site keeps 443 after the only HTTPS app went:\n%s", b)
		}
		if !labWait443(false) {
			t.Errorf("port 443 still open after the only HTTPS app went")
		}
	}
	t.Logf("| port 443 open after deleting alpha | %v |", labPort443Open())
	for _, p := range []struct {
		name, addr, host string
		want             bool
	}{
		{"HTTP beta.lab.test", "127.0.0.1:80", "beta.lab.test", true},
		{"HTTP unknown Host", "127.0.0.1:80", "unknown.lab.test", false},
		{"HTTP bare IP", ip + ":80", ip, false},
	} {
		res := labProbe(p.addr, false, "", p.host, false)
		t.Logf("| %s | %s | %s |", p.name, res.answer, res.page)
		if got := strings.Contains(res.body, "beta.lab.test is ready"); got != p.want {
			if p.want {
				t.Errorf("%s: beta did not answer (%s)", p.name, res.answer)
			} else {
				t.Errorf("%s: beta.lab.test leaked (%s)", p.name, res.answer)
			}
		}
	}
	if !stackUsesNginx(stack) {
		res := labProbe("127.0.0.1:443", true, "unknown.lab.test", "unknown.lab.test", false)
		t.Logf("| HTTPS unknown SNI (Apache) | %s | %s |", res.answer, res.cert)
		if strings.Contains(res.body, "lab.test is ready") || strings.Contains(res.cert, "lab.test") {
			t.Errorf("HTTPS unknown SNI leaked an app: %s %s", res.answer, res.cert)
		}
	}
	op("delete beta (the last app)", "app.delete", `{"name":"beta"}`)
	for _, p := range nginxDefaultPaths() {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s left after the last app went", p)
		}
	}
	if stackUsesNginx(stack) {
		if out, err := env.Run(ctx, "nginx", "-t"); err != nil {
			t.Errorf("nginx -t after the last delete: %s", labTail(out))
		}
		if stack == stackNginx && !labWait443(false) {
			t.Error("port 443 open after the last app went")
		}
	}
	if stackUsesApache(stack) {
		if _, err := os.Lstat(filepath.Join(apacheEnable, apacheDefaultSite)); err != nil {
			t.Errorf("Apache's default site went with the last app: %v", err)
		}
	}
	t.Logf("| after the last delete: our Nginx file gone, port 443 open | %v |", labPort443Open())
}

func lab292Listens(c string) string {
	var out []string
	for _, l := range strings.Split(c, "\n") {
		if strings.Contains(l, "listen") {
			out = append(out, strings.TrimSpace(l))
		}
	}
	return strings.Join(out, " ")
}

func lab292Switch(ctx context.Context, t *testing.T, env *AppEnv, fault *func(string, []string) bool) {
	op := func(h, typ, payload string) ([]string, error) {
		octx, notes := withSiteNotes(ctx)
		actions := AppActions(env)
		if strings.HasPrefix(typ, "web.stack") {
			actions = StackActions(env)
		}
		_, err := actions[typ](octx, phpOp(typ, payload))
		list, _ := notes.result()
		t.Logf("| %s | err=%v | default_site: %q |", h, err, list)
		return list, err
	}
	mustOp := func(h, typ, payload string) []string {
		t.Helper()
		l, err := op(h, typ, payload)
		if err != nil {
			t.Fatalf("%s: %v", h, err)
		}
		return l
	}
	lab292Apps(ctx, t, env, stackNginx, func(h, typ, payload string) []string { return mustOp(h, typ, payload) })

	// A server from before #280: no Nginx default yet. The new one fails its test
	// during the switch; Apache's must stay in place.
	nginxDef := filepath.Join(nginxEnable, nginxDefaultSite)
	for _, p := range nginxDefaultPaths() {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := env.Run(ctx, "systemctl", "reload", "nginx"); err != nil {
		t.Fatalf("reload without the default site: %s", labTail(out))
	}
	*fault = func(name string, args []string) bool {
		_, err := os.Lstat(nginxDef)
		return name == "nginx" && len(args) == 1 && args[0] == "-t" && err == nil
	}
	list := mustOp("switch to nginx-apache, Nginx default failing", "web.stack.set", `{"stack":"`+stackCombined+`"}`)
	*fault = nil
	if s, _ := env.webStack(); s != stackCombined {
		t.Fatalf("stack = %s, want %s", s, stackCombined)
	}
	if !strings.Contains(strings.Join(list, " "), "was left out") {
		t.Errorf("no left-out warning in the result: %q", list)
	}
	if _, err := os.Lstat(nginxDef); err == nil {
		t.Error("the failing Nginx default site stayed")
	}
	if l, err := os.Readlink(filepath.Join(apacheEnable, apacheDefaultSite)); err != nil || l != filepath.Join(apacheAvail, apacheDefaultSite) {
		t.Errorf("Apache's default site was dropped: %q %v", l, err)
	}
	if _, err := os.Lstat(filepath.Join(apacheEnable, apacheDistroSite)); err == nil {
		t.Error("Apache's own 000-default.conf came back")
	}
	if out, err := env.Run(ctx, "apache2ctl", "configtest"); err != nil {
		t.Errorf("apache2ctl configtest: %s", labTail(out))
	}
	// The daily status keeps telling the owner until the Nginx part is back (item 2).
	st := env.DefaultSiteWarnings(ctx, stackCombined)
	t.Logf("| status after the switch | %q |", st)
	if !strings.Contains(strings.Join(st, " "), defaultMissingWarning) {
		t.Errorf("status does not say the default site is missing: %q", st)
	}
	// The fault is gone; the helper's next start (or app change) puts it back.
	if _, err := env.RepairDefaultSite(ctx); err != nil {
		t.Fatalf("repair after the fault: %v", err)
	}
	time.Sleep(time.Second)
	if st := env.DefaultSiteWarnings(ctx, stackCombined); strings.Contains(strings.Join(st, " "), defaultMissingWarning) {
		t.Errorf("status still says missing after the repair: %q", st)
	}
	lab292Probe(t, "after the switch and repair")

	// Apache alone, with Apache's default failing its test: the change rolls back.
	apDef := filepath.Join(apacheAvail, apacheDefaultSite)
	*fault = func(name string, args []string) bool {
		b, _ := os.ReadFile(apDef)
		return name == "apache2ctl" && len(args) == 1 && args[0] == "configtest" && strings.Contains(string(b), "*:443")
	}
	_, err := op("switch to apache, Apache default failing", "web.stack.set", `{"stack":"`+stackApache+`"}`)
	*fault = nil
	if err == nil || !strings.Contains(err.Error(), "put back") {
		t.Errorf("switch with a failing Apache default = %v, want a roll-back", err)
	}
	if s, _ := env.webStack(); s != stackCombined {
		t.Errorf("stack after the roll-back = %s, want %s", s, stackCombined)
	}
	lab292Probe(t, "after the roll-back")
}

// lab292Probe checks both apps answer and unknown names get neither app.
func lab292Probe(t *testing.T, when string) {
	t.Helper()
	labWaitCert(t, "alpha.lab.test")
	ip := labIP(t)
	for _, p := range []struct {
		name            string
		tls             bool
		addr, sni, host string
		want            string
	}{
		{"HTTP alpha", false, "127.0.0.1:80", "", "alpha.lab.test", "alpha.lab.test"},
		{"HTTPS alpha", true, "127.0.0.1:443", "alpha.lab.test", "alpha.lab.test", "alpha.lab.test"},
		{"HTTP beta", false, "127.0.0.1:80", "", "beta.lab.test", "beta.lab.test"},
		{"HTTP unknown Host", false, "127.0.0.1:80", "", "unknown.lab.test", ""},
		{"HTTP bare IP", false, ip + ":80", "", ip, ""},
		{"HTTPS unknown SNI", true, "127.0.0.1:443", "unknown.lab.test", "unknown.lab.test", ""},
	} {
		res := labProbe(p.addr, p.tls, p.sni, p.host, false)
		t.Logf("| %s: %s | %s | %s | %s |", when, p.name, res.answer, res.cert, res.page)
		if p.want != "" {
			if !strings.Contains(res.body, p.want+" is ready") {
				t.Errorf("%s: %s did not answer (%s)", when, p.name, res.answer)
			}
			continue
		}
		if strings.Contains(res.body, "lab.test is ready") || strings.Contains(res.cert, "alpha.lab.test") {
			t.Errorf("%s: %s leaked an app (%s, %s)", when, p.name, res.answer, res.cert)
		}
	}
}

func lab292Hash(ctx context.Context, t *testing.T, env *AppEnv, op func(h, typ, payload string) []string) {
	// A hand-made site, set up outside ServerNest, that holds 443 as default_server
	// on the same line as a redirect with a # in its URL.
	if err := env.ensureStack(ctx, false); err != nil { // installs Nginx, as the first app would
		t.Fatalf("installing Nginx: %v", err)
	}
	dir := "/etc/nginx/conf.d"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	labCert(t, "/etc/lab-hash", "hash.lab.test")
	conf := filepath.Join(dir, "lab-hash.conf")
	body := "server { return 301 https://hash.lab.test/#top; listen 443 ssl default_server;\n" +
		"    ssl_certificate /etc/lab-hash/fullchain.pem;\n    ssl_certificate_key /etc/lab-hash/privkey.pem;\n}\n"
	if err := os.WriteFile(conf, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := env.Run(ctx, "systemctl", "reload-or-restart", "nginx"); err != nil {
		t.Fatalf("nginx with the hand-made site: %s", labTail(out))
	}
	list := op("create alpha", "app.create", `{"name":"alpha","domain":"alpha.lab.test","runtime":"static"}`)
	all := strings.Join(list, " ")
	if !strings.Contains(all, "Port 443: "+conf) {
		t.Errorf("the hand-made 443 default_server was not seen: %q", list)
	}
	if strings.Contains(all, "left out") {
		t.Errorf("a second default_server was added and failed the test: %q", list)
	}
	b, _ := os.ReadFile(filepath.Join(nginxAvail, nginxDefaultSite))
	t.Logf("| our Nginx default | %s |", lab292Listens(string(b)))
	if strings.Contains(string(b), "443") {
		t.Errorf("our default site took 443 next to the hand-made one:\n%s", b)
	}
	if out, err := env.Run(ctx, "nginx", "-t"); err != nil {
		t.Errorf("nginx -t: %s", labTail(out))
	}
	res := labProbe("127.0.0.1:443", true, "unknown.lab.test", "unknown.lab.test", false)
	t.Logf("| HTTPS unknown SNI | %s | %s | %s |", res.answer, res.cert, res.page)
}
