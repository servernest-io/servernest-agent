// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

// Follow-ups to the default site for unknown names (servernest.io#292).

// withNginxFromDisk makes `nginx -T` show base plus every file in sites-enabled as
// it is on disk now, so the dump follows apps being created and deleted. ss shows
// Nginx on every socket.
func withNginxFromDisk(f *fakeSys, env *AppEnv, base string) {
	listenSettle = 0
	run := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := run(ctx, name, args...)
		if err != nil {
			return out, err
		}
		switch name + " " + strings.Join(args, " ") {
		case "nginx -v":
			return "nginx version: nginx/1.26.3\n", nil
		case "nginx -T":
			var b strings.Builder
			b.WriteString(base)
			ents, _ := os.ReadDir(filepath.Join(f.root, nginxEnable))
			names := make([]string, 0, len(ents))
			for _, e := range ents {
				names = append(names, e.Name())
			}
			sort.Strings(names)
			for _, n := range names {
				c, err := os.ReadFile(filepath.Join(f.root, nginxAvail, n))
				if err != nil {
					continue
				}
				b.WriteString("# configuration file " + filepath.Join(nginxEnable, n) + ":\n" + string(c))
			}
			return b.String(), nil
		case "ss -H -ltnp":
			return ssListening("4:80", "6:80", "4:443", "6:443"), nil
		}
		return out, err
	}
}

// --- Item 4: a # inside a word ---

func TestNginxStatements(t *testing.T) {
	tests := []struct {
		name string
		text string
		want [][]string
	}{
		{name: "# in a URL is not a comment", text: "return 301 https://x/#a; listen 443;",
			want: [][]string{{"return", "301", "https://x/#a"}, {"listen", "443"}}},
		{name: "# at the start of a word is", text: "listen 80; #listen 443;\nlisten 8080;",
			want: [][]string{{"listen", "80"}, {"listen", "8080"}}},
		{name: "# right after a brace or semicolon is", text: "server {#c\nlisten 80;#c\n}",
			want: [][]string{{"server"}, {"listen", "80"}}},
		{name: "quotes come off, ; inside stays", text: `add_header X "a;b # c"; listen '[::]:443';`,
			want: [][]string{{"add_header", "X", "a;b # c"}, {"listen", "[::]:443"}}},
		{name: "quote inside a word is a character", text: "set $a it's; listen 80;",
			want: [][]string{{"set", "$a", "it's"}, {"listen", "80"}}},
		{name: "escaped quote inside quotes", text: `add_header X "a\";listen 81;"; listen 80;`,
			want: [][]string{{"add_header", "X", `a";listen 81;`}, {"listen", "80"}}},
		{name: "empty quoted word", text: `return 200 "";`, want: [][]string{{"return", "200", ""}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := nginxStatements(tc.text)
			if !slices.EqualFunc(got, tc.want, func(a, b []string) bool { return slices.Equal(a, b) }) {
				t.Errorf("nginxStatements(%q) = %q, want %q", tc.text, got, tc.want)
			}
		})
	}
}

func TestDefaultSiteSeesListenAfterHashInURL(t *testing.T) {
	// The redirect's # hid the listen behind it, so a second default_server on 443
	// was added and nginx -t failed for every operation.
	dump := "# configuration file /etc/nginx/conf.d/redirect.conf:\nserver { return 301 https://example.com/#top; listen 443 ssl default_server; }\n" + rockyDump
	_, env := newFakeSys(t, true, true)
	d := env.planDefaultSite(stackNginx, nginxFacts{version: "nginx/1.26.3", dump: dump, ok: true}, nil, false)
	if slices.Contains(d.listens, "4:443") {
		t.Errorf("default site takes 443, which redirect.conf already holds: %v", d.listens)
	}
	if !strings.Contains(strings.Join(d.warnings, " "), "Port 443: /etc/nginx/conf.d/redirect.conf") {
		t.Errorf("warnings = %v", d.warnings)
	}
}

// --- Item 3: app delete ---

func TestDeleteLastAppRemovesNginxDefault(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	withNginxFromDisk(f, env, rockyDump)
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.com","runtime":"static"}`)); err != nil {
		t.Fatal(err)
	}
	if defaultFile(f) == "" {
		t.Fatal("no default site after the first app")
	}
	f.calls = nil
	ctx, notes := withSiteNotes(context.Background())
	if _, err := AppActions(env)["app.delete"](ctx, appOp(`{"name":"shop"}`)); err != nil {
		t.Fatal(err)
	}
	for _, p := range nginxDefaultPaths() {
		if f.exists(p) {
			t.Errorf("%s is still there after the last app went", p)
		}
	}
	if !contains(f.calls, "nginx -t") || !contains(f.calls, "systemctl reload nginx") {
		t.Errorf("default site removed without a config test and reload: %v", f.calls)
	}
	// The server page's notice is cleared.
	if list, set := notes.result(); !set || len(list) != 0 {
		t.Errorf("notes = %v, %v; want an empty list", list, set)
	}
}

func TestDeleteAppDropsPortOnlyItHad(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	withNginxFromDisk(f, env, rockyDump)
	for _, n := range []string{"shop", "blog"} {
		if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"`+n+`","domain":"`+n+`.example.com","runtime":"static"}`)); err != nil {
			t.Fatal(err)
		}
	}
	// shop has HTTPS: its config listens on 443, so the default site takes 443 too.
	if err := os.WriteFile(filepath.Join(f.root, nginxAvail, siteFile("shop")), []byte("server { listen 80; listen 443 ssl; server_name shop.example.com; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := env.RepairDefaultSite(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := defaultFile(f); !strings.Contains(c, "listen 443 ssl default_server;") {
		t.Fatalf("default site before the delete:\n%s", c)
	}
	if _, err := AppActions(env)["app.delete"](context.Background(), appOp(`{"name":"shop"}`)); err != nil {
		t.Fatal(err)
	}
	c := defaultFile(f)
	if strings.Contains(c, "443") {
		t.Errorf("default site keeps 443 open after the only HTTPS app went:\n%s", c)
	}
	if !strings.Contains(c, "listen 80 default_server;") {
		t.Errorf("default site lost port 80 while blog still uses it:\n%s", c)
	}
}

func TestDeleteAppDefaultSiteFailureIsAWarning(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	withNginxFromDisk(f, env, rockyDump)
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.com","runtime":"static"}`)); err != nil {
		t.Fatal(err)
	}
	f.failAlso = "nginx -t"
	ctx, notes := withSiteNotes(context.Background())
	if _, err := AppActions(env)["app.delete"](ctx, appOp(`{"name":"shop"}`)); err != nil {
		t.Fatalf("delete failed because of the default site: %v", err)
	}
	if defaultFile(f) == "" {
		t.Error("default site not put back after its config test failed")
	}
	if list, _ := notes.result(); !strings.Contains(strings.Join(list, " "), "could not be updated") {
		t.Errorf("notes = %v", list)
	}
}

func TestRepairDefaultSiteWithoutAppsRemovesLeftover(t *testing.T) {
	// The last app was deleted by an older agent: our file stayed, holding 443.
	f, env := newFakeSys(t, true, true)
	withNginxFromDisk(f, env, rockyDump)
	if err := os.WriteFile(filepath.Join(f.root, nginxAvail, nginxDefaultSite), []byte(nginxDefault([]string{"4:80", "4:443"}, true)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(nginxAvail, nginxDefaultSite), filepath.Join(f.root, nginxEnable, nginxDefaultSite)); err != nil {
		t.Fatal(err)
	}
	if _, err := env.RepairDefaultSite(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, p := range nginxDefaultPaths() {
		if f.exists(p) {
			t.Errorf("%s left on a server without apps", p)
		}
	}
	if !contains(f.calls, "systemctl reload nginx") {
		t.Errorf("not reloaded: %v", f.calls)
	}
}

// --- Item 1: stack change fallback ---

func TestStackSetFallbackKeepsApacheDefault(t *testing.T) {
	f, env := stackFake(t)
	for _, p := range nginxDefaultPaths() {
		if err := os.Remove(filepath.Join(f.root, p)); err != nil {
			t.Fatal(err)
		}
	}
	withNginx(env, "1.26.3", rockyDump, "")
	failTestWithDefault(f, env)
	ctx, notes := withSiteNotes(context.Background())
	if _, err := StackActions(env)["web.stack.set"](ctx, stackOp("web.stack.set", `{"stack":"`+stackCombined+`"}`)); err != nil {
		t.Fatal(err)
	}
	if f.exists(filepath.Join(nginxEnable, nginxDefaultSite)) {
		t.Error("the Nginx default site that failed the test stayed")
	}
	// Only the Nginx part was put back: Apache's own site stays off and ours stays on.
	if f.exists(filepath.Join(apacheEnable, apacheDistroSite)) {
		t.Error("Apache's own 000-default.conf came back with the fallback")
	}
	if l, err := os.Readlink(filepath.Join(f.root, apacheEnable, apacheDefaultSite)); err != nil || l != filepath.Join(apacheAvail, apacheDefaultSite) {
		t.Errorf("Apache's default site was dropped by the fallback: %q %v", l, err)
	}
	if list, _ := notes.result(); !strings.Contains(strings.Join(list, " "), "was left out") {
		t.Errorf("notes = %v, want the left-out warning", list)
	}
}

// --- Item 2: warnings reach the log and the result ---

func TestAppOperationNotesDefaultSiteWarnings(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	withNginx(env, "1.26.3", rockyDump, "")
	failTestWithDefault(f, env)
	ctx, notes := withSiteNotes(context.Background())
	if _, err := AppActions(env)["app.create"](ctx, appOp(`{"name":"shop","domain":"shop.example.com","runtime":"static"}`)); err != nil {
		t.Fatal(err)
	}
	list, set := notes.result()
	if !set || !strings.Contains(strings.Join(list, " "), "The default site for unknown names was left out") {
		t.Errorf("notes = %v, %v", list, set)
	}
	// A clean change still sets the list, so an old notice is cleared.
	f2, env2 := newFakeSys(t, true, true)
	withNginx(env2, "1.26.3", rockyDump, "")
	_ = f2
	ctx2, notes2 := withSiteNotes(context.Background())
	if _, err := AppActions(env2)["app.create"](ctx2, appOp(`{"name":"shop","domain":"shop.example.com","runtime":"static"}`)); err != nil {
		t.Fatal(err)
	}
	if list, set := notes2.result(); !set || len(list) != 0 {
		t.Errorf("clean create: notes = %v, %v; want an empty, set list", list, set)
	}
}

func TestSiteNotes(t *testing.T) {
	var none *siteNotes
	none.add("x") // outside an operation: nothing happens
	if l, set := none.result(); set || l != nil {
		t.Errorf("nil notes = %v, %v", l, set)
	}
	if siteNotesFrom(context.Background()) != nil {
		t.Error("notes without withSiteNotes")
	}
	_, n := withSiteNotes(context.Background())
	for i := 0; i < 30; i++ {
		n.add("a", "", "b", strings.Repeat("c", i))
	}
	l, _ := n.result()
	if len(l) != siteNotesMax || l[0] != "a" || l[1] != "b" {
		t.Errorf("notes = %v", l)
	}
	// The result only gets the key when it is a map without it.
	if out := withDefaultSite(map[string]any{"name": "x"}, nil).(map[string]any); out["default_site"] == nil {
		t.Error("map result without default_site")
	}
	if out := withDefaultSite(map[string]any{"default_site": []string{"keep"}}, []string{"new"}).(map[string]any); out["default_site"].([]string)[0] != "keep" {
		t.Error("an existing default_site was replaced")
	}
	if out := withDefaultSite("text", []string{"x"}); out != "text" {
		t.Errorf("non-map result changed: %v", out)
	}
}

func TestServerSendsDefaultSiteWarnings(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	j, err := ops.OpenJournal(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	const warning = "Port 80: /etc/nginx/sites-enabled/default answers names no app uses."
	handlers := map[string]ops.Handler{
		"app.ssl.enable": func(ctx context.Context, _ *ops.Operation) (any, error) {
			siteNotesFrom(ctx).add(warning)
			return map[string]any{"name": "shop"}, nil
		},
		"system.reboot": func(context.Context, *ops.Operation) (any, error) {
			return map[string]any{"ok": true}, nil
		},
	}
	var logs bytes.Buffer
	s := &Server{
		Socket:   filepath.Join(dir, "run", "helper.sock"),
		AgentUID: os.Getuid(), AgentGID: os.Getgid(),
		Verifier: &ops.Verifier{Key: pub, ServerID: srvID, Journal: j, Now: time.Now,
			Known: func(t string) bool { _, ok := handlers[t]; return ok }},
		Handlers:  handlers,
		Log:       slog.New(slog.NewTextHandler(&logs, nil)),
		listening: make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx) }()
	<-s.listening

	r, err := Call(ctx, s.Socket, signed(priv, "op_01jc0000000000000000000020", "app.ssl.enable", map[string]any{}))
	if err != nil || r.Status != "succeeded" {
		t.Fatalf("call: %+v %v", r, err)
	}
	out, _ := r.Output.(map[string]any)
	got, _ := out["default_site"].([]any)
	if len(got) != 1 || got[0] != warning {
		t.Errorf("result default_site = %v, want the warning", out["default_site"])
	}
	if !strings.Contains(logs.String(), "default site for unknown names") || !strings.Contains(logs.String(), "sites-enabled/default") {
		t.Errorf("warning not logged:\n%s", logs.String())
	}
	// An operation that doesn't touch the default site gets no key.
	r, err = Call(ctx, s.Socket, signed(priv, "op_01jc0000000000000000000021", "system.reboot", map[string]any{}))
	if err != nil || r.Status != "succeeded" {
		t.Fatalf("call: %+v %v", r, err)
	}
	if out, _ := r.Output.(map[string]any); out["default_site"] != nil {
		t.Errorf("default_site on an operation that didn't plan it: %v", out)
	}
}
