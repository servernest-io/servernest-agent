// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// listenOn makes the fake machine answer on the given local ports only.
func listenOn(env *AppEnv, ports ...string) *[]string {
	var dialed []string
	env.Dial = func(_ context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, network+" "+addr)
		for _, p := range ports {
			if addr == "127.0.0.1:"+p {
				a, b := net.Pipe()
				_ = b.Close()
				return a, nil
			}
		}
		return nil, errors.New("connection refused")
	}
	return &dialed
}

func TestCreateProxyApp(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	dialed := listenOn(env, "5678")
	out, err := AppActions(env)["app.create"](context.Background(),
		appOp(`{"name":"n8n","domain":"n8n.example.com","runtime":"proxy","port":5678,"websockets":true,"body_mb":200}`))
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if m["port"] != 5678 || m["exposed"] != false || m["runtime"] != "proxy" || m["php_version"] != "" {
		t.Fatalf("out %v", m)
	}
	if len(*dialed) != 1 || (*dialed)[0] != "tcp 127.0.0.1:5678" {
		t.Errorf("the port check must dial 127.0.0.1 and nothing else: %v", *dialed)
	}
	site := f.read(t, nginxAvail+"/servernest-n8n.conf")
	for _, want := range []string{
		"server_name n8n.example.com;",
		"proxy_pass http://127.0.0.1:5678;",
		"proxy_set_header X-Forwarded-For $remote_addr;",
		"proxy_set_header Upgrade $http_upgrade;",
		"proxy_set_header Connection $sn_upgrade_n8n;",
		"map $http_upgrade $sn_upgrade_n8n {",
		"proxy_read_timeout 3600s;",
		"client_max_body_size 200m;",
		"location ^~ /.well-known/acme-challenge/",
	} {
		if !strings.Contains(site, want) {
			t.Errorf("site config misses %q\n%s", want, site)
		}
	}
	for _, bad := range []string{"fastcgi_pass", "root /srv/apps/n8n/public;", "8089"} {
		if strings.Contains(site, bad) {
			t.Errorf("site config of an app on a port has %q", bad)
		}
	}
	if !strings.HasPrefix(site, "# Managed by ServerNest.") {
		t.Error("the managed header must stay first")
	}
	if f.exists("/etc/php/8.4/fpm/pool.d/servernest-n8n.conf") {
		t.Error("an app on a port gets no PHP pool")
	}
	rec, err := env.readApp("n8n")
	if err != nil || rec.Proxy == nil || rec.Proxy.Port != 5678 || !rec.Proxy.WebSockets || rec.Proxy.BodyMB != 200 {
		t.Fatalf("record %+v, %v", rec, err)
	}
}

func TestCreateProxyAppWithoutWebSockets(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	if _, err := AppActions(env)["app.create"](context.Background(),
		appOp(`{"name":"kuma","domain":"kuma.example.com","runtime":"proxy","port":3001}`)); err != nil {
		t.Fatal(err)
	}
	site := f.read(t, nginxAvail+"/servernest-kuma.conf")
	for _, want := range []string{"proxy_pass http://127.0.0.1:3001;", "proxy_read_timeout 300s;", "client_max_body_size 64m;"} {
		if !strings.Contains(site, want) {
			t.Errorf("site config misses %q", want)
		}
	}
	if strings.Contains(site, "Upgrade") || strings.Contains(site, "map $http_upgrade") {
		t.Error("WebSocket headers without WebSockets turned on")
	}
}

func TestCreateProxyAppRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, payload, want string
	}{
		{"privileged port", `{"name":"app1","domain":"app1.example.com","runtime":"proxy","port":80}`, "from 1024"},
		{"no port", `{"name":"app1","domain":"app1.example.com","runtime":"proxy"}`, "from 1024"},
		{"port too big", `{"name":"app1","domain":"app1.example.com","runtime":"proxy","port":65536}`, "from 1024"},
		{"negative port", `{"name":"app1","domain":"app1.example.com","runtime":"proxy","port":-5678}`, "from 1024"},
		{"port as text", `{"name":"app1","domain":"app1.example.com","runtime":"proxy","port":"5678"}`, "invalid options"},
		{"port with a host", `{"name":"app1","domain":"app1.example.com","runtime":"proxy","port":5678,"host":"10.0.0.5"}`, "invalid options"},
		{"MySQL", `{"name":"app1","domain":"app1.example.com","runtime":"proxy","port":3306}`, "MySQL"},
		{"Apache back end", `{"name":"app1","domain":"app1.example.com","runtime":"proxy","port":8089}`, "Apache"},
		{"Wazuh API", `{"name":"app1","domain":"app1.example.com","runtime":"proxy","port":55000}`, "Wazuh"},
		{"Docker API", `{"name":"app1","domain":"app1.example.com","runtime":"proxy","port":2375}`, "Docker"},
		{"Docker API with TLS", `{"name":"app1","domain":"app1.example.com","runtime":"proxy","port":2376}`, "Docker"},
		{"upload too big", `{"name":"app1","domain":"app1.example.com","runtime":"proxy","port":5678,"body_mb":4096}`, "upload limit"},
		{"negative upload", `{"name":"app1","domain":"app1.example.com","runtime":"proxy","port":5678,"body_mb":-1}`, "upload limit"},
		{"port on a PHP app", `{"name":"app1","domain":"app1.example.com","runtime":"php","port":5678}`, "only an app on a port"},
		{"WebSockets on a static app", `{"name":"app1","domain":"app1.example.com","runtime":"static","websockets":true}`, "only an app on a port"},
		{"unknown runtime", `{"name":"app1","domain":"app1.example.com","runtime":"node","port":5678}`, "runtime must be"},
		{"nothing listening", `{"name":"app1","domain":"app1.example.com","runtime":"proxy","port":5679}`, "nothing answers on 127.0.0.1:5679"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, env := newFakeSys(t, true, true)
			listenOn(env, "5678", "3306", "8089", "55000")
			_, err := AppActions(env)["app.create"](context.Background(), appOp(tc.payload))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if f.exists(nginxAvail+"/servernest-app1.conf") || f.users["app-app1"] {
				t.Error("a refused app left something behind")
			}
		})
	}
}

func TestProxyPortUsedByAnotherApp(t *testing.T) {
	_, env := newFakeSys(t, true, true)
	h := AppActions(env)
	if _, err := h["app.create"](context.Background(), appOp(`{"name":"one","domain":"one.example.com","runtime":"proxy","port":5678}`)); err != nil {
		t.Fatal(err)
	}
	_, err := h["app.create"](context.Background(), appOp(`{"name":"two","domain":"two.example.com","runtime":"proxy","port":5678}`))
	if err == nil || !strings.Contains(err.Error(), "the app one already uses port 5678") {
		t.Fatalf("err = %v", err)
	}
}

func TestProxyAppReportsPublicPort(t *testing.T) {
	_, env := newFakeSys(t, true, true)
	// docker run -p 5678:5678 listens on 0.0.0.0 as well.
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000:162E 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0\n"
	if err := os.MkdirAll(filepath.Join(env.Root, "/proc/net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.Root, "/proc/net/tcp"), []byte(tcp), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"n8n","domain":"n8n.example.com","runtime":"proxy","port":5678}`))
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["exposed"] != true {
		t.Fatalf("a port open on 0.0.0.0 must be reported: %v", out)
	}
}

func TestProcListensPublic(t *testing.T) {
	const head = "  sl  local_address rem_address   st\n"
	line := func(addr, st string) string { return "   0: " + addr + " 00000000:0000 " + st + " 0\n" }
	for _, tc := range []struct {
		name, list string
		want       bool
	}{
		{"127.0.0.1 only", line("0100007F:162E", "0A"), false},
		{"127.0.0.2 is loopback too", line("0200007F:162E", "0A"), false},
		{"0.0.0.0", line("00000000:162E", "0A"), true},
		{"public address", line("0A01A8C0:162E", "0A"), true},
		{"other port", line("00000000:1F90", "0A"), false},
		{"not listening", line("00000000:162E", "01"), false},
		{"::1", line("00000000000000000000000001000000:162E", "0A"), false},
		{"::", line("00000000000000000000000000000000:162E", "0A"), true},
		{"::ffff:127.0.0.1", line("0000000000000000FFFF00000100007F:162E", "0A"), false},
		{"damaged address", line("ZZ00007F:162E", "0A"), true},
		{"damaged port", line("00000000:XYZ", "0A"), false},
		{"empty", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := procListensPublic(bufio.NewScanner(strings.NewReader(head+tc.list)), 5678)
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func FuzzProcAddr(f *testing.F) {
	for _, s := range []string{"0100007F", "00000000000000000000000001000000", "", "0", "ZZ", "0000000000000000FFFF00000100007F"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		a, ok := procAddr(s)
		if ok && !a.IsValid() {
			t.Fatalf("%q: ok with an invalid address", s)
		}
		_ = procListensPublic(bufio.NewScanner(strings.NewReader(s)), 5678)
	})
}

func TestProxyAppOnApache(t *testing.T) {
	f, env := stackFake(t)
	setStack(t, env, stackApache)
	if _, err := AppActions(env)["app.create"](context.Background(),
		appOp(`{"name":"n8n","domain":"n8n.example.com","runtime":"proxy","port":5678,"websockets":true}`)); err != nil {
		t.Fatal(err)
	}
	site := f.read(t, apacheAvail+"/servernest-n8n.conf")
	for _, want := range []string{
		"ServerName n8n.example.com",
		"ProxyPass /.well-known/acme-challenge/ !",
		"ProxyPass / http://127.0.0.1:5678/ upgrade=websocket",
		`RequestHeader set X-Forwarded-For "expr=%{REMOTE_ADDR}"`,
		"ProxyAddHeaders Off",
		"Alias /.well-known/acme-challenge/",
	} {
		if !strings.Contains(site, want) {
			t.Errorf("Apache config misses %q\n%s", want, site)
		}
	}
	for _, bad := range []string{"DocumentRoot", "proxy:unix:", "FallbackResource"} {
		if strings.Contains(site, bad) {
			t.Errorf("Apache config of an app on a port has %q", bad)
		}
	}
}

func TestProxyAppOnCombinedStack(t *testing.T) {
	f, env := stackFake(t)
	setStack(t, env, stackCombined)
	if _, err := AppActions(env)["app.create"](context.Background(),
		appOp(`{"name":"n8n","domain":"n8n.example.com","runtime":"proxy","port":5678}`)); err != nil {
		t.Fatal(err)
	}
	site := f.read(t, nginxAvail+"/servernest-n8n.conf")
	if !strings.Contains(site, "proxy_pass http://127.0.0.1:5678;") || strings.Contains(site, apacheBackend) {
		t.Errorf("Nginx in front must send an app on a port straight to its port:\n%s", site)
	}
}

func TestDamagedProxyRecordRefused(t *testing.T) {
	_, env := newFakeSys(t, true, true)
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"n8n","domain":"n8n.example.com","runtime":"proxy","port":5678}`)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		patch func(r *appRecord)
	}{
		{"ssh port", func(r *appRecord) { r.Proxy.Port = 22 }},
		{"no settings", func(r *appRecord) { r.Proxy = nil }},
		{"settings on a static app", func(r *appRecord) { r.Runtime = "static" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, err := env.readApp("n8n")
			if err != nil {
				t.Fatal(err)
			}
			good := rec
			p := *rec.Proxy
			rec.Proxy = &p
			tc.patch(&rec)
			b, _ := json.Marshal(rec)
			if err := os.WriteFile(env.recordPath("n8n"), b, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := env.readApp("n8n"); err == nil {
				t.Fatal("a damaged record was accepted")
			}
			if len(env.allApps()) != 0 {
				t.Fatal("a damaged record was listed")
			}
			if err := env.saveApp(good); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestProxyAppHasNoGit(t *testing.T) {
	_, env := newFakeSys(t, true, true)
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"n8n","domain":"n8n.example.com","runtime":"proxy","port":5678}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := env.gitApp("n8n", false); err == nil || !strings.Contains(err.Error(), "no files to deploy") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseApacheVersion(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  string
		want string // "" means not a version
	}{
		{"ubuntu 20.04", "Server version: Apache/2.4.41 (Ubuntu)\nServer built:   2023-10-26T13:54:09\n", "2.4.41"},
		{"debian 12", "Server version: Apache/2.4.62 (Debian)\nServer built:   2024-07-17T18:57:09\n", "2.4.62"},
		{"no distro tag", "Server version: Apache/2.4.47\n", "2.4.47"},
		{"crlf", "Server version: Apache/2.4.58 (Ubuntu)\r\nServer built: x\r\n", "2.4.58"},
		{"empty", "", ""},
		{"warning first", "AH00111: Config variable ${APACHE_RUN_DIR} is not defined\nServer version: Apache/2.4.41 (Ubuntu)\n", ""},
		{"two parts", "Server version: Apache/2.4\n", ""},
		{"suffix glued", "Server version: Apache/2.4.41x\n", ""},
		{"too many digits", "Server version: Apache/2.4.123456\n", ""},
		{"other server", "Server version: nginx/1.24.0\n", ""},
		{"leading space", " Server version: Apache/2.4.62 (Debian)\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, ok := parseApacheVersion(tc.out)
			if tc.want == "" {
				if ok {
					t.Fatalf("read %v from %q", v, tc.out)
				}
				return
			}
			if !ok || v.String() != tc.want {
				t.Fatalf("got %v %v, want %s", v, ok, tc.want)
			}
		})
	}
}

func TestApacheVersionAtLeast(t *testing.T) {
	minV := apacheVersion{2, 4, 47}
	for _, tc := range []struct {
		v    apacheVersion
		want bool
	}{
		{apacheVersion{2, 4, 41}, false},
		{apacheVersion{2, 4, 46}, false},
		{apacheVersion{2, 4, 47}, true},
		{apacheVersion{2, 4, 62}, true},
		{apacheVersion{2, 5, 0}, true},
		{apacheVersion{2, 2, 99}, false},
		{apacheVersion{3, 0, 0}, true},
		{apacheVersion{1, 9, 99}, false},
	} {
		if got := tc.v.atLeast(minV); got != tc.want {
			t.Errorf("%v at least %v: got %v", tc.v, minV, got)
		}
	}
}

func FuzzParseApacheVersion(f *testing.F) {
	for _, s := range []string{"Server version: Apache/2.4.41 (Ubuntu)\n", "Server version: Apache/9999.9999.9999", "", "Server version: Apache/2.4.\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, ok := parseApacheVersion(s)
		if ok && (v.major < 0 || v.minor < 0 || v.patch < 0 || v.major > 9999 || v.minor > 9999 || v.patch > 9999) {
			t.Fatalf("odd version %v from %q", v, s)
		}
	})
}

// apacheVCalls counts the "apache2 -v" runs.
func apacheVCalls(f *fakeSys) int {
	n := 0
	for _, c := range f.calls {
		if c == apacheBin+" -v" {
			n++
		}
	}
	return n
}

func TestProxyWebSocketsRefusedOnOldApache(t *testing.T) {
	for _, tc := range []struct {
		name, out string
		want      string
	}{
		{"ubuntu 20.04", "Server version: Apache/2.4.41 (Ubuntu)\n", "this server has Apache 2.4.41"},
		{"unreadable", "something else\n", "could not read the Apache version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, env := stackFake(t)
			setStack(t, env, stackApache)
			f.apacheV = tc.out
			f.calls = nil
			_, err := AppActions(env)["app.create"](context.Background(),
				appOp(`{"name":"n8n","domain":"n8n.example.com","runtime":"proxy","port":5678,"websockets":true}`))
			if err == nil || !strings.HasPrefix(err.Error(), errApacheWebSockets) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v", err)
			}
			// Refused before anything is written or anyone is created.
			for _, p := range []string{apacheAvail + "/servernest-n8n.conf", nginxAvail + "/servernest-n8n.conf", appsDir + "/n8n"} {
				if _, err := os.Lstat(filepath.Join(f.root, p)); err == nil {
					t.Errorf("%s was written for a refused app", p)
				}
			}
			for _, c := range f.calls {
				if strings.HasPrefix(c, "useradd") || strings.HasPrefix(c, "apt-get") || strings.HasPrefix(c, "systemctl") {
					t.Errorf("ran %q for a refused app", c)
				}
			}
		})
	}
}

func TestProxyWithoutWebSocketsOnOldApache(t *testing.T) {
	f, env := stackFake(t)
	setStack(t, env, stackApache)
	f.apacheV = "Server version: Apache/2.4.41 (Ubuntu)\n"
	f.calls = nil
	if _, err := AppActions(env)["app.create"](context.Background(),
		appOp(`{"name":"n8n","domain":"n8n.example.com","runtime":"proxy","port":5678}`)); err != nil {
		t.Fatal(err)
	}
	site := f.read(t, apacheAvail+"/servernest-n8n.conf")
	if !strings.Contains(site, "ProxyPass / http://127.0.0.1:5678/\n") || strings.Contains(site, "upgrade=") {
		t.Errorf("Apache config of an app without WebSockets:\n%s", site)
	}
	if n := apacheVCalls(f); n != 0 {
		t.Errorf("Apache's version was read %d times for an app without WebSockets", n)
	}
}

func TestProxyWebSocketsCombinedStackOnOldApache(t *testing.T) {
	f, env := stackFake(t)
	setStack(t, env, stackCombined)
	f.apacheV = "Server version: Apache/2.4.41 (Ubuntu)\n"
	f.calls = nil
	if _, err := AppActions(env)["app.create"](context.Background(),
		appOp(`{"name":"n8n","domain":"n8n.example.com","runtime":"proxy","port":5678,"websockets":true}`)); err != nil {
		t.Fatal(err)
	}
	// Nginx in front passes WebSockets on; Apache's unused vhost must stay valid for an old Apache.
	if site := f.read(t, nginxAvail+"/servernest-n8n.conf"); !strings.Contains(site, "proxy_set_header Upgrade $http_upgrade;") {
		t.Errorf("Nginx config misses the WebSocket headers:\n%s", site)
	}
	if site := f.read(t, apacheAvail+"/servernest-n8n.conf"); strings.Contains(site, "upgrade=") {
		t.Errorf("Apache behind Nginx got upgrade=websocket:\n%s", site)
	}
	if n := apacheVCalls(f); n != 0 {
		t.Errorf("Apache's version was read %d times with Nginx in front", n)
	}
}

func TestApacheVersionCached(t *testing.T) {
	f, env := stackFake(t)
	setStack(t, env, stackApache)
	f.calls = nil
	ctx := context.Background()
	for range 3 {
		if err := env.apacheWebSocketsOK(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := apacheVCalls(f); n != 1 {
		t.Fatalf("read the version %d times, want once", n)
	}
	// An upgrade (or downgrade) replaces the program: read it again.
	f.apacheV = "Server version: Apache/2.4.41 (Ubuntu)\n"
	if err := os.WriteFile(filepath.Join(f.root, apacheBin), []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := env.apacheWebSocketsOK(ctx); err == nil || !strings.Contains(err.Error(), "2.4.41") {
		t.Fatalf("err %v", err)
	}
	// A failed read is never cached.
	f.apacheV = "garbage"
	if err := os.WriteFile(filepath.Join(f.root, apacheBin), []byte("newer"), 0o755); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := env.apacheWebSocketsOK(ctx); err == nil {
			t.Fatal("an unreadable version passed")
		}
	}
	if n := apacheVCalls(f); n != 4 {
		t.Fatalf("read the version %d times, want 4", n)
	}
}

func TestStackSwitchRefusesWebSocketsOnOldApache(t *testing.T) {
	f, env := stackFake(t)
	listenOn(env, "5678")
	if _, err := AppActions(env)["app.create"](context.Background(),
		appOp(`{"name":"n8n","domain":"n8n.example.com","runtime":"proxy","port":5678,"websockets":true}`)); err != nil {
		t.Fatal(err)
	}
	// stackFake installed Apache for its first app? Make sure it is there, then make it old.
	_ = os.MkdirAll(filepath.Join(f.root, filepath.Dir(apacheBin)), 0o755)
	if err := os.WriteFile(filepath.Join(f.root, apacheBin), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	f.apacheV = "Server version: Apache/2.4.41 (Ubuntu)\n"
	env.Dial = nil
	out, err := StackActions(env)["web.stack.preview"](context.Background(), stackOp("web.stack.preview", `{"stack":"apache"}`))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := out.(map[string]any)["blocked"].(string); !strings.HasPrefix(b, errApacheWebSockets) {
		t.Fatalf("preview not blocked: %v", out)
	}
	f.calls = nil
	if _, err := StackActions(env)["web.stack.set"](context.Background(), stackOp("web.stack.set", `{"stack":"apache"}`)); err == nil {
		t.Fatal("switched to an Apache too old for an app's WebSockets")
	}
	if s, _ := env.webStack(); s != stackNginx {
		t.Fatalf("stack is %s", s)
	}
	if _, err := os.Lstat(filepath.Join(f.root, apacheAvail, "servernest-n8n.conf")); err == nil {
		t.Error("Apache config written for a refused switch")
	}
	// Nginx in front of Apache keeps working: Nginx passes WebSockets on.
	setStack(t, env, stackCombined)
}

func TestStackSwitchChecksFreshlyInstalledApache(t *testing.T) {
	f, env := stackFake(t)
	listenOn(env, "5678")
	if _, err := AppActions(env)["app.create"](context.Background(),
		appOp(`{"name":"n8n","domain":"n8n.example.com","runtime":"proxy","port":5678,"websockets":true}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.root, apacheBin)); err == nil {
		t.Fatal("Apache is already installed; this test needs a switch that installs it")
	}
	f.apacheV = "Server version: Apache/2.4.41 (Ubuntu)\n"
	env.Dial = nil
	_, err := StackActions(env)["web.stack.set"](context.Background(), stackOp("web.stack.set", `{"stack":"apache"}`))
	if err == nil || !strings.HasPrefix(err.Error(), errApacheWebSockets) {
		t.Fatalf("err %v", err)
	}
	if s, _ := env.webStack(); s != stackNginx {
		t.Fatalf("stack is %s", s)
	}
	if _, err := os.Lstat(filepath.Join(f.root, apacheAvail, "servernest-n8n.conf")); err == nil {
		t.Error("Apache config written for a refused switch")
	}
}
