// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"servernest.io/agent/internal/ops"
)

func cacheRec() appRecord {
	return appRecord{Name: "shop", Domain: "shop.example.com", Runtime: "php", PHPVersion: "8.4", SystemUser: "app-shop",
		Varnish: &appVarnish{MemoryMB: 256, TTLSeconds: 3600, ExcludePaths: []string{"/account"}, ExcludeCookies: []string{"cartid"}}}
}

func TestVarnishVCLDefaults(t *testing.T) {
	v, err := varnishVCL(cacheRec(), stackNginx)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`.host = "127.0.0.1";`, `.port = "8088";`, `local.socket == "purge"`, `ban("obj.status != 0")`,
		`req.method != "GET" && req.method != "HEAD"`, `req.http.Authorization`, `beresp.http.Set-Cookie`, `set req.http.X-Forwarded-For = req.http.X-Real-IP;`,
		`hash_data(req.http.X-Forwarded-Proto);`, `shop\.example\.com`, `"^/account(?:[/?]|$)"`, `(?:cartid|`} {
		if !strings.Contains(v, want) {
			t.Errorf("VCL misses %q", want)
		}
	}
	if strings.Contains(v, "/wp-admin") {
		t.Error("WordPress rules on a non-WordPress app")
	}
	wp := cacheRec()
	wp.WordPress = &appWordPress{}
	w, _ := varnishVCL(wp, stackApache)
	for _, want := range []string{`.port = "8089";`, `"^/wp-admin(?:[/?]|$)"`, `"^/wp-login\.php(?:[/?]|$)"`, `wordpress_logged_in_[^=;]*`, `wp-postpass_[^=;]*`} {
		if !strings.Contains(w, want) {
			t.Errorf("WordPress VCL misses %q", want)
		}
	}
}

func TestVarnishRefusesInjection(t *testing.T) {
	bad := []appVarnish{
		{MemoryMB: 8, TTLSeconds: 3600},
		{MemoryMB: 64, TTLSeconds: 1},
		{MemoryMB: 64, TTLSeconds: 3600, ExcludePaths: []string{`/x"); } sub vcl_recv { return (pass`}},
		{MemoryMB: 64, TTLSeconds: 3600, ExcludePaths: []string{"/x\nsub evil {}"}},
		{MemoryMB: 64, TTLSeconds: 3600, ExcludePaths: []string{"no-slash"}},
		{MemoryMB: 64, TTLSeconds: 3600, ExcludePaths: []string{"/a/../b"}},
		{MemoryMB: 64, TTLSeconds: 3600, ExcludePaths: []string{"/%2e"}},
		{MemoryMB: 64, TTLSeconds: 3600, ExcludePaths: []string{"/"}},
		{MemoryMB: 64, TTLSeconds: 3600, ExcludePaths: []string{"/a|b"}},
		{MemoryMB: 64, TTLSeconds: 3600, ExcludeCookies: []string{`a"b`}},
		{MemoryMB: 64, TTLSeconds: 3600, ExcludeCookies: []string{"a b"}},
		{MemoryMB: 64, TTLSeconds: 3600, ExcludeCookies: []string{"a*b"}},
		{MemoryMB: 64, TTLSeconds: 3600, ExcludeCookies: []string{"a=(.*)"}},
	}
	for _, v := range bad {
		if err := v.Validate(); err == nil {
			t.Errorf("%+v accepted", v)
		}
		r := cacheRec()
		c := v
		r.Varnish = &c
		if _, err := varnishVCL(r, stackNginx); err == nil {
			t.Errorf("VCL built from %+v", v)
		}
	}
	r := cacheRec()
	r.Domain = `x"; }`
	if _, err := varnishVCL(r, stackNginx); err == nil {
		t.Error("VCL built with a bad domain")
	}
	// Regex characters in a valid path are matched literally.
	if got := pathRule("/a.b"); got != `^/a\.b(?:[/?]|$)` {
		t.Errorf("pathRule = %q", got)
	}
	if got := pathRule("/dir/"); got != "^/dir/" {
		t.Errorf("pathRule = %q", got)
	}
}

func TestVarnishPerAppIsolation(t *testing.T) {
	a := cacheRec()
	b := cacheRec()
	b.Name, b.Domain = "blog", "blog.example.net"
	va, _ := varnishVCL(a, stackNginx)
	vb, _ := varnishVCL(b, stackNginx)
	if !strings.Contains(va, `shop\.example\.com`) || strings.Contains(va, "blog") || strings.Contains(vb, "shop") {
		t.Error("a VCL mentions the other app")
	}
	for _, p := range []string{varnishVCLPath("shop"), varnishHTTPSock("shop"), varnishPurgeSock("shop"), varnishUnit("shop"), varnishDropIn("shop")} {
		if !strings.Contains(p, "shop") || strings.Contains(p, "blog") {
			t.Errorf("%s is not per app", p)
		}
	}
	// One process and private sockets each, no TCP listener and no admin port.
	for _, want := range []string{"-T none", "-S none", "-j none", "http=/run/servernest-varnish/%i/http.sock", "purge=/run/servernest-varnish/%i/purge.sock,HTTP,mode=0600", "RuntimeDirectoryMode=0750", "InaccessiblePaths=-/srv/apps", "IPAddressDeny=any"} {
		if !strings.Contains(varnishUnitFile, want) {
			t.Errorf("unit misses %q", want)
		}
	}
	if strings.Contains(varnishUnitFile, ":6081") || strings.Contains(varnishUnitFile, ":6082") {
		t.Error("unit has a TCP listener")
	}
	if !strings.Contains(memcachedUnitFile, "RestrictAddressFamilies=AF_UNIX\n") || !strings.Contains(memcachedUnitFile, "-s /run/servernest-memcached/%i/memcached.sock -a 0700") || strings.Contains(memcachedUnitFile, "-p ") {
		t.Error("memcached is not socket only")
	}
}

func cacheOp(typ string, payload string) *ops.Operation {
	return &ops.Operation{ID: "op_x", Type: typ, Payload: json.RawMessage(payload)}
}

const varnishOn = `{"name":"shop","memory_mb":128,"ttl_seconds":3600,"exclude_paths":["/account"],"exclude_cookies":["cartid"]}`

// cacheFake is a helper with one app on the given stack, and varnishd present.
func cacheFake(t *testing.T, stack string) (*fakeSys, *AppEnv) {
	f, env := stackFake(t)
	if stack != stackNginx {
		setStack(t, env, stack)
	}
	f.calls = nil
	_ = os.MkdirAll(filepath.Join(f.root, "/usr/sbin"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, varnishBin), nil, 0o755)
	f.users[varnishCacheUser] = true
	probeWait = 0
	return f, env
}

func siteAndBackend(stack string, c string) (string, []string) {
	switch stack {
	case stackNginx:
		return c, []string{"listen 127.0.0.1:8088;", "fastcgi_pass unix:/run/php/servernest-shop-84.sock;", "real_ip_header X-Real-IP;", "set_real_ip_from 127.0.0.1;"}
	case stackApache:
		return c, []string{"<VirtualHost 127.0.0.1:8089>", "RemoteIPHeader X-Real-IP", "RequestHeader set X-Real-IP", "RequestHeader set X-Forwarded-For", "ProxyAddHeaders Off", "ProxyPass /.well-known/acme-challenge/ !", "ProxyPass / \"unix:/run/servernest-varnish/shop/http.sock|http://localhost/\""}
	}
	return c, []string{"proxy_pass http://unix:/run/servernest-varnish/shop/http.sock;", "proxy_set_header X-Real-IP $remote_addr;", "proxy_set_header X-Forwarded-For $remote_addr;"}
}

func TestVarnishAllThreeStacks(t *testing.T) {
	for _, stack := range []string{stackNginx, stackApache, stackCombined} {
		t.Run(stack, func(t *testing.T) {
			f, env := cacheFake(t, stack)
			h := CacheActions(env)
			if _, err := h["app.varnish.enable"](context.Background(), cacheOp("app.varnish.enable", varnishOn)); err != nil {
				t.Fatal(err)
			}
			calls := strings.Join(f.calls, "\n")
			for _, want := range []string{"varnishd -C -f " + varnishVCLPath("shop"), "systemctl enable --now " + varnishUnit("shop")} {
				if !strings.Contains(calls, want) {
					t.Errorf("missing call %q in\n%s", want, calls)
				}
			}
			vcl := f.read(t, varnishVCLPath("shop"))
			wantPort := `.port = "8089";`
			if stack == stackNginx {
				wantPort = `.port = "8088";`
			}
			if !strings.Contains(vcl, wantPort) {
				t.Errorf("VCL port wrong: want %s", wantPort)
			}
			var site string
			if stack == stackApache {
				site = f.read(t, filepath.Join(apacheAvail, siteFile("shop")))
				if !strings.Contains(f.read(t, apachePortsFile), "Listen 127.0.0.1:8089") {
					t.Error("Apache has no backend port")
				}
				if strings.Contains(strings.SplitN(site, "</VirtualHost>", 2)[0], "SetHandler") {
					t.Error("the visitor side still runs PHP itself")
				}
			} else {
				site = f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
			}
			s, wants := siteAndBackend(stack, site)
			for _, want := range wants {
				if !strings.Contains(s, want) {
					t.Errorf("site misses %q:\n%s", want, s)
				}
			}
			// Turning it off goes back to the plain setup and stops the unit.
			if _, err := h["app.varnish.disable"](context.Background(), cacheOp("app.varnish.disable", `{"name":"shop"}`)); err != nil {
				t.Fatal(err)
			}
			if stack == stackApache {
				site = f.read(t, filepath.Join(apacheAvail, siteFile("shop")))
				if strings.Contains(f.read(t, apachePortsFile), "8089") {
					t.Error("Apache kept the backend port")
				}
			} else {
				site = f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
			}
			if strings.Contains(site, "servernest-varnish") || strings.Contains(site, "8088") {
				t.Errorf("site still uses the cache:\n%s", site)
			}
			if f.exists(varnishVCLPath("shop")) || !contains(f.calls, "systemctl disable --now "+varnishUnit("shop")) {
				t.Error("Varnish was not removed")
			}
		})
	}
}

func TestVarnishRollbackOnFailures(t *testing.T) {
	for _, fail := range []string{"varnishd -C", "systemctl enable --now " + varnishUnit("shop"), "nginx -t", "systemctl reload nginx"} {
		t.Run(fail, func(t *testing.T) {
			f, env := cacheFake(t, stackNginx)
			before := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
			f.fail = fail
			if _, err := CacheActions(env)["app.varnish.enable"](context.Background(), cacheOp("app.varnish.enable", varnishOn)); err == nil {
				t.Fatal("no error")
			}
			f.fail = ""
			if got := f.read(t, filepath.Join(nginxAvail, siteFile("shop"))); got != before {
				t.Errorf("site not restored:\n%s", got)
			}
			if f.exists(varnishVCLPath("shop")) {
				t.Error("VCL left behind")
			}
			rec, _ := env.readApp("shop")
			if rec.Varnish != nil {
				t.Error("record says cache is on")
			}
			if !contains(f.calls, "systemctl disable --now "+varnishUnit("shop")) {
				t.Errorf("unit left running: %v", f.calls)
			}
		})
	}
}

func TestVarnishRollbackWhenSiteStopsAnswering(t *testing.T) {
	f, env := cacheFake(t, stackNginx)
	before := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	calls := 0
	env.Probe = func(context.Context, string) (int, error) {
		calls++
		if calls > 1 { // answered before the change, not after
			return 502, nil
		}
		return 200, nil
	}
	if _, err := CacheActions(env)["app.varnish.enable"](context.Background(), cacheOp("app.varnish.enable", varnishOn)); err == nil || !strings.Contains(err.Error(), "put back") {
		t.Fatalf("err = %v", err)
	}
	if got := f.read(t, filepath.Join(nginxAvail, siteFile("shop"))); got != before {
		t.Error("site not restored")
	}
}

// sockDial serves a fixed status per socket path, so purge can be tested without a real Varnish.
func sockDial(t *testing.T, status map[string]int, hit *[]string) func(context.Context, string, string) (net.Conn, error) {
	return func(_ context.Context, network, addr string) (net.Conn, error) {
		if network != "unix" {
			return nil, errors.New("connection refused")
		}
		c, s := net.Pipe()
		base := filepath.Base(addr)
		go func() {
			defer s.Close()
			buf := make([]byte, 1024)
			n, _ := s.Read(buf)
			*hit = append(*hit, addr+" "+strings.SplitN(string(buf[:n]), " ", 2)[0])
			_, _ = s.Write([]byte("HTTP/1.1 " + strconv.Itoa(status[base]) + " OK\r\nContent-Length: 0\r\n\r\n"))
		}()
		return c, nil
	}
}

func TestVarnishPurgeOnlyPrivateSocket(t *testing.T) {
	f, env := cacheFake(t, stackNginx)
	var hit []string
	env.Dial = sockDial(t, map[string]int{"http.sock": 405, "purge.sock": 200}, &hit)
	h := CacheActions(env)
	if _, err := h["app.varnish.enable"](context.Background(), cacheOp("app.varnish.enable", varnishOn)); err != nil {
		t.Fatal(err)
	}
	if len(hit) != 1 || !strings.HasSuffix(hit[0], "/run/servernest-varnish/shop/http.sock PURGE") {
		t.Fatalf("self-check: %v", hit)
	}
	hit = nil
	if _, err := h["app.varnish.purge"](context.Background(), cacheOp("app.varnish.purge", `{"name":"shop"}`)); err != nil {
		t.Fatal(err)
	}
	if len(hit) != 1 || !strings.HasSuffix(hit[0], "/run/servernest-varnish/shop/purge.sock PURGE") {
		t.Fatalf("purge went to %v", hit)
	}
	_ = f

	// If the public side accepted a purge, the feature must not go live.
	f2, env2 := cacheFake(t, stackNginx)
	var hit2 []string
	env2.Dial = sockDial(t, map[string]int{"http.sock": 200}, &hit2)
	_, err := CacheActions(env2)["app.varnish.enable"](context.Background(), cacheOp("app.varnish.enable", varnishOn))
	if err == nil || !strings.Contains(err.Error(), "public side") {
		t.Fatalf("err = %v", err)
	}
	if f2.exists(varnishVCLPath("shop")) {
		t.Error("left in place")
	}
}

func TestVarnishPurgeNeedsCacheAndKnownApp(t *testing.T) {
	_, env := cacheFake(t, stackNginx)
	h := CacheActions(env)
	for _, bad := range []string{`{"name":"shop"}`, `{"name":"../x"}`, `{"name":"shop","url":"/x"}`} {
		if _, err := h["app.varnish.purge"](context.Background(), cacheOp("app.varnish.purge", bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestVarnishPortConflictAndExtraFields(t *testing.T) {
	_, env := cacheFake(t, stackNginx)
	env.Dial = func(_ context.Context, network, _ string) (net.Conn, error) {
		if network == "tcp" {
			c, _ := net.Pipe()
			return c, nil
		}
		return nil, errors.New("no")
	}
	if _, err := CacheActions(env)["app.varnish.enable"](context.Background(), cacheOp("app.varnish.enable", varnishOn)); err == nil || !strings.Contains(err.Error(), "8088") {
		t.Fatalf("err = %v", err)
	}
	if _, err := CacheActions(env)["app.varnish.enable"](context.Background(), cacheOp("app.varnish.enable", `{"name":"shop","memory_mb":128,"ttl_seconds":3600,"vcl":"x"}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestVarnishSurvivesStackSwitch(t *testing.T) {
	f, env := cacheFake(t, stackNginx)
	if _, err := CacheActions(env)["app.varnish.enable"](context.Background(), cacheOp("app.varnish.enable", varnishOn)); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	setStack(t, env, stackApache)
	if !strings.Contains(f.read(t, varnishVCLPath("shop")), `.port = "8089";`) {
		t.Error("VCL not moved to Apache")
	}
	if !contains(f.calls, "systemctl restart "+varnishUnit("shop")) {
		t.Errorf("not restarted: %v", f.calls)
	}
	if !strings.Contains(f.read(t, apachePortsFile), "Listen 127.0.0.1:8089") {
		t.Error("no backend port on Apache")
	}
	if !strings.Contains(f.read(t, filepath.Join(apacheAvail, apacheDefaultSite)), "<VirtualHost 127.0.0.1:8089>") {
		t.Error("no default for the backend port")
	}
	setStack(t, env, stackCombined)
	front := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	if !strings.Contains(front, "proxy_pass http://unix:/run/servernest-varnish/shop/http.sock;") {
		t.Errorf("Nginx front goes elsewhere:\n%s", front)
	}
	if strings.Count(f.read(t, apachePortsFile), "8089") != 1 {
		t.Error("port listed wrongly")
	}
	setStack(t, env, stackNginx)
	if !strings.Contains(f.read(t, varnishVCLPath("shop")), `.port = "8088";`) {
		t.Error("VCL not moved back")
	}
	if !strings.Contains(f.read(t, filepath.Join(nginxAvail, siteFile("shop"))), "listen 127.0.0.1:8088;") {
		t.Error("no backend server")
	}
}

func TestStackSwitchRollbackPutsVCLBack(t *testing.T) {
	f, env := cacheFake(t, stackNginx)
	if _, err := CacheActions(env)["app.varnish.enable"](context.Background(), cacheOp("app.varnish.enable", varnishOn)); err != nil {
		t.Fatal(err)
	}
	before := f.read(t, varnishVCLPath("shop"))
	f.fail = "systemctl restart " + varnishUnit("shop")
	_, err := StackActions(env)["web.stack.set"](context.Background(), stackOp("web.stack.set", `{"stack":"apache"}`))
	f.fail = ""
	if err == nil {
		t.Fatal("no error")
	}
	if f.read(t, varnishVCLPath("shop")) != before {
		t.Error("VCL not restored")
	}
}

func TestCachedAppSurvivesPHPChangeAndDelete(t *testing.T) {
	f, env := cacheFake(t, stackNginx)
	h := CacheActions(env)
	if _, err := h["app.varnish.enable"](context.Background(), cacheOp("app.varnish.enable", varnishOn)); err != nil {
		t.Fatal(err)
	}
	if _, err := h["app.memcached.enable"](context.Background(), cacheOp("app.memcached.enable", `{"name":"shop","memory_mb":64}`)); err != nil {
		t.Fatal(err)
	}
	// apt has the extension, and PHP shows it once it is installed.
	base, installed := env.Run, false
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		switch {
		case name == "apt-cache":
			return "Candidate: 3.2.0-1", nil
		case name == "apt-get" && args[0] == "install" && strings.Contains(strings.Join(args, " "), "php8.2-memcached"):
			installed = true
		case name == "php8.2" && len(args) == 1 && args[0] == "-m" && installed:
			return "[PHP Modules]\nmemcached\n", nil
		}
		return base(ctx, name, args...)
	}
	if _, err := PHPActions(env)["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2"}`)); err != nil {
		t.Fatal(err)
	}
	site := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	if !strings.Contains(site, "servernest-shop-82.sock") || !strings.Contains(site, "unix:/run/servernest-varnish/shop/http.sock") {
		t.Errorf("site lost the cache or the PHP version:\n%s", site)
	}
	if !contains(f.calls, "apt-get install -y --no-install-recommends php8.2-memcached") {
		t.Errorf("memcached extension not installed for the new PHP: %v", f.calls)
	}
	f.calls = nil
	if _, err := AppActions(env)["app.delete"](context.Background(), appOp(`{"name":"shop"}`)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"systemctl disable --now " + varnishUnit("shop"), "systemctl disable --now " + memcachedUnit("shop")} {
		if !contains(f.calls, want) {
			t.Errorf("missing %q", want)
		}
	}
	if f.exists(varnishVCLPath("shop")) || f.exists(memcachedInfoFile("shop")) {
		t.Error("files left after delete")
	}
}

func TestMemcachedEnableIsolatedPerApp(t *testing.T) {
	f, env := cacheFake(t, stackNginx)
	h := CacheActions(env)
	for _, bad := range []string{`{"name":"shop","memory_mb":8}`, `{"name":"shop","memory_mb":4096}`, `{"name":"../x","memory_mb":64}`, `{"name":"shop","memory_mb":64,"port":11211}`} {
		if _, err := h["app.memcached.enable"](context.Background(), cacheOp("app.memcached.enable", bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	out, err := h["app.memcached.enable"](context.Background(), cacheOp("app.memcached.enable", `{"name":"shop","memory_mb":64}`))
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["socket"] != "/run/servernest-memcached/shop/memcached.sock" {
		t.Errorf("socket = %v", out)
	}
	calls := strings.Join(f.calls, "\n")
	for _, want := range []string{"apt-get install -y --no-install-recommends memcached", "systemctl disable --now memcached.service", "systemctl enable --now " + memcachedUnit("shop"), "systemctl reload php8.4-fpm"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in\n%s", want, calls)
		}
	}
	unit := f.read(t, filepath.Join(unitDir, memcachedTemplate))
	for _, want := range []string{"User=app-%i", "RuntimeDirectoryMode=0700", "-a 0700", "RestrictAddressFamilies=AF_UNIX"} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit misses %q", want)
		}
	}
	if !strings.Contains(f.read(t, memcachedDropIn("shop")), "MEMCACHED_MB=64") {
		t.Error("no memory limit")
	}
	if !strings.Contains(f.read(t, memcachedInfoFile("shop")), "MEMCACHED_SOCKET=/run/servernest-memcached/shop/memcached.sock") {
		t.Error("no connection details")
	}
	if _, err := h["app.memcached.disable"](context.Background(), cacheOp("app.memcached.disable", `{"name":"shop"}`)); err != nil {
		t.Fatal(err)
	}
	if f.exists(memcachedDropIn("shop")) || f.exists(memcachedInfoFile("shop")) {
		t.Error("files left after turning off")
	}
}
