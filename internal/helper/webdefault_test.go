// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/md5" // #nosec G501 -- permanent: dpkg conffile format in test data
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Debian's own Nginx site, as `nginx -T` shows it.
const debianSiteDump = `# configuration file /etc/nginx/sites-enabled/default:
server {
	listen 80 default_server;
	listen [::]:80 default_server;
	# SSL configuration
	# listen 443 ssl default_server;
	# listen [::]:443 ssl default_server;
	root /var/www/html;
	server_name _;
}
`

// An app with HTTPS on both families, as `nginx -T` shows it.
const sslAppDump = `# configuration file /etc/nginx/sites-enabled/servernest-old.conf:
server {
    listen 80;
    listen [::]:80;
    server_name old.example.com;
}
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name old.example.com;
}
`

// Rocky's nginx.conf: a server on port 80 without default_server.
const rockyDump = `# configuration file /etc/nginx/nginx.conf:
http {
    include /etc/nginx/conf.d/*.conf;
    server {
        listen       80;
        listen       [::]:80;
        server_name  _;
        root         /usr/share/nginx/html;
    }
}
`

// ssListening is `ss -H -ltnp` for an Nginx on the given sockets.
func ssListening(keys ...string) string {
	var b strings.Builder
	for _, k := range keys {
		fam, port, _ := strings.Cut(k, ":")
		addr := "0.0.0.0:" + port
		if fam == "6" {
			addr = "[::]:" + port
		}
		b.WriteString("LISTEN 0      511          " + addr + "        *:*    users:((\"nginx\",pid=10,fd=6))\n")
	}
	return b.String()
}

// withNginx makes the fake system answer nginx -v, nginx -T and ss.
func withNginx(env *AppEnv, version, dump, ss string) {
	listenSettle = 0
	base := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := base(ctx, name, args...)
		if err != nil {
			return out, err
		}
		switch name + " " + strings.Join(args, " ") {
		case "nginx -v":
			return "nginx version: nginx/" + version + "\n", nil
		case "nginx -T":
			return dump, nil
		case "ss -H -ltnp":
			return ss, nil
		}
		return out, err
	}
}

// distroApacheDefault puts Apache's own site in place, enabled, as dpkg knows it.
func distroApacheDefault(t *testing.T, f *fakeSys, changed bool) {
	t.Helper()
	const body = "<VirtualHost *:80>\n\tDocumentRoot /var/www/html\n</VirtualHost>\n"
	for _, d := range []string{apacheAvail, apacheEnable, filepath.Dir(dpkgStatusFile)} {
		if err := os.MkdirAll(filepath.Join(f.root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	avail := filepath.Join(apacheAvail, apacheDistroSite)
	if err := os.WriteFile(filepath.Join(f.root, avail), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	// nosemgrep: go.lang.security.audit.crypto.use_of_weak_crypto.use-of-md5 -- permanent: dpkg conffile format
	sum := md5.Sum([]byte(body)) // #nosec G401 -- permanent: dpkg conffile format
	status := "Package: apache2\nStatus: install ok installed\nConffiles:\n /etc/apache2/apache2.conf 0123456789abcdef0123456789abcdef\n " +
		avail + " " + hex.EncodeToString(sum[:]) + "\nVersion: 2.4.62-1\n\n"
	if err := os.WriteFile(filepath.Join(f.root, dpkgStatusFile), []byte(status), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(f.root, apacheEnable, apacheDistroSite))
	if err := os.Symlink("../sites-available/"+apacheDistroSite, filepath.Join(f.root, apacheEnable, apacheDistroSite)); err != nil {
		t.Fatal(err)
	}
	if changed {
		if err := os.WriteFile(filepath.Join(f.root, avail), []byte(body+"# mine\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNginxDefaultConfig(t *testing.T) {
	tests := []struct {
		name          string
		listens       []string
		reject        bool
		want, wantNot []string
	}{
		{name: "all four, reject", listens: []string{"4:80", "6:80", "4:443", "6:443"}, reject: true,
			want:    []string{"listen 80 default_server;", "listen [::]:80 default_server;", "listen 443 ssl default_server;", "listen [::]:443 ssl default_server;", "ssl_reject_handshake on;", "return 444;"},
			wantNot: []string{"ssl_certificate"}},
		{name: "old Nginx: self-signed certificate", listens: []string{"4:80", "4:443"},
			want:    []string{"listen 443 ssl default_server;", "ssl_certificate " + defaultTLSCert + ";", "ssl_certificate_key " + defaultTLSKey + ";"},
			wantNot: []string{"ssl_reject_handshake", "[::]"}},
		{name: "443 only (Debian's site keeps 80)", listens: []string{"4:443", "6:443"}, reject: true,
			want:    []string{"listen 443 ssl default_server;", "listen [::]:443 ssl default_server;"},
			wantNot: []string{"listen 80", "listen [::]:80"}},
		{name: "80 only: no TLS lines", listens: []string{"4:80"},
			want:    []string{"listen 80 default_server;"},
			wantNot: []string{"443", "ssl_", "[::]"}},
		{name: "IPv6 only", listens: []string{"6:443"}, reject: true,
			want:    []string{"listen [::]:443 ssl default_server;"},
			wantNot: []string{"listen 443", "listen 80"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := nginxDefault(tc.listens, tc.reject)
			for _, w := range tc.want {
				if !strings.Contains(c, w) {
					t.Errorf("nginxDefault(%v) misses %q:\n%s", tc.listens, w, c)
				}
			}
			for _, w := range tc.wantNot {
				if strings.Contains(c, w) {
					t.Errorf("nginxDefault(%v) has %q:\n%s", tc.listens, w, c)
				}
			}
			for _, w := range []string{"root ", "location", "proxy_pass", "fastcgi"} {
				if strings.Contains(c, w) {
					t.Errorf("nginxDefault serves something (%q)", w)
				}
			}
		})
	}
}

func TestNginxRejectHandshake(t *testing.T) {
	tests := []struct {
		out  string
		want bool
	}{
		{"nginx version: nginx/1.18.0 (Ubuntu)", false}, // Ubuntu 22.04
		{"nginx version: nginx/1.19.3", false},
		{"nginx version: nginx/1.19.4", true},
		{"nginx version: nginx/1.20.1", true}, // EL 9
		{"nginx version: nginx/1.22.1", true}, // Debian 12
		{"nginx version: nginx/1.26.3", true},
		{"nginx version: nginx/2.0.0", true},
		{"", false},
		{"nginx: command not found", false},
	}
	for _, tc := range tests {
		if got := nginxRejectHandshake(tc.out); got != tc.want {
			t.Errorf("nginxRejectHandshake(%q) = %v, want %v", tc.out, got, tc.want)
		}
	}
}

func TestNginxListenAddr(t *testing.T) {
	tests := []struct {
		addr, fam, port string
		wildcard, ok    bool
	}{
		{"80", "4", "80", true, true},
		{"443", "4", "443", true, true},
		{"*:8080", "4", "8080", true, true},
		{"0.0.0.0:443", "4", "443", true, true},
		{"[::]:443", "6", "443", true, true},
		{"[::]", "6", "80", true, true},
		{"[::1]:80", "6", "80", false, true},
		{"10.0.0.1", "4", "80", false, true},
		{"10.0.0.1:443", "4", "443", false, true},
		{"localhost:8080", "4", "8080", false, true},
		{"unix:/run/x.sock", "", "", false, false},
		{"[::]:x", "", "", false, false},
		{"[::", "", "", false, false},
		{"*:", "", "", false, false},
	}
	for _, tc := range tests {
		fam, port, wild, ok := nginxListenAddr(tc.addr)
		if ok != tc.ok || (ok && (fam != tc.fam || port != tc.port || wild != tc.wildcard)) {
			t.Errorf("nginxListenAddr(%q) = %q, %q, %v, %v; want %q, %q, %v, %v", tc.addr, fam, port, wild, ok, tc.fam, tc.port, tc.wildcard, tc.ok)
		}
	}
}

func TestParseNginxDump(t *testing.T) {
	ours := filepath.Join(nginxEnable, nginxDefaultSite)
	tests := []struct {
		name  string
		dump  string
		extra map[string]string
		have  []string
		held  map[string][]string
	}{
		{name: "Debian's own site", dump: debianSiteDump, have: []string{"4:80", "6:80"},
			held: map[string][]string{"80": {"/etc/nginx/sites-enabled/default"}}},
		{name: "one-line block", dump: "# configuration file /etc/nginx/conf.d/a.conf:\nserver { listen 443 ssl default_server; server_name x; }\n",
			have: []string{"4:443"}, held: map[string][]string{"443": {"/etc/nginx/conf.d/a.conf"}}},
		{name: "listen split over lines", dump: "# configuration file /etc/nginx/conf.d/a.conf:\nserver {\n  listen\n    [::]:443\n    ssl\n    default_server\n  ;\n}\n",
			have: []string{"6:443"}, held: map[string][]string{"443": {"/etc/nginx/conf.d/a.conf"}}},
		{name: "IPv6 only", dump: "# configuration file /etc/nginx/conf.d/a.conf:\nserver { listen [::]:80; listen [::]:443 ssl; }\n",
			have: []string{"6:443", "6:80"}},
		{name: "old spelling, own address", dump: "# configuration file /etc/nginx/conf.d/a.conf:\nserver { listen 10.0.0.5:443 ssl default; }\n",
			held: map[string][]string{"443": {"/etc/nginx/conf.d/a.conf"}}},
		{name: "comments and quotes", dump: "# configuration file /etc/nginx/conf.d/a.conf:\n# listen 443 ssl default_server;\nserver { add_header X \"a;b # c\"; listen 80; } # listen 8443 default_server;\n",
			have: []string{"4:80"}},
		// servernest.io#292: a # inside a word is not a comment, so the listen after it still counts.
		{name: "# inside a URL", dump: "# configuration file /etc/nginx/conf.d/a.conf:\nserver { return 301 https://x/#a; listen 443 ssl default_server; }\n",
			have: []string{"4:443"}, held: map[string][]string{"443": {"/etc/nginx/conf.d/a.conf"}}},
		{name: "quote inside a word", dump: "# configuration file /etc/nginx/conf.d/a.conf:\nserver { set $a it's; listen 80 default_server; }\n",
			have: []string{"4:80"}, held: map[string][]string{"80": {"/etc/nginx/conf.d/a.conf"}}},
		{name: "quoted listen address", dump: "# configuration file /etc/nginx/conf.d/a.conf:\nserver { listen \"[::]:443\" ssl default_server; }\n",
			have: []string{"6:443"}, held: map[string][]string{"443": {"/etc/nginx/conf.d/a.conf"}}},
		{name: "escaped quote inside quotes", dump: "# configuration file /etc/nginx/conf.d/a.conf:\nserver { add_header X \"a\\\"; listen 8080;\"; listen 80; }\n",
			have: []string{"4:80"}},
		{name: "our own file doesn't count", dump: "# configuration file " + ours + ":\nserver { listen 80 default_server; listen 443 ssl default_server; }\n"},
		{name: "app config about to be written replaces its dump section", dump: sslAppDump,
			extra: map[string]string{"/etc/nginx/sites-enabled/servernest-old.conf": "server { listen 80; }\n"},
			have:  []string{"4:80"}},
		{name: "a new app config adds its ports", dump: rockyDump,
			extra: map[string]string{"/etc/nginx/sites-enabled/servernest-new.conf": "server { listen 443 ssl; listen [::]:443 ssl; }\n"},
			have:  []string{"4:443", "4:80", "6:443", "6:80"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := parseNginxDump(tc.dump, map[string]bool{ours: true}, tc.extra)
			var have []string
			for k := range c.have {
				have = append(have, k)
			}
			sort.Strings(have)
			if !slices.Equal(have, tc.have) {
				t.Errorf("have = %v, want %v", have, tc.have)
			}
			if len(c.held) != len(tc.held) {
				t.Errorf("held = %v, want %v", c.held, tc.held)
			}
			for port, files := range tc.held {
				if !slices.Equal(c.held[port], files) {
					t.Errorf("held[%s] = %v, want %v", port, c.held[port], files)
				}
			}
		})
	}
}

func FuzzParseNginxDump(f *testing.F) {
	for _, s := range []string{debianSiteDump, sslAppDump, rockyDump, "# configuration file /x:\nserver { listen \"[::]:443\" ssl default_server; }", "listen 80;"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, dump string) {
		c := parseNginxDump(dump, nil, nil)
		for k := range c.have {
			fam, port, ok := strings.Cut(k, ":")
			if !ok || (fam != "4" && fam != "6") || !validPort(port) {
				t.Fatalf("bad socket key %q from %q", k, dump)
			}
		}
		for port := range c.held {
			if !validPort(port) {
				t.Fatalf("bad port %q from %q", port, dump)
			}
		}
	})
}

// defaultFile reads our Nginx default site, or "" when there is none.
func defaultFile(f *fakeSys) string {
	b, err := os.ReadFile(filepath.Join(f.root, nginxAvail, nginxDefaultSite))
	if err != nil {
		return ""
	}
	return string(b)
}

func TestDefaultSiteOnlyExistingSockets(t *testing.T) {
	// Rocky: Nginx listens on 80 only. No 443 in the dump means no 443 in our file,
	// so the next restart can't fail on a port another program holds.
	f, env := newFakeSys(t, true, true)
	withNginx(env, "1.26.3", rockyDump, "")
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.com","runtime":"php"}`)); err != nil {
		t.Fatal(err)
	}
	c := defaultFile(f)
	if !strings.Contains(c, "listen 80 default_server;") || !strings.Contains(c, "listen [::]:80 default_server;") {
		t.Fatalf("default site misses port 80:\n%s", c)
	}
	if strings.Contains(c, "443") {
		t.Errorf("default site opens 443, which Nginx doesn't listen on:\n%s", c)
	}
	if l, err := os.Readlink(filepath.Join(f.root, nginxEnable, nginxDefaultSite)); err != nil || l != filepath.Join(nginxAvail, nginxDefaultSite) {
		t.Errorf("default site not enabled: %q %v", l, err)
	}
	if f.exists(defaultTLSCert) {
		t.Error("certificate made without a 443 listen")
	}
	// Nginx reads the default before any app, whatever the name order.
	names := []string{siteFile("shop"), wildFile("aaa", 1), nginxDefaultSite, siteFile("0")}
	sort.Strings(names)
	if names[0] != nginxDefaultSite {
		t.Errorf("sites-enabled order %v: the default site must load first", names)
	}
}

func TestDefaultSiteNoListensNoFile(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	withNginx(env, "1.26.3", "# configuration file /etc/nginx/nginx.conf:\nevents {}\n", "")
	d := env.planDefaultSite(stackNginx, nginxFacts{version: "nginx/1.26.3", dump: "# configuration file /etc/nginx/nginx.conf:\nevents {}\n", ok: true}, nil, false)
	if len(d.files) != 0 || len(d.drop) != 2 {
		t.Errorf("plan without any listen: files %v, drop %v; want none written and ours dropped", d.files, d.drop)
	}
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.com","runtime":"static"}`)); err != nil {
		t.Fatal(err)
	}
	// The new app's own config listens on 80, so the default may take 80 now.
	if c := defaultFile(f); !strings.Contains(c, "listen 80 default_server;") || strings.Contains(c, "443") {
		t.Errorf("default site after the first app:\n%s", c)
	}
}

func TestDefaultSiteDebianKeeps80(t *testing.T) {
	// Debian's own site may serve the customer's /var/www/html: it keeps port 80.
	f, env := newFakeSys(t, true, true)
	if err := os.WriteFile(filepath.Join(f.root, nginxAvail, "default"), []byte("server {}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(nginxAvail, "default"), filepath.Join(f.root, nginxEnable, "default")); err != nil {
		t.Fatal(err)
	}
	withNginx(env, "1.26.3", debianSiteDump+sslAppDump, "")
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.com","runtime":"php"}`)); err != nil {
		t.Fatal(err)
	}
	if !f.exists(filepath.Join(nginxEnable, "default")) {
		t.Fatal("Debian's own Nginx site was turned off")
	}
	c := defaultFile(f)
	if strings.Contains(c, "listen 80") || strings.Contains(c, "listen [::]:80") {
		t.Errorf("default site takes port 80 next to Debian's default server:\n%s", c)
	}
	for _, w := range []string{"listen 443 ssl default_server;", "listen [::]:443 ssl default_server;", "ssl_reject_handshake on;"} {
		if !strings.Contains(c, w) {
			t.Errorf("default site misses %q:\n%s", w, c)
		}
	}
	if f.exists(defaultTLSCert) {
		t.Error("certificate made although Nginx refuses the handshake itself")
	}
	d := env.planDefaultSite(stackNginx, nginxFacts{version: "nginx/1.26.3", dump: debianSiteDump + sslAppDump, ok: true}, nil, false)
	if w := strings.Join(d.warnings, " "); !strings.Contains(w, "Port 80") || !strings.Contains(w, "sites-enabled/default") {
		t.Errorf("warnings = %q, want Debian's site on port 80 named", w)
	}
}

func TestDefaultSiteAddsPortOfAppBeingWritten(t *testing.T) {
	// HTTPS for the first time: the app's new config opens 443, so the default takes it too.
	f, env := newFakeSys(t, true, true)
	withNginx(env, "1.18.0", rockyDump, "")
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.com","runtime":"php"}`)); err != nil {
		t.Fatal(err)
	}
	rec, err := env.readApp("shop")
	if err != nil {
		t.Fatal(err)
	}
	rec.SSL = &appSSL{Redirect: true}
	w, err := env.openWeb(context.Background(), "shop", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.write(rec, false); err != nil {
		t.Fatal(err)
	}
	c := defaultFile(f)
	if !strings.Contains(c, "listen 443 ssl default_server;") || !strings.Contains(c, "ssl_certificate "+defaultTLSCert) {
		t.Fatalf("default site without the new 443 (old Nginx: certificate):\n%s", c)
	}
	// The pair is valid, the key private, and a second call keeps it.
	pair, err := tls.LoadX509KeyPair(filepath.Join(f.root, defaultTLSCert), filepath.Join(f.root, defaultTLSKey))
	if err != nil {
		t.Fatal(err)
	}
	if pair.Leaf.Subject.CommonName != defaultTLSName || len(pair.Leaf.DNSNames) != 0 {
		t.Errorf("default certificate names something: CN=%q SAN=%v", pair.Leaf.Subject.CommonName, pair.Leaf.DNSNames)
	}
	for p, want := range map[string]os.FileMode{defaultTLSKey: 0o600, defaultTLSDir: 0o700} {
		if fi, err := os.Stat(filepath.Join(f.root, p)); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s mode %v %v, want %v", p, fi.Mode().Perm(), err, want)
		}
	}
	before, _ := os.ReadFile(filepath.Join(f.root, defaultTLSCert))
	if made, err := env.ensureDefaultCert(); made || err != nil {
		t.Errorf("ensureDefaultCert on a good pair = %v, %v; want no new one", made, err)
	}
	if left, _ := filepath.Glob(filepath.Join(f.root, defaultTLSDir, "*.new")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
	// A key that doesn't match the certificate (a cut-off renewal) makes a new pair.
	if err := os.WriteFile(filepath.Join(f.root, defaultTLSKey), []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if made, err := env.ensureDefaultCert(); !made || err != nil {
		t.Fatalf("ensureDefaultCert on a broken pair = %v, %v; want a new one", made, err)
	}
	after, _ := os.ReadFile(filepath.Join(f.root, defaultTLSCert))
	if string(after) == string(before) {
		t.Error("certificate not replaced with its new key")
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(f.root, defaultTLSCert), filepath.Join(f.root, defaultTLSKey)); err != nil {
		t.Errorf("new pair doesn't load: %v", err)
	}
	blk, _ := pem.Decode(after)
	if blk == nil {
		t.Fatal("certificate is not PEM")
	}
	if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultSiteUnreadableConfigChangesNothing(t *testing.T) {
	tests := []struct {
		name string
		dump string
		fail bool
	}{
		{name: "nginx -T fails", fail: true},
		{name: "dump at the output cap", dump: rockyDump + strings.Repeat("# filler\n", nginxDumpMax/9+1)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, env := newFakeSys(t, true, true)
			withNginx(env, "1.26.3", tc.dump, "")
			if tc.fail {
				f.failAlso = "nginx -T"
			}
			if err := os.WriteFile(filepath.Join(f.root, nginxAvail, nginxDefaultSite), []byte("theirs"), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.com","runtime":"php"}`)); err != nil {
				t.Fatal(err)
			}
			if c := defaultFile(f); c != "theirs" {
				t.Errorf("default site changed from a config that couldn't be read:\n%s", c)
			}
		})
	}
}

// failTestWithDefault makes `nginx -t` fail while our default site is enabled.
func failTestWithDefault(f *fakeSys, env *AppEnv) {
	base := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "nginx" && len(args) == 1 && args[0] == "-t" && f.exists(filepath.Join(nginxEnable, nginxDefaultSite)) {
			f.calls = append(f.calls, "nginx -t (failed)")
			return "nginx: [emerg] a duplicate default server", errors.New("exit 1")
		}
		return base(ctx, name, args...)
	}
}

func TestDefaultSiteBestEffortInAppOperations(t *testing.T) {
	// A default site that breaks the config test must not stop the app change.
	f, env := newFakeSys(t, true, true)
	withNginx(env, "1.26.3", rockyDump, "")
	failTestWithDefault(f, env)
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.com","runtime":"php"}`)); err != nil {
		t.Fatalf("app.create failed because of the default site: %v", err)
	}
	if f.exists(filepath.Join(nginxEnable, nginxDefaultSite)) || f.exists(filepath.Join(nginxAvail, nginxDefaultSite)) {
		t.Error("the default site that failed the test was left in place")
	}
	if !f.exists(filepath.Join(nginxEnable, siteFile("shop"))) {
		t.Error("the app's own site is missing")
	}
	// The same through a later app change, which also keeps the warning.
	rec, _ := env.readApp("shop")
	w, err := env.openWeb(context.Background(), "shop", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.write(rec, false); err != nil {
		t.Fatal(err)
	}
	if err := w.test(context.Background(), "the change"); err != nil {
		t.Fatalf("test = %v, want the default site left out", err)
	}
	if !strings.Contains(strings.Join(w.warnings, " "), "left out") {
		t.Errorf("warnings = %v", w.warnings)
	}
}

func TestStackSetDefaultBestEffort(t *testing.T) {
	f, env := stackFake(t)
	// A server from before #280: no default site yet.
	for _, p := range []string{filepath.Join(nginxEnable, nginxDefaultSite), filepath.Join(nginxAvail, nginxDefaultSite)} {
		if err := os.Remove(filepath.Join(f.root, p)); err != nil {
			t.Fatal(err)
		}
	}
	withNginx(env, "1.26.3", rockyDump, "")
	failTestWithDefault(f, env)
	setStack(t, env, stackCombined)
	if f.exists(filepath.Join(nginxEnable, nginxDefaultSite)) {
		t.Error("a default site that fails the config test stayed after the stack change")
	}
	if s, _ := env.webStack(); s != stackCombined {
		t.Errorf("stack = %s, want the change to go through", s)
	}
}

func TestDefaultSitePutBackOnFailedCreate(t *testing.T) {
	// Every create failure after the web config is written puts the default site back,
	// not only a failed config test (here: the reload fails).
	f, env := newFakeSys(t, true, true)
	withNginx(env, "1.26.3", rockyDump, "")
	f.failAlso = "systemctl reload-or-restart nginx"
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.com","runtime":"php"}`)); err == nil {
		t.Fatal("create passed a failing reload")
	}
	if f.exists(filepath.Join(nginxEnable, nginxDefaultSite)) || f.exists(filepath.Join(nginxAvail, nginxDefaultSite)) {
		t.Error("default site left behind after the failed create")
	}
}

func TestApacheDefaultHTTPS(t *testing.T) {
	alone := apacheDefault(stackApache, false)
	i80, i443 := strings.Index(alone, "<VirtualHost *:80>"), strings.Index(alone, "<VirtualHost *:443>")
	if i80 < 0 || i443 < 0 {
		t.Fatalf("Apache alone needs a default on 80 and 443:\n%s", alone)
	}
	https := alone[i443:]
	for _, w := range []string{"SSLEngine on", "SSLCertificateFile " + defaultTLSCert, "SSLCertificateKeyFile " + defaultTLSKey, "Require all denied"} {
		if !strings.Contains(https, w) {
			t.Errorf("443 default misses %q", w)
		}
	}
	if strings.Contains(alone, "letsencrypt") || strings.Contains(alone, appsDir) {
		t.Errorf("default vhost points at an app or its certificate:\n%s", alone)
	}
	if c := apacheDefault(stackApache, true); !strings.Contains(c, "<VirtualHost "+apacheBackend+">") || !strings.Contains(c, "<VirtualHost *:443>") {
		t.Errorf("Apache alone with the page cache:\n%s", c)
	}
	if c := apacheDefault(stackCombined, false); strings.Contains(c, "*:443") || strings.Contains(c, "SSLEngine") {
		t.Errorf("combined stack: Apache must not get a 443 default:\n%s", c)
	}
	// Apache picks the first vhost in file order for unknown names: the default
	// first, exact names next, wildcards last (#224).
	names := []string{wildFile("aaa", 1), siteFile("zeta"), apacheDefaultSite, siteFile("0shop"), wildFile("0", 98), legacyWildFile("0")}
	sort.Strings(names)
	if names[0] != apacheDefaultSite || !strings.HasPrefix(names[len(names)-1], wildcardPrefix) || !strings.HasPrefix(names[len(names)-2], wildcardPrefix) {
		t.Errorf("sites-enabled order %v: default, then exact names, then wildcards", names)
	}
}

func TestApacheStackGetsHTTPSDefault(t *testing.T) {
	f, env := stackFake(t)
	withNginx(env, "1.26.3", rockyDump, "")
	setStack(t, env, stackApache)
	if c := f.read(t, filepath.Join(apacheAvail, apacheDefaultSite)); !strings.Contains(c, "<VirtualHost *:443>") {
		t.Fatalf("Apache stack default:\n%s", c)
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(f.root, defaultTLSCert), filepath.Join(f.root, defaultTLSKey)); err != nil {
		t.Errorf("the certificate the 443 default uses: %v", err)
	}
	if l, err := os.Readlink(filepath.Join(f.root, apacheEnable, apacheDefaultSite)); err != nil || l != filepath.Join(apacheAvail, apacheDefaultSite) {
		t.Errorf("Apache default not enabled: %q %v", l, err)
	}
	if f.exists(filepath.Join(apacheEnable, apacheDistroSite)) {
		t.Error("Apache's own site still on")
	}
	setStack(t, env, stackCombined)
	if c := f.read(t, filepath.Join(apacheAvail, apacheDefaultSite)); strings.Contains(c, "*:443") {
		t.Errorf("combined stack default:\n%s", c)
	}
	if c := defaultFile(f); !strings.Contains(c, "listen 80 default_server;") {
		t.Errorf("Nginx in front has no default site:\n%s", c)
	}
}

// oldServer is a server an older agent set up: one app, no default site yet.
func oldServer(t *testing.T) (*fakeSys, *AppEnv) {
	t.Helper()
	f, env := newFakeSys(t, true, true)
	if err := env.saveApp(appRecord{Name: "shop", Domain: "shop.example.com", Runtime: "static", SystemUser: appUser("shop")}); err != nil {
		t.Fatal(err)
	}
	return f, env
}

func TestRepairDefaultSite(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	// No apps: a server ServerNest doesn't run websites on is left alone.
	if w, err := env.RepairDefaultSite(context.Background()); err != nil || len(w) != 0 || len(f.calls) != 0 {
		t.Fatalf("RepairDefaultSite without apps = %v, %v; calls %v", w, err, f.calls)
	}
	f, env = oldServer(t)
	withNginx(env, "1.24.0", rockyDump+sslAppDump, ssListening("4:80", "6:80", "4:443", "6:443"))
	if _, err := env.RepairDefaultSite(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := defaultFile(f); !strings.Contains(c, "ssl_reject_handshake on;") || !strings.Contains(c, "listen [::]:443 ssl default_server;") {
		t.Errorf("repaired default site:\n%s", c)
	}
	order := strings.Join(f.calls, "|")
	test, reload, ss := strings.Index(order, "nginx -t"), strings.Index(order, "systemctl reload nginx"), strings.Index(order, "ss -H -ltnp")
	if test < 0 || reload < test || ss < reload {
		t.Errorf("want config test, reload, then the port check: %s", order)
	}
	// Nothing to do the second time: no test, no reload.
	f.calls = nil
	if _, err := env.RepairDefaultSite(context.Background()); err != nil {
		t.Fatal(err)
	}
	if contains(f.calls, "systemctl") || contains(f.calls, "nginx -t") {
		t.Errorf("second repair changed something: %v", f.calls)
	}
}

func TestRepairDefaultSitePutsBack(t *testing.T) {
	tests := []struct {
		name       string
		version    string
		ss         string
		fail       string
		blockCert  bool
		wantReload bool // reloaded again after putting back
	}{
		{name: "config test fails", version: "1.24.0", fail: "nginx -t"},
		{name: "reload fails", version: "1.24.0", fail: "systemctl reload nginx"},
		{name: "Nginx not listening after the reload", version: "1.24.0", ss: ssListening("4:80"), wantReload: true},
		{name: "ss fails", version: "1.24.0", fail: "ss ", wantReload: true},
		{name: "certificate can't be written", version: "1.18.0", blockCert: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, env := oldServer(t)
			withNginx(env, tc.version, rockyDump+sslAppDump, tc.ss)
			f.failAlso = tc.fail
			if tc.blockCert {
				// A file where the certificate folder belongs: writing fails.
				if err := os.MkdirAll(filepath.Join(f.root, filepath.Dir(defaultTLSDir)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(f.root, defaultTLSDir), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := env.RepairDefaultSite(context.Background()); err == nil {
				t.Fatal("repair reported success")
			}
			if f.exists(filepath.Join(nginxEnable, nginxDefaultSite)) || f.exists(filepath.Join(nginxAvail, nginxDefaultSite)) {
				t.Error("default site left behind")
			}
			reloads := 0
			for _, c := range f.calls {
				if strings.HasPrefix(c, "systemctl reload nginx") {
					reloads++
				}
			}
			if tc.wantReload && reloads < 2 {
				t.Errorf("put back without reloading again: %v", f.calls)
			}
			if tc.fail == "nginx -t" && reloads != 0 {
				t.Error("reloaded a config that failed its test")
			}
		})
	}
}

func TestDpkgUnchanged(t *testing.T) {
	f, env := newFakeSys(t, true, false)
	p := filepath.Join(apacheAvail, apacheDistroSite)
	if env.dpkgUnchanged(p) {
		t.Error("no dpkg status: must be unsure (false)")
	}
	distroApacheDefault(t, f, false)
	if !env.dpkgUnchanged(p) {
		t.Error("file as shipped not recognised")
	}
	if env.dpkgUnchanged("/etc/apache2/apache2.conf") {
		t.Error("missing file counted as unchanged")
	}
	distroApacheDefault(t, f, true)
	if env.dpkgUnchanged(p) {
		t.Error("changed file counted as unchanged")
	}
}

func TestDistroSiteOff(t *testing.T) {
	enable, avail := filepath.Join(apacheEnable, apacheDistroSite), filepath.Join(apacheAvail, apacheDistroSite)
	f, env := newFakeSys(t, true, false)
	distroApacheDefault(t, f, false)
	if off, _ := env.distroSiteOff(enable, avail); !off {
		t.Error("relative link to the shipped file not turned off")
	}
	distroApacheDefault(t, f, true)
	if off, warn := env.distroSiteOff(enable, avail); off || warn == "" {
		t.Errorf("distroSiteOff(changed) = %v, %q; want false with a warning", off, warn)
	}
	// A copy instead of a link is somebody's own file.
	distroApacheDefault(t, f, false)
	if err := os.Remove(filepath.Join(f.root, enable)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, enable), []byte("<VirtualHost *:80>\n</VirtualHost>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if off, warn := env.distroSiteOff(enable, avail); off || warn == "" {
		t.Errorf("distroSiteOff(copy) = %v, %q; want false with a warning", off, warn)
	}
}

func TestStackStatusReportsDefaultSiteWarnings(t *testing.T) {
	status := func(env *AppEnv) []string {
		t.Helper()
		out, err := StackActions(env)["web.stack.status"](context.Background(), stackOp("web.stack.status", `{}`))
		if err != nil {
			t.Fatal(err)
		}
		w, ok := out.(map[string]any)["default_site"].([]string)
		if !ok {
			t.Fatalf("status has no default_site list: %v", out)
		}
		return w
	}
	// No apps: nothing to say.
	_, env := newFakeSys(t, true, true)
	withNginx(env, "1.26.3", debianSiteDump, "")
	if w := status(env); len(w) != 0 {
		t.Errorf("warnings without apps = %v", w)
	}
	// Debian's own site keeps port 80: the server page says so, and nothing changes.
	f, env := oldServer(t)
	withNginx(env, "1.26.3", debianSiteDump+sslAppDump, "")
	w := status(env)
	// The server from before #280 has no default site yet: that is on the list too (servernest.io#292).
	if len(w) != 2 || !strings.Contains(w[0], "Port 80: /etc/nginx/sites-enabled/default") || w[1] != defaultMissingWarning {
		t.Errorf("warnings = %v", w)
	}
	if contains(f.calls, "systemctl") || contains(f.calls, "nginx -t") || f.exists(filepath.Join(nginxAvail, nginxDefaultSite)) {
		t.Errorf("status changed something: %v", f.calls)
	}
	// Once the default site is in place, only the line about Debian's site stays.
	withNginx(env, "1.26.3", debianSiteDump+sslAppDump, ssListening("4:443", "6:443"))
	if _, err := env.RepairDefaultSite(context.Background()); err != nil {
		t.Fatal(err)
	}
	if w := status(env); len(w) != 1 || !strings.Contains(w[0], "Port 80: /etc/nginx/sites-enabled/default") {
		t.Errorf("warnings after the repair = %v", w)
	}
}

func TestStackStatusReportsLeftOutDefaultSite(t *testing.T) {
	// An app change had to leave the default site out (its config test failed): the
	// daily status keeps saying so until it is back (servernest.io#292).
	f, env := newFakeSys(t, true, true)
	withNginx(env, "1.26.3", rockyDump, "")
	failTestWithDefault(f, env)
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.com","runtime":"php"}`)); err != nil {
		t.Fatal(err)
	}
	out, err := StackActions(env)["web.stack.status"](context.Background(), stackOp("web.stack.status", `{}`))
	if err != nil {
		t.Fatal(err)
	}
	if w := out.(map[string]any)["default_site"].([]string); !slices.Contains(w, defaultMissingWarning) {
		t.Errorf("status warnings = %v, want the missing default site", w)
	}
}

// nginxProc lays out what the kernel shows for an Nginx master (pid 123) holding
// the given listening sockets; other is a listener of another program.
func nginxProc(t *testing.T, f *fakeSys, nginx map[string]string, other string) {
	t.Helper()
	fd := filepath.Join(f.root, "proc", "123", "fd")
	for _, d := range []string{fd, filepath.Join(f.root, "proc", "net"), filepath.Join(f.root, "run")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(f.root, "run", "nginx.pid"), []byte("123\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	head := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	tcp, tcp6 := head, head
	row := func(addr, inode, st string) string {
		return "   0: " + addr + " 00000000:0000 " + st + " 00000000:00000000 00:00000000 00000000     0        0 " + inode + " 1 0000000000000000 100 0 0 10 0\n"
	}
	n := 3
	for key, inode := range nginx {
		fam, port, _ := strings.Cut(key, ":")
		hexPort := strings.ToUpper(strconv.FormatInt(int64(procAtoi(t, port)), 16))
		for len(hexPort) < 4 {
			hexPort = "0" + hexPort
		}
		if fam == "6" {
			tcp6 += row("00000000000000000000000000000000:"+hexPort, inode, "0A")
		} else {
			tcp += row("00000000:"+hexPort, inode, "0A")
		}
		if err := os.Symlink("socket:["+inode+"]", filepath.Join(fd, strconv.Itoa(n))); err != nil {
			t.Fatal(err)
		}
		n++
	}
	if other != "" {
		tcp += row("00000000:01BB", other, "0A") // 443, held by another program
	}
	tcp += row("0100007F:0050", "999", "01") // an established connection, not a listener
	if err := os.Symlink("socket:[999]", filepath.Join(fd, "99")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", filepath.Join(fd, "0")); err != nil {
		t.Fatal(err)
	}
	for p, c := range map[string]string{"tcp": tcp, "tcp6": tcp6} {
		if err := os.WriteFile(filepath.Join(f.root, "proc", "net", p), []byte(c), 0o444); err != nil {
			t.Fatal(err)
		}
	}
}

func procAtoi(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestNginxListeningFromProc(t *testing.T) {
	// No ss on the system (minimal Rocky): /proc alone decides.
	tests := []struct {
		name  string
		nginx map[string]string
		other string
		want  []string
		ok    bool
	}{
		{name: "all sockets held by Nginx", nginx: map[string]string{"4:80": "101", "6:80": "102", "4:443": "103", "6:443": "104"}, want: []string{"4:80", "6:80", "4:443", "6:443"}, ok: true},
		{name: "443 held by another program", nginx: map[string]string{"4:80": "101"}, other: "555", want: []string{"4:80", "4:443"}},
		{name: "IPv6 socket missing", nginx: map[string]string{"4:443": "103"}, want: []string{"4:443", "6:443"}},
		{name: "a connection on 80 is not a listener", nginx: map[string]string{"4:443": "103"}, want: []string{"4:80"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			listenSettle = 0
			f, env := newFakeSys(t, true, true)
			f.failAlso = "ss "
			nginxProc(t, f, tc.nginx, tc.other)
			err := env.nginxListening(context.Background(), tc.want)
			if (err == nil) != tc.ok {
				t.Fatalf("nginxListening(%v) = %v, want ok=%v", tc.want, err, tc.ok)
			}
			if contains(f.calls, "ss ") {
				t.Errorf("ss used although /proc could tell: %v", f.calls)
			}
		})
	}
	// No pid file and no ss: can't tell, so it fails (and the caller puts back).
	listenSettle = 0
	f, env := newFakeSys(t, true, true)
	f.failAlso = "ss "
	if err := env.nginxListening(context.Background(), []string{"4:80"}); err == nil {
		t.Error("no /proc and no ss counted as listening")
	}
	// A pid file that isn't a number is not followed.
	nginxProc(t, f, map[string]string{"4:80": "101"}, "")
	if err := os.WriteFile(filepath.Join(f.root, "run", "nginx.pid"), []byte("../123"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := env.nginxListening(context.Background(), []string{"4:80"}); err == nil {
		t.Error("odd pid file followed")
	}
	if got := env.nginxListening(context.Background(), nil); got != nil {
		t.Errorf("nothing wanted = %v", got)
	}
}

func TestNginxListeningWaitsForReload(t *testing.T) {
	// The reload signal is sent before the master opens its sockets: a later try counts.
	listenSettle = 0
	_, env := newFakeSys(t, true, true)
	tries := 0
	env.Run = func(_ context.Context, name string, args ...string) (string, error) {
		if name == "ss" {
			tries++
			if tries < 3 {
				return "", nil
			}
			return ssListening("4:443"), nil
		}
		return "", nil
	}
	if err := env.nginxListening(context.Background(), []string{"4:443"}); err != nil || tries != 3 {
		t.Errorf("nginxListening = %v after %d tries, want success on the third", err, tries)
	}
	tries = -100 // never listens
	if err := env.nginxListening(context.Background(), []string{"4:443"}); err == nil {
		t.Error("never listening counted as listening")
	}
	if tries != -100+listenTries {
		t.Errorf("tried %d times, want %d", tries+100, listenTries)
	}
}
