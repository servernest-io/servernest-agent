// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hasWildName is true when a server name line (Apache ServerName/ServerAlias, Nginx
// server_name) holds a wildcard. The own-rules include line ("…/*.conf") is not a name.
func hasWildName(conf string) bool {
	for _, l := range strings.Split(conf, "\n") {
		f := strings.Fields(strings.TrimSuffix(strings.TrimSpace(l), ";"))
		if len(f) < 2 || (f[0] != "ServerName" && f[0] != "ServerAlias" && f[0] != "server_name") {
			continue
		}
		for _, n := range f[1:] {
			if strings.HasPrefix(n, "*.") {
				return true
			}
		}
	}
	return false
}

// rewriteShop writes, tests and reloads shop's web config, as any site change does.
func rewriteShop(t *testing.T, env *AppEnv) error {
	t.Helper()
	rec, err := env.readApp("shop")
	if err != nil {
		t.Fatal(err)
	}
	w, err := env.openWeb(context.Background(), "shop", false)
	if err != nil {
		t.Fatal(err)
	}
	return env.applyWeb(context.Background(), w, rec, "the site")
}

// TestCustomRulesIncluded (servernest.io#327): every stack includes the site's own
// folders, after ServerNest's rules on Nginx and before them on Apache, and the
// folders, README and empty page cache file are made on the first write.
func TestCustomRulesIncluded(t *testing.T) {
	for _, stack := range []string{stackNginx, stackApache, stackCombined} {
		t.Run(stack, func(t *testing.T) {
			f, _, _ := domainSys(t, stack)
			for _, p := range []string{customNginxDir("shop"), customApacheDir("shop")} {
				if fi, err := os.Stat(filepath.Join(f.root, p)); err != nil || !fi.IsDir() {
					t.Fatalf("%s not made: %v", p, err)
				}
			}
			if f.read(t, customVCL("shop")) != customVCLStub || !strings.Contains(f.read(t, filepath.Join(customDir("shop"), "README")), "never changes or deletes them") {
				t.Fatal("README or page cache file missing")
			}
			if stackUsesNginx(stack) {
				c := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
				inc := "include " + customNginxDir("shop") + "/*.conf;"
				// One per server block that shows the site (not the plain redirects).
				if n := strings.Count(c, "    root "+filepath.Join(appsDir, "shop", "public")+";"); n == 0 || strings.Count(c, inc) != n {
					t.Fatalf("one include per site server block expected:\n%s", c)
				}
				// After ServerNest's own regex locations, which Nginx tries in order.
				if i, j := strings.Index(c, "location ~ /\\.(?!well-known/)"), strings.Index(c, inc); i < 0 || j < i {
					t.Fatalf("the include must come after the safety rules:\n%s", c)
				}
			}
			if stackUsesApache(stack) {
				c := f.read(t, filepath.Join(apacheAvail, siteFile("shop")))
				inc := "IncludeOptional " + customApacheDir("shop") + "/*.conf"
				if !strings.Contains(c, inc) {
					t.Fatalf("no include:\n%s", c)
				}
				// Before ServerNest's own sections, so ours win (Apache: the later section of a kind wins).
				if i, j := strings.Index(c, inc), strings.Index(c, "<LocationMatch \"/\\.(?!well-known/)\">"); j < 0 || i > j {
					t.Fatalf("the include must come before the safety rules:\n%s", c)
				}
			}
		})
	}
}

// TestCustomFilesNeverTouched: a site change leaves the own files exactly as they were.
func TestCustomFilesNeverTouched(t *testing.T) {
	f, env, _ := domainSys(t, stackNginx)
	own := filepath.Join(f.root, customNginxDir("shop"), "redirects.conf")
	if err := os.WriteFile(own, []byte("location = /old { return 301 /new; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	vcl := filepath.Join(f.root, customVCL("shop"))
	if err := os.WriteFile(vcl, []byte("sub sn_custom_recv { }\nsub sn_custom_backend_response { }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := rewriteShop(t, env); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(own); string(b) != "location = /old { return 301 /new; }\n" {
		t.Fatalf("own file changed: %q", b)
	}
	if b, _ := os.ReadFile(vcl); !strings.HasPrefix(string(b), "sub sn_custom_recv { }") {
		t.Fatalf("own page cache file changed: %q", b)
	}
	if got := env.customFiles("shop"); len(got["nginx"]) != 1 || got["nginx"][0] != "redirects.conf" || len(got["varnish"]) != 1 {
		t.Fatalf("customFiles = %v", got)
	}
}

// TestCustomUnsafeFilesRefused: a file or folder others can write, or a link, stops
// the change before anything is written, and the message names it.
func TestCustomUnsafeFilesRefused(t *testing.T) {
	cases := map[string]func(root string) string{
		"file others can write": func(root string) string {
			p := filepath.Join(customNginxDir("shop"), "x.conf")
			_ = os.WriteFile(filepath.Join(root, p), []byte("# x\n"), 0o644)
			_ = os.Chmod(filepath.Join(root, p), 0o666)
			return p
		},
		"folder others can write": func(root string) string {
			_ = os.Chmod(filepath.Join(root, customApacheDir("shop")), 0o777)
			return customApacheDir("shop")
		},
		"link": func(root string) string {
			p := filepath.Join(customNginxDir("shop"), "y.conf")
			_ = os.Symlink("/etc/passwd", filepath.Join(root, p))
			return p
		},
		"page cache file others can write": func(root string) string {
			_ = os.Chmod(filepath.Join(root, customVCL("shop")), 0o646)
			return customVCL("shop")
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			f, env, _ := domainSys(t, stackNginx)
			conf := filepath.Join(nginxAvail, siteFile("shop"))
			before := f.read(t, conf)
			bad := mk(f.root)
			err := rewriteShop(t, env)
			if err == nil || !strings.Contains(err.Error(), bad) {
				t.Fatalf("want a refusal naming %s, got %v", bad, err)
			}
			if f.read(t, conf) != before {
				t.Fatal("the site's config changed although the change was refused")
			}
		})
	}
}

// TestCustomTestErrorNamesFile: when the web server's test fails in an own file,
// the message says so and names the file and line; otherwise the usual message.
func TestCustomTestErrorNamesFile(t *testing.T) {
	_, env, _ := domainSys(t, stackNginx)
	base := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "nginx" && len(args) == 1 && args[0] == "-t" {
			return "nginx: [emerg] unknown directive \"rewrit\" in " + customNginxDir("shop") + "/redirects.conf:3\nnginx: configuration file /etc/nginx/nginx.conf test failed\n", errors.New("exit 1")
		}
		return base(ctx, name, args...)
	}
	err := rewriteShop(t, env)
	if err == nil || !strings.Contains(err.Error(), "didn't change this site") || !strings.Contains(err.Error(), "redirects.conf:3") || !strings.Contains(err.Error(), "rewrit") {
		t.Fatalf("got %v", err)
	}
	if customTestError("Nginx", "nginx: [emerg] something in /etc/nginx/sites-enabled/x:1\n") != nil {
		t.Fatal("a problem outside the own folder must not be blamed on it")
	}
}

// TestCustomVCL: the page cache includes the own file and calls its subroutines
// after the safety checks.
func TestCustomVCL(t *testing.T) {
	r := appRecord{Name: "shop", Domain: "shop.example.com", Runtime: "php", Varnish: &appVarnish{TTLSeconds: 300, MemoryMB: 128}}
	vcl, err := varnishVCL(r, stackNginx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(vcl, `include "`+customVCL("shop")+`";`) {
		t.Fatalf("no include:\n%s", vcl)
	}
	if i, j := strings.Index(vcl, `if (!req.http.X-Real-IP)`), strings.Index(vcl, "call sn_custom_recv;"); i < 0 || j < i {
		t.Fatalf("sn_custom_recv must run after the safety checks:\n%s", vcl)
	}
	if i, j := strings.Index(vcl, "if (bereq.uncacheable)"), strings.Index(vcl, "call sn_custom_backend_response;"); i < 0 || j < i {
		t.Fatalf("sn_custom_backend_response misplaced:\n%s", vcl)
	}
}

// TestCustomRemovedWithSite: deleting a site keeps its own rules aside, so a new
// site with the same name starts without them.
func TestCustomRemovedWithSite(t *testing.T) {
	f, env, _ := domainSys(t, stackNginx)
	own := filepath.Join(customNginxDir("shop"), "x.conf")
	if err := os.WriteFile(filepath.Join(f.root, own), []byte("# mine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := env.removeCustom("shop"); err != nil {
		t.Fatal(err)
	}
	if f.exists(customDir("shop")) {
		t.Fatal("the folder stayed where a new site would pick it up")
	}
	kept, _ := filepath.Glob(filepath.Join(f.root, customRoot, ".removed", "shop-*", "nginx", "x.conf"))
	if len(kept) != 1 {
		t.Fatal("the own rules were not kept aside")
	}
}
