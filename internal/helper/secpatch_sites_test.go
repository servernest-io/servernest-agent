// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// An Nginx dump with our app (shop.example.com), a site Ploi set up and the catch-all.
const otherNginxDump = `nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
# configuration file /etc/nginx/sites-enabled/shop.conf:
server {
    listen 80;
    server_name shop.example.com www.shop.example.com;
}
# configuration file /etc/nginx/sites-enabled/blog.example.org:
server {
    listen 80;
    server_name blog.example.org www.blog.example.org; # managed by Ploi
    location / { return 301 https://x/#server_name evil.example; }
}
# configuration file /etc/nginx/sites-enabled/00-default.conf:
server {
    listen 80 default_server;
    server_name _;
    return 444;
}
`

const otherApacheSites = `VirtualHost configuration:
*:80                   is a NameVirtualHost
         default server forge.example.net (/etc/apache2/sites-enabled/forge.conf:1)
         port 80 namevhost forge.example.net (/etc/apache2/sites-enabled/forge.conf:1)
                 alias www.forge.example.net
         port 80 namevhost wiki.example.net (/etc/apache2/sites-enabled/wiki.conf:1)
*:443                  secure.example.net (/etc/apache2/sites-enabled/secure.conf:2)
ServerRoot: "/etc/apache2"
Main DocumentRoot: "/var/www/html"
`

func TestNginxServerNames(t *testing.T) {
	got := nginxServerNames(otherNginxDump)
	want := []string{"shop.example.com", "www.shop.example.com", "blog.example.org", "www.blog.example.org", "_"}
	if !reflect.DeepEqual(got, want) { // the "#server_name" inside the URL is not a directive
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestApacheVhostNames(t *testing.T) {
	got := apacheVhostNames(otherApacheSites)
	want := []string{"forge.example.net", "forge.example.net", "www.forge.example.net", "wiki.example.net", "secure.example.net"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestCleanSiteNames(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []string
		ours map[string]bool
		max  int
		want []string
	}{
		{"plain names, www folded", []string{"Blog.Example.org", "www.blog.example.org", "wiki.example.net"}, nil, 20, []string{"blog.example.org", "wiki.example.net"}},
		{"ours left out, www too", []string{"shop.example.com", "www.shop.example.com", "a.example.org"}, map[string]bool{"shop.example.com": true}, 20, []string{"a.example.org"}},
		{"leading dot", []string{".example.org"}, nil, 20, []string{"example.org"}},
		{"not plain host names", []string{"_", "*.example.org", "example.*", "~^(?<x>.+)\\.example\\.org$", "$host", "127.0.0.1", "[::1]", "localhost", "app.localhost", "example.org:8080", "-bad.example.org", "a..example.org", "", strings.Repeat("a", 64) + ".org"}, nil, 20, nil},
		{"stops at max", []string{"a.example.org", "b.example.org", "c.example.org"}, nil, 2, []string{"a.example.org", "b.example.org"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := cleanSiteNames(tc.in, tc.ours, tc.max); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestOtherSitesFromBothWebServers(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.nginxDump, f.apacheSites = otherNginxDump, otherApacheSites
	got := env.otherSites(context.Background())
	want := []string{"blog.example.org", "forge.example.net", "wiki.example.net", "secure.example.net"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// On Rocky and other RHEL-like systems there is no apache2ctl, and apachectl refuses -S: the sites come
// from httpd -S (servernest.io#567, found in the lab on Rocky 10).
func TestOtherSitesFromHttpdOnRHEL(t *testing.T) {
	_, env := newFakePkgs(t, "dnf")
	run := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		switch {
		case name == "apache2ctl" || name == "apachectl" && len(args) > 0 && args[0] == "-S":
			return "", errors.New("not here")
		case name == "httpd" && len(args) > 0 && args[0] == "-S":
			return otherApacheSites, nil
		}
		return run(ctx, name, args...)
	}
	got := env.otherSites(context.Background())
	want := []string{"forge.example.net", "wiki.example.net", "secure.example.net"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestPatchUndoesWhenAnOtherWebsiteBreaks(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.nginxDump = otherNginxDump
	f.otherBroken = map[string]string{"blog.example.org": "after"}
	o := runPatch(t, env, phpFix)
	if o.Result != "undone" || !o.Undone {
		t.Fatalf("result %+v", o)
	}
	if o.Before.Sites != 2 || o.Before.Other != 1 || o.Before.Broken != 0 {
		t.Errorf("before %+v", o.Before)
	}
	if o.After.OK || o.After.Sites != 2 || o.After.Other != 1 || o.After.Broken != 1 {
		t.Errorf("after %+v", o.After)
	}
	if !o.AfterUndo.OK || o.AfterUndo.Broken != 0 || o.AfterUndo.Other != 1 {
		t.Errorf("after undo %+v", o.AfterUndo)
	}
}

func TestPatchIgnoresAnOtherWebsiteBrokenBefore(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.nginxDump = otherNginxDump
	f.otherBroken = map[string]string{"blog.example.org": "always"}
	o := runPatch(t, env, phpFix)
	if o.Result == "undone" || o.Undone || !o.After.OK {
		t.Fatalf("a site broken before the fix undid it: %+v after %+v", o, o.After)
	}
	if o.Before.Broken != 1 || o.After.Other != 0 || o.After.Sites != 1 {
		t.Errorf("before %+v after %+v", o.Before, o.After)
	}
}

func TestPatchWithoutOtherWebsitesIsUnchanged(t *testing.T) {
	_, env := newFakePkgs(t, "apt")
	o := runPatch(t, env, phpFix)
	if o.After == nil || !o.After.OK || o.After.Sites != 1 || o.After.Other != 0 {
		t.Fatalf("result %+v after %+v", o, o.After)
	}
}

// A slow site the time limit cuts short is left out, never counted as broken: otherwise a
// slow site could undo a good fix (servernest.io#567).
func TestCheckOthersLeavesOutChecksCutShort(t *testing.T) {
	pause := checkPause
	checkPause = 0
	t.Cleanup(func() { checkPause = pause })
	var calls atomic.Int32
	env := &AppEnv{Page: func(ctx context.Context, d string) (int, []byte, error) {
		calls.Add(1)
		if d == "slow.example.org" {
			<-ctx.Done()
			return 0, nil, ctx.Err()
		}
		return 200, []byte("ok"), nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	got := env.checkOthers(ctx, []string{"fast.example.org", "slow.example.org"}, 100*time.Millisecond)
	if _, ok := got[otherSiteKey+"slow.example.org"]; ok {
		t.Errorf("a check cut short was counted: %+v", got)
	}
	if c, ok := got[otherSiteKey+"fast.example.org"]; !ok || !c.OK {
		t.Errorf("fast site %+v (%v)", c, ok)
	}

	// No time left before the margin: nothing is checked at all.
	short, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	before := calls.Load()
	if got := env.checkOthers(short, []string{"fast.example.org"}, time.Second); len(got) != 0 || calls.Load() != before {
		t.Errorf("checked without time: %+v", got)
	}
}

func TestCheckOthersRunsAtMostFourAtOnce(t *testing.T) {
	pause := checkPause
	checkPause = 0
	t.Cleanup(func() { checkPause = pause })
	var now, most atomic.Int32
	env := &AppEnv{Page: func(context.Context, string) (int, []byte, error) {
		n := now.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		time.Sleep(5 * time.Millisecond)
		now.Add(-1)
		return 200, nil, nil
	}}
	var domains []string
	for _, c := range "abcdefghij" {
		domains = append(domains, string(c)+".example.org")
	}
	if got := env.checkOthers(context.Background(), domains, 0); len(got) != len(domains) {
		t.Errorf("checked %d of %d", len(got), len(domains))
	}
	if most.Load() > patchOtherWorkers {
		t.Errorf("%d checks at once, limit %d", most.Load(), patchOtherWorkers)
	}
}

func FuzzSiteNames(f *testing.F) {
	f.Add(otherNginxDump, otherApacheSites)
	f.Add("server_name \"a.example.org\" 'b.example.org' \\c.example.org;", "  alias  x.example.org ")
	f.Add("server_name .example.org *.x.org ~^.*$;", "*:80 1.2.3.4 (/x:1)")
	f.Fuzz(func(t *testing.T, dump, apache string) {
		names := append(nginxServerNames(dump), apacheVhostNames(apache)...)
		out := cleanSiteNames(names, map[string]bool{"shop.example.com": true}, 5)
		if len(out) > 5 {
			t.Fatalf("%d names over the cap", len(out))
		}
		for _, n := range out {
			if !domainRe.MatchString(n) || n != strings.ToLower(n) || len(n) > 253 || n == "shop.example.com" || n == "www.shop.example.com" {
				t.Fatalf("bad name %q", n)
			}
		}
	})
}
