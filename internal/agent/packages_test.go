// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const dpkgStatus = `Package: php8.3-fpm
Status: install ok installed
Priority: optional
Version: 8.3.27-1+0~20251024.62+debian12~1.gbp1a2b3c
Description: server-side, HTML-embedded scripting language (FPM-CGI binary)
 This package provides the Fast Process Manager interpreter.
Conffiles:
 /etc/php/8.3/fpm/php-fpm.conf 1234

Package: php8.2-fpm
Status: deinstall ok config-files
Version: 8.2.20-1

Package: libssl3t64
Status: install ok installed
Version: 3.0.17-1~deb12u2

Package: curl
Status: install ok installed
Version: 7.88.1-10+deb12u12

Package: nginx
Status: install ok installed
Version: 1.22.1-9+deb12u2

Package: redis-server
Status: install ok installed
Version: 5:7.0.15-1~deb12u4
`

func TestParseDpkgStatus(t *testing.T) {
	got := parseDpkgStatus(strings.NewReader(dpkgStatus))
	want := []pkgVersion{
		{"libssl3t64", "3.0.17-1~deb12u2"},
		{"nginx", "1.22.1-9+deb12u2"},
		{"php8.3-fpm", "8.3.27-1+0~20251024.62+debian12~1.gbp1a2b3c"},
		{"redis-server", "5:7.0.15-1~deb12u4"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseDpkgStatus() = %v, want %v", got, want)
	}
}

func TestParseRpmList(t *testing.T) {
	in := "php-fpm\t0:8.3.19-1.el9_6\nopenssl-libs\t1:3.2.2-6.el9_5.1\nkernel\t0:5.14.0-503.el9\nnginx\t1:1.20.1-22.el9\nbad line\nhttpd\t0:2.4.62-4.el9;rm -rf\n"
	got := parseRpmList(in)
	want := []pkgVersion{
		{"nginx", "1:1.20.1-22.el9"},
		{"openssl-libs", "1:3.2.2-6.el9_5.1"},
		{"php-fpm", "8.3.19-1.el9_6"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseRpmList() = %v, want %v", got, want)
	}
}

func TestWatchedPackageNames(t *testing.T) {
	for name, want := range map[string]bool{
		"php8.3-fpm": true, "php7.4-cli": true, "php83-php-fpm": true, "php-fpm": true, "php8-fpm": true, "php": true,
		"composer": true, "php-composer2": true, "redis-server": true, "valkey": true, "valkey-server": true, "varnish": true, "memcached": true,
		"nginx": true, "apache": true, "apache2": true, "httpd": true, "openssl": true, "libssl3": true, "openssh": true, "openssh-server": true,
		"php8.3-mysql": false, "curl": false, "openssh-client": false, "nginx-extras2": false, "valkey-tools": false, "": false,
	} {
		if got := watchedPkgRe.MatchString(name); got != want {
			t.Errorf("watched(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestPackageListIsCapped(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 200; i++ {
		b.WriteString("Package: nginx\nStatus: install ok installed\nVersion: 1.")
		b.WriteString(strings.Repeat("1", i%50+1))
		b.WriteString("-1\n\n")
	}
	if n := len(parseDpkgStatus(strings.NewReader(b.String()))); n != 50 {
		t.Errorf("distinct versions = %d, want 50", n)
	}
	b.Reset()
	for i := 0; i < 200; i++ {
		b.WriteString("Package: nginx\nStatus: install ok installed\nVersion: 2.")
		b.WriteString(time.Duration(i).String())
		b.WriteString("\n\n")
	}
	if n := len(parseDpkgStatus(strings.NewReader(b.String()))); n > maxPackages {
		t.Errorf("packages = %d, want at most %d", n, maxPackages)
	}
}

func fakeRoot(t *testing.T, rel, content string) string {
	t.Helper()
	root := t.TempDir()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestPkgReaderSendsAfterChangesAndRefreshes(t *testing.T) {
	root := fakeRoot(t, "var/lib/dpkg/status", dpkgStatus)
	now := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	r := &pkgReader{root: root, now: func() time.Time { return now }}

	first := r.read()
	if first == nil || first.Manager != "dpkg" || len(first.Items) != 4 {
		t.Fatalf("first read = %+v, want 4 dpkg packages", first)
	}
	now = now.Add(2 * time.Minute)
	if r.read() == nil {
		t.Error("read() within the resend window = nil, want the report again")
	}
	now = now.Add(2 * time.Minute)
	if got := r.read(); got != nil {
		t.Errorf("read() with nothing changed = %+v, want nil", got)
	}
	// Packages change: sent again.
	p := filepath.Join(root, "var/lib/dpkg/status")
	if err := os.WriteFile(p, []byte(dpkgStatus+"\nPackage: varnish\nStatus: install ok installed\nVersion: 7.1.1-1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := r.read(); got == nil || len(got.Items) != 5 {
		t.Errorf("read() after a change = %+v, want 5 packages", got)
	}
	// Nothing changed for hours: sent again anyway.
	now = now.Add(pkgRefreshEvery)
	if r.read() == nil {
		t.Error("read() after the refresh time = nil, want a report")
	}
}

func TestPkgReaderRpmAndFailures(t *testing.T) {
	root := fakeRoot(t, "var/lib/rpm/rpmdb.sqlite", "x")
	now := time.Now()
	r := &pkgReader{root: root, now: func() time.Time { return now }, rpm: func(context.Context) (string, error) {
		return "nginx\t1:1.20.1-22.el9\n", nil
	}}
	if got := r.read(); got == nil || got.Manager != "rpm" || len(got.Items) != 1 {
		t.Errorf("rpm read = %+v, want one rpm package", got)
	}

	r = &pkgReader{root: root, now: time.Now, rpm: func(context.Context) (string, error) { return "", errors.New("rpm broke") }}
	if got := r.read(); got != nil {
		t.Errorf("read() when rpm fails = %+v, want nil", got)
	}
	r = &pkgReader{root: t.TempDir(), now: time.Now}
	if got := r.read(); got != nil {
		t.Errorf("read() with no package database = %+v, want nil", got)
	}
	var none *pkgReader
	if none.read() != nil {
		t.Error("nil reader read() != nil")
	}
}

func TestPkgReaderPacman(t *testing.T) {
	root := t.TempDir()
	local := filepath.Join(root, "var/lib/pacman/local")
	writeDesc := func(dir, content string) {
		t.Helper()
		p := filepath.Join(local, dir, "desc")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeDesc("nginx-1.28.0-1", "%NAME%\nnginx\n\n%VERSION%\n1.28.0-1\n")
	writeDesc("php-8.4.5-1", "%NAME%\nphp\n\n%VERSION%\n8.4.5-1\n")
	writeDesc("openssh-9.9p2-1", "%NAME%\nopenssh\n\n%VERSION%\n9.9p2-1\n")
	writeDesc("curl-8.12.1-1", "%NAME%\ncurl\n\n%VERSION%\n8.12.1-1\n")
	writeDesc("bad-1", "%NAME%\nredis\n\n%VERSION%\n7.0;rm -rf\n")

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	r := &pkgReader{root: root, now: func() time.Time { return now }}
	got := r.read()
	want := []pkgVersion{
		{"nginx", "1.28.0-1"},
		{"openssh", "9.9p2-1"},
		{"php", "8.4.5-1"},
	}
	if got == nil || got.Manager != "pacman" || !reflect.DeepEqual(got.Items, want) {
		t.Fatalf("pacman read = %+v, want manager=pacman items=%v", got, want)
	}

	now = now.Add(pkgResend + time.Minute)
	if r.read() != nil {
		t.Error("expected nil when unchanged past resend window")
	}
	// Adding a package changes the stamp and triggers a fresh report.
	writeDesc("valkey-8.1.0-1", "%NAME%\nvalkey\n\n%VERSION%\n8.1.0-1\n")
	if got2 := r.read(); got2 == nil || len(got2.Items) != 4 {
		t.Fatalf("pacman read after change = %+v, want 4 items", got2)
	}
}

func TestPkgReaderPortage(t *testing.T) {
	root := t.TempDir()
	mkPkg := func(cat, pv string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(root, "var/db/pkg", cat, pv), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mkPkg("www-servers", "nginx-1.26.3-r1")
	mkPkg("dev-lang", "php-8.3.19-r1")
	mkPkg("net-misc", "openssh-9.9_p1-r2")
	mkPkg("dev-libs", "openssl-3.3.2")
	mkPkg("net-misc", "curl-8.12.1")
	mkPkg("www-servers", "apache-2.4.63-r1")

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	r := &pkgReader{root: root, now: func() time.Time { return now }}
	got := r.read()
	want := []pkgVersion{
		{"apache", "2.4.63-r1"},
		{"nginx", "1.26.3-r1"},
		{"openssh", "9.9_p1-r2"},
		{"openssl", "3.3.2"},
		{"php", "8.3.19-r1"},
	}
	if got == nil || got.Manager != "portage" || !reflect.DeepEqual(got.Items, want) {
		t.Fatalf("portage read = %+v, want manager=portage items=%v", got, want)
	}

	now = now.Add(pkgResend + time.Minute)
	if r.read() != nil {
		t.Error("expected nil when unchanged past resend window")
	}
	mkPkg("dev-db", "redis-7.2.7")
	if got2 := r.read(); got2 == nil || len(got2.Items) != 6 {
		t.Fatalf("portage read after change = %+v, want 6 items", got2)
	}
}

func FuzzParseDpkgStatus(f *testing.F) {
	f.Add(dpkgStatus)
	f.Add("Package: nginx\nStatus: install ok installed\nVersion: 1:1.0\n")
	f.Add("Package:\nVersion:\n\n\n :x\n")
	f.Add("%NAME%\nnginx\n\n%VERSION%\n1.28.0-1\n")
	f.Add("php-8.3.19-r1")
	f.Fuzz(func(t *testing.T, s string) {
		got := parseDpkgStatus(strings.NewReader(s))
		if len(got) > maxPackages {
			t.Fatalf("%d packages, more than %d", len(got), maxPackages)
		}
		for _, p := range got {
			if !watchedPkgRe.MatchString(p.Name) || !pkgVersionRe.MatchString(p.Version) {
				t.Fatalf("unchecked package %q %q", p.Name, p.Version)
			}
		}
		for _, p := range parseRpmList(s) {
			if !watchedPkgRe.MatchString(p.Name) || !pkgVersionRe.MatchString(p.Version) {
				t.Fatalf("unchecked rpm package %q %q", p.Name, p.Version)
			}
		}
		if name, ver := parsePacmanDesc(strings.NewReader(s)); name != "" || ver != "" {
			for _, p := range addPkg(nil, name, ver) {
				if !watchedPkgRe.MatchString(p.Name) || !pkgVersionRe.MatchString(p.Version) {
					t.Fatalf("unchecked pacman package %q %q", p.Name, p.Version)
				}
			}
		}
		if name, ver, ok := splitPortagePkg(s); ok {
			for _, p := range addPkg(nil, name, ver) {
				if !watchedPkgRe.MatchString(p.Name) || !pkgVersionRe.MatchString(p.Version) {
					t.Fatalf("unchecked portage package %q %q", p.Name, p.Version)
				}
			}
		}
	})
}
