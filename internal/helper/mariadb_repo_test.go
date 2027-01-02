// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMariaDBRepoForEachSystem(t *testing.T) {
	cases := []struct {
		id, code, ver, v, want string
		apt, ok                bool
	}{
		{"debian", "trixie", "13", "12.3", "https://dlm.mariadb.com/repo/mariadb-server/12.3/repo/debian", true, true},
		{"debian", "trixie", "13", "10.11", "", false, false},
		{"ubuntu", "noble", "24.04", "10.11", "https://dlm.mariadb.com/repo/mariadb-server/10.11/repo/ubuntu", true, true},
		{"ubuntu", "resolute", "26.04", "11.4", "", false, false},
		{"rocky", "", "10.2", "11.4", "https://dlm.mariadb.com/repo/mariadb-server/11.4/yum/rhel/10/x86_64", false, true},
		{"fedora", "", "43", "11.8", "https://dlm.mariadb.com/repo/mariadb-server/11.8/yum/fedora/43/x86_64", false, true},
		{"fedora", "", "43", "10.11", "", false, false},
		{"opensuse-leap", "", "16.0", "11.8", "", false, false},
		{"rhel", "", "10.2", "11.8", "", false, false},
		{"rocky", "", "9.6", "10.11", "https://dlm.mariadb.com/repo/mariadb-server/10.11/yum/rhel/9/x86_64", false, true},
		{"almalinux", "", "8.10", "12.3", "https://dlm.mariadb.com/repo/mariadb-server/12.3/yum/rhel/8/x86_64", false, true},
		{"centos", "", "9", "11.8", "https://dlm.mariadb.com/repo/mariadb-server/11.8/yum/rhel/9/x86_64", false, true},
		{"rocky", "", "7.9", "11.8", "", false, false},
		{"debian", "trixie", "13", "11.8/../../evil", "", false, false},
	}
	for _, c := range cases {
		url, apt, ok := mariadbRepoFor(c.id, c.code, c.ver, c.v)
		if url != c.want || apt != c.apt || ok != c.ok {
			t.Errorf("%+v: got %q %v %v", c, url, apt, ok)
		}
	}
}

func TestAddMariaDBRepoPinsKeyAndVersion(t *testing.T) {
	f, env := newFakeSys(t, true, false)
	if err := os.MkdirAll(filepath.Join(f.root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, "etc/os-release"), []byte("ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := env.addMariaDBRepo(context.Background(), "12.3"); err != nil {
		t.Fatal(err)
	}
	src := f.read(t, mariadbAptSrc)
	if !strings.Contains(src, "URIs: https://dlm.mariadb.com/repo/mariadb-server/12.3/repo/debian") || !strings.Contains(src, "Signed-By: "+mariadbAptKey) {
		t.Fatal(src)
	}
	if f.read(t, mariadbAptKey) != string(mariadbKey) || !strings.Contains(f.read(t, mariadbAptPin), "Pin: origin dlm.mariadb.com") {
		t.Fatal("key or pin missing")
	}
}

func TestAddMariaDBRepoRefusesUnknownVersion(t *testing.T) {
	f, env := newFakeSys(t, true, false)
	if err := os.MkdirAll(filepath.Join(f.root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, "etc/os-release"), []byte("ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := env.addMariaDBRepo(context.Background(), "10.11"); err == nil {
		t.Fatal("10.11 has no packages for Debian 13")
	}
	if f.exists(mariadbAptSrc) {
		t.Fatal("no source should be written")
	}
}
