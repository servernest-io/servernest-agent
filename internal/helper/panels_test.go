// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writePasswd writes /etc/passwd under the fake root and makes the given home folders.
func writePasswd(t *testing.T, root, passwd string, homes ...string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, passwdFile), []byte(passwd), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, h := range homes {
		if err := os.MkdirAll(filepath.Join(root, h), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOtherPanel(t *testing.T) {
	const base = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
	for _, tc := range []struct {
		name   string
		passwd string
		homes  []string
		want   string
	}{
		{"no panel", base, nil, ""},
		{"forge", base + "forge:x:1000:1000::/home/forge:/bin/bash\n", []string{"/home/forge"}, panelForge},
		{"ploi", base + "ploi:x:1000:1000::/home/ploi:/bin/bash\n", []string{"/home/ploi"}, panelPloi},
		{"forge user without its home folder", base + "forge:x:1000:1000::/home/forge:/bin/bash\n", nil, ""},
		{"forge user with another home", base + "forge:x:1000:1000::/srv/forge:/bin/bash\n", []string{"/srv/forge"}, ""},
		{"look-alike name", base + "forger:x:1000:1000::/home/forger:/bin/bash\n", []string{"/home/forger"}, ""},
		{"home folder alone", base, []string{"/home/ploi"}, ""},
		{"short line", base + "forge:x:1000\n", []string{"/home/forge"}, ""},
		{"both: forge first", base + "ploi:x:1001:1001::/home/ploi:/bin/bash\nforge:x:1000:1000::/home/forge:/bin/bash\n", []string{"/home/forge", "/home/ploi"}, panelForge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, env := newFakeSys(t, false, false)
			writePasswd(t, env.Root, tc.passwd, tc.homes...)
			if got := env.otherPanel(); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
	t.Run("no passwd file", func(t *testing.T) {
		_, env := newFakeSys(t, false, false)
		if got := env.otherPanel(); got != "" {
			t.Errorf("got %q", got)
		}
	})
	t.Run("huge passwd is read only up to the limit", func(t *testing.T) {
		_, env := newFakeSys(t, false, false)
		filler := strings.Repeat("u:x:1:1::/home/u:/bin/sh\n", passwdMax/24+10)
		writePasswd(t, env.Root, filler+"forge:x:1000:1000::/home/forge:/bin/bash\n", "/home/forge")
		if got := env.otherPanel(); got != "" {
			t.Errorf("a line past the limit counted: %q", got)
		}
	})
}
