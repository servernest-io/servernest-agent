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

func TestNewSitesRefuseForeignSymlinks(t *testing.T) {
	if !strings.Contains(nginxCommon(appRecord{Name: "a"}), siteConfNew) {
		t.Fatal("new sites need the symlink rule")
	}
}

func TestHardenSiteConfigsUpdatesOldSitesOnce(t *testing.T) {
	f, env := newFakeSys(t, true, false)
	dir := filepath.Join(f.root, nginxAvail)
	_ = os.MkdirAll(dir, 0o755)
	p := filepath.Join(dir, "servernest-a.conf")
	_ = os.WriteFile(p, []byte("server {\n"+siteConfOld+"}\n"), 0o644)
	for i := 0; i < 2; i++ {
		if err := HardenSiteConfigs(context.Background(), env); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(p)
	if strings.Count(string(b), "disable_symlinks") != 1 {
		t.Fatal(string(b))
	}
}

func TestLastLineWithoutOutputOrError(t *testing.T) {
	if lastLine("", nil) != "no details" {
		t.Fatal("must not crash")
	}
}
