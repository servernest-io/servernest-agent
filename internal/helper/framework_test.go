// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetectFramework(t *testing.T) {
	cases := map[string][]string{
		"wordpress": {"public/wp-includes/version.php"},
		"drupal":    {"public/core/lib/Drupal.php"},
		"joomla":    {"public/libraries/src/Version.php"},
		"laravel":   {"public/index.php", "artisan", "bootstrap/app.php"},
		"symfony":   {"public/index.php", "bin/console", "config/bundles.php"},
		"":          {"public/index.php"},
	}
	for want, files := range cases {
		root := t.TempDir()
		for _, f := range files {
			p := filepath.Join(root, f)
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			_ = os.WriteFile(p, nil, 0o644)
		}
		if got := detectFramework(root); got != want {
			t.Errorf("want %q, got %q", want, got)
		}
	}
}

func TestDetectFrameworkBehindGitLink(t *testing.T) {
	root := t.TempDir()
	web := filepath.Join(root, "releases/1/code/public")
	_ = os.MkdirAll(web, 0o755)
	_ = os.MkdirAll(filepath.Join(root, "releases/1/code/bootstrap"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "releases/1/code/artisan"), nil, 0o644)
	_ = os.WriteFile(filepath.Join(root, "releases/1/code/bootstrap/app.php"), nil, 0o644)
	_ = os.Symlink(web, filepath.Join(root, "public"))
	if got := detectFramework(root); got != "laravel" {
		t.Fatalf("got %q", got)
	}
}
