// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"os"
	"path/filepath"
)

// detectFramework names what an app is built with, from a few well-known files.
// It only checks that files exist; it never reads them. Used for the dashboard's
// app icon, so a wrong guess does no harm.
func detectFramework(appRoot string) string {
	public := filepath.Join(appRoot, "public")
	has := func(base string, names ...string) bool {
		for _, n := range names {
			if _, err := os.Stat(filepath.Join(base, n)); err != nil { // #nosec G703 -- existence only, under the app's folder; names are constants
				return false
			}
		}
		return true
	}
	switch {
	case has(public, "wp-includes/version.php"):
		return "wordpress"
	case has(public, "core/lib/Drupal.php"):
		return "drupal"
	case has(public, "libraries/src/Version.php"):
		return "joomla"
	}
	// With Git deploys the project is one level above the web folder, behind a link.
	project := appRoot
	if real, err := filepath.EvalSymlinks(public); err == nil {
		project = filepath.Dir(real)
	}
	switch {
	case has(project, "artisan", "bootstrap/app.php"):
		return "laravel"
	case has(project, "bin/console", "config/bundles.php"):
		return "symfony"
	}
	return ""
}
