// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"
)

// After a move the app on the new server has its own database password, but the copied wp-config.php
// or .env still holds the old server's (servernest.io#267). The database and its user keep their names
// on the new server (#329), so only the password changes, and only where the file plainly names this
// database. Anything unusual is left as it is and reported, never guessed.

// movePasswordRe is what newPassword makes; anything else is never written into a config file.
var movePasswordRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

var (
	moveWPNameRe     = regexp.MustCompile(`define\(\s*['"]DB_NAME['"]\s*,\s*(?:'([^'\\\n]*)'|"([^"\\$\n]*)")\s*\)`)
	moveWPPasswordRe = regexp.MustCompile(`define\(\s*['"]DB_PASSWORD['"]\s*,\s*(?:'[^'\\\n]*'|"[^"\\$\n]*")\s*\)`)
)

// moveWPConfig sets password in a wp-config.php whose DB_NAME is db. It reports whether it did.
func moveWPConfig(src, db, password string) (string, bool) {
	if !validDBName(db) || !movePasswordRe.MatchString(password) {
		return src, false
	}
	names := moveWPNameRe.FindAllStringSubmatch(src, -1)
	if len(names) != 1 || names[0][1]+names[0][2] != db || len(moveWPPasswordRe.FindAllStringIndex(src, -1)) != 1 {
		return src, false
	}
	return moveWPPasswordRe.ReplaceAllLiteralString(src, "define( 'DB_PASSWORD', '"+password+"' )"), true
}

// moveEnv sets password in a .env file whose DB_DATABASE (or DATABASE_URL) names db. It reports whether it did.
func moveEnv(src, db, password string) (string, bool) {
	if !validDBName(db) || !movePasswordRe.MatchString(password) {
		return src, false
	}
	unquote := func(v string) string { return strings.Trim(strings.TrimSpace(v), `"'`) }
	key := func(l string) (string, string, bool) {
		k, v, ok := strings.Cut(l, "=")
		return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(k), "export ")), v, ok
	}
	lines := strings.Split(src, "\n")
	ours := false
	for _, l := range lines {
		if k, v, ok := key(l); ok && k == "DB_DATABASE" && unquote(v) == db {
			ours = true
		}
	}
	set := false
	for i, l := range lines {
		k, v, ok := key(l)
		if !ok {
			continue
		}
		switch k {
		case "DB_PASSWORD":
			if ours {
				lines[i], set = k+"="+password, true
			}
		case "DATABASE_URL":
			if m := stageDBURLRe.FindStringSubmatch(unquote(v)); m != nil && m[4] == db {
				lines[i], set = k+`="`+m[1]+"://"+m[2]+":"+password+"@"+m[3]+"/"+m[4]+m[5]+`"`, true
			}
		}
	}
	if !set {
		return src, false
	}
	return strings.Join(lines, "\n"), true
}

// movePointConfig writes the new password into the app's wp-config.php or .env, as the app user.
// The result says which file and whether it was changed, so the dashboard can tell the user what is left.
func (e *AppEnv) movePointConfig(ctx context.Context, app appRecord, db, password string) map[string]any {
	out := map[string]any{"config": "", "password_set": false}
	rel, wp := e.wpConfigRel(app.Name), true
	if rel == "" {
		rel, wp = ".env", false
		if !e.hasFile(app.Name, rel) {
			return out
		}
	}
	src, err := e.readAppFile(app.Name, rel)
	if err != nil {
		return out
	}
	out["config"] = filepath.ToSlash(rel)
	var cfg string
	var ok bool
	if wp {
		cfg, ok = moveWPConfig(src, db, password)
	} else {
		cfg, ok = moveEnv(src, db, password)
	}
	if !ok {
		return out
	}
	job := &fwJob{e: e, rec: app, secrets: []string{password}}
	if err := job.writeFile(ctx, "move-config", filepath.Join(appsDir, app.Name, rel), cfg, false); err != nil {
		return out
	}
	out["password_set"] = true
	return out
}
