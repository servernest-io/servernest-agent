// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Extensions an app can have installed as part of a PHP version change.
// The key is the name "php -m" prints (lower case), the value is the end of the
// Debian package name, so a package is always php<version>-<value>. Nothing
// outside this list is ever installed, whatever a request asks for.
//
// apps/api/config/servernest.php 'php_extensions' must list the same keys.
var phpExtPackages = map[string]string{
	"amqp": "amqp", "apcu": "apcu", "bcmath": "bcmath", "bz2": "bz2", "curl": "curl",
	"dba": "dba", "dom": "xml", "ds": "ds", "enchant": "enchant", "gd": "gd", "gmp": "gmp",
	"igbinary": "igbinary", "imagick": "imagick", "imap": "imap", "interbase": "interbase", "intl": "intl",
	"json": "json", "ldap": "ldap", "mailparse": "mailparse", "mbstring": "mbstring", "mcrypt": "mcrypt",
	"memcached": "memcached", "mongodb": "mongodb", "msgpack": "msgpack", "mysqli": "mysql", "mysqlnd": "mysql",
	"odbc": "odbc", "opcache": "opcache", "zend opcache": "opcache", "pcov": "pcov",
	"pdo_mysql": "mysql", "pdo_pgsql": "pgsql", "pdo_sqlite": "sqlite3", "pgsql": "pgsql", "pspell": "pspell",
	"readline": "readline", "recode": "recode", "redis": "redis", "simplexml": "xml", "snmp": "snmp",
	"soap": "soap", "sodium": "sodium", "sqlite3": "sqlite3", "ssh2": "ssh2", "swoole": "swoole", "tidy": "tidy",
	"uuid": "uuid", "xdebug": "xdebug", "xml": "xml", "xmlreader": "xml", "xmlrpc": "xmlrpc",
	"xmlwriter": "xml", "xsl": "xml", "yaml": "yaml", "zip": "zip",
}

// maxExtInstall limits one change. An app never needs more; the API has the same limit.
const maxExtInstall = 32

// phpExtPackage names the package for an extension, if it is on the list.
func phpExtPackage(version, module string) (string, bool) {
	s, ok := phpExtPackages[module]
	if !ok || !phpVerRe.MatchString(version) {
		return "", false
	}
	return "php" + version + "-" + s, true
}

// phpExtStatus is one extension the new version lacks. Package is empty when
// the extension is not on the list; Available says whether apt can install it.
type phpExtStatus struct {
	Module    string `json:"module"`
	Package   string `json:"package,omitempty"`
	Available bool   `json:"available"`
}

// phpExtMissing lists what the app needs on the new version but it does not have:
// everything the app has loaded on the old version, plus Redis and Memcached
// when the app uses them.
func (e *AppEnv) phpExtMissing(ctx context.Context, rec appRecord, version string) []string {
	miss := e.missingModules(ctx, rec.PHPVersion, version)
	if rec.Redis == nil && rec.Memcached == nil {
		return miss
	}
	out, _ := e.Run(ctx, phpCli(version), "-m")
	add := func(m string) {
		if !hasModule(out, m) && !slices.Contains(miss, m) {
			miss = append(miss, m)
		}
	}
	if rec.Redis != nil {
		add("redis")
	}
	if rec.Memcached != nil {
		add("memcached")
	}
	slices.Sort(miss)
	return miss
}

// phpExtStatuses reports whether each extension can be installed for this version.
func (e *AppEnv) phpExtStatuses(ctx context.Context, version string, modules []string) []phpExtStatus {
	out := make([]phpExtStatus, 0, len(modules))
	for _, m := range modules {
		st := phpExtStatus{Module: m}
		if pkg, ok := phpExtPackage(version, m); ok {
			st.Package = pkg
			st.Available = e.aptHas(ctx, pkg)
		}
		out = append(out, st)
	}
	return out
}

// phpExtProblem says in plain words why these extensions can't be installed, or "" if they can.
func phpExtProblem(version, old string, sts []phpExtStatus) string {
	var unknown, none []string
	for _, s := range sts {
		switch {
		case s.Package == "":
			unknown = append(unknown, s.Module)
		case !s.Available:
			none = append(none, s.Module+" ("+s.Package+")")
		}
	}
	var parts []string
	if len(none) > 0 {
		parts = append(parts, fmt.Sprintf("PHP %s has no package for: %s.", version, strings.Join(none, ", ")))
	}
	if len(unknown) > 0 {
		parts = append(parts, fmt.Sprintf("ServerNest can't install these for you: %s.", strings.Join(unknown, ", ")))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " ") + " The app stays on PHP " + old + "."
}

// validExtRequest checks the list a request asks to install, before anything runs.
func validExtRequest(mods []string) error {
	if len(mods) > maxExtInstall {
		return errors.New("too many extensions in one change")
	}
	for _, m := range mods {
		if _, ok := phpExtPackages[m]; !ok {
			return fmt.Errorf("extension %q is not on the list ServerNest can install", m)
		}
	}
	return nil
}

// composerConflict returns the reason the app's composer.json rules out this version, or "".
func (e *AppEnv) composerConflict(ctx context.Context, name, version string) string {
	req, err := e.composerPHPRequirement(name)
	if err != nil || req == "" {
		return ""
	}
	out, err := e.Run(ctx, phpCli(version), "-r", "echo PHP_VERSION;")
	if err != nil {
		return ""
	}
	exact := strings.TrimSpace(out)
	if ok, known := phpSatisfies(req, exact); known && !ok {
		return fmt.Sprintf("the app's composer.json asks for PHP %s, and PHP %s doesn't match. Pick another version, or change composer.json first", req, exact)
	}
	return ""
}

// appPHPCheck reports, without changing anything on the app, what a move to
// another version would need. It may refresh the package lists.
func (e *AppEnv) appPHPCheck(ctx context.Context, rec appRecord, version string) map[string]any {
	sts := e.phpExtStatuses(ctx, version, e.phpExtMissing(ctx, rec, version))
	res := map[string]any{"name": rec.Name, "version": version, "previous": rec.PHPVersion, "missing": sts}
	if c := e.composerConflict(ctx, rec.Name, version); c != "" {
		res["composer_problem"] = c
	}
	return res
}

// installExtsForChange installs what the change was asked to install, then
// confirms nothing is still missing. Nothing has been touched on the app yet,
// so an error here leaves it running on its old version.
func (e *AppEnv) installExtsForChange(ctx context.Context, rec appRecord, version string, requested []string) error {
	miss := e.phpExtMissing(ctx, rec, version)
	if len(miss) == 0 {
		return nil
	}
	var refused []string
	var todo []string
	for _, m := range miss {
		implied := (m == "redis" && rec.Redis != nil) || (m == "memcached" && rec.Memcached != nil)
		if implied || slices.Contains(requested, m) {
			todo = append(todo, m)
		} else {
			refused = append(refused, m)
		}
	}
	if len(refused) > 0 {
		return fmt.Errorf("PHP %s is missing extensions this app has on PHP %s: %s. Choose to install them as part of the change. The app stays on PHP %s", version, rec.PHPVersion, strings.Join(refused, ", "), rec.PHPVersion)
	}
	sts := e.phpExtStatuses(ctx, version, todo)
	if p := phpExtProblem(version, rec.PHPVersion, sts); p != "" {
		return errors.New(p)
	}
	pkgs := make([]string, 0, len(sts))
	for _, s := range sts {
		if !slices.Contains(pkgs, s.Package) {
			pkgs = append(pkgs, s.Package)
		}
	}
	if err := aptInstall(ctx, e.Run, pkgs...); err != nil {
		return fmt.Errorf("could not install the extensions, so the app stays on PHP %s: %w", rec.PHPVersion, err)
	}
	if still := e.phpExtMissing(ctx, rec, version); len(still) > 0 {
		return fmt.Errorf("PHP %s still lacks %s after installing the packages. The app stays on PHP %s", version, strings.Join(still, ", "), rec.PHPVersion)
	}
	return nil
}
