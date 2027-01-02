// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Installed versions of the software that ServerNest watches for urgent security
// fixes (servernest.io#177): PHP, Composer, Redis, Valkey, Varnish, Memcached, Nginx,
// Apache, OpenSSL and OpenSSH. Only these package names are ever sent, never the
// full package list. Read as the unprivileged agent user: the dpkg status file is
// world-readable, and "rpm -q" reads the rpm database without root. Nothing is changed.

const (
	maxPackages     = 60
	pkgRefreshEvery = 6 * time.Hour   // send again even if nothing changed
	pkgResend       = 3 * time.Minute // a report rides along this long, so one lost message (or the baseline sample) doesn't lose it
	rpmTimeout      = 20 * time.Second
)

// watchedPkgRe lists the package names that are reported. The API checks the same list.
var watchedPkgRe = regexp.MustCompile(`^(php[0-9]\.[0-9]+-(fpm|cli|common)|php[0-9]{2}-php-(fpm|cli|common)|php[0-9]?-(fpm|cli|common)|php|composer|php-composer2|redis|redis-server|valkey|valkey-server|varnish|memcached|nginx|apache|apache2|httpd|openssl|openssl-3|openssl-libs|libssl3|libssl3t64|libopenssl3|openssh|openssh-server)$`)

// pkgVersionRe is what a package version may look like in a report (Debian, rpm, pacman and portage forms).
var pkgVersionRe = regexp.MustCompile(`^[0-9][0-9A-Za-z.+~:_-]{0,99}$`)

type pkgVersion struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type packageReport struct {
	Manager string       `json:"manager"` // dpkg | rpm | pacman | portage
	Items   []pkgVersion `json:"items"`
}

// Package databases, by manager. A change of their size or time means packages changed.
var pkgDBFiles = map[string][]string{
	"dpkg": {"/var/lib/dpkg/status"},
	"rpm":  {"/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages", "/usr/lib/sysimage/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/Packages"},
}

const (
	pacmanLocalDir  = "/var/lib/pacman/local"
	portageDBDir    = "/var/db/pkg"
	maxPkgDBEntries = 4096
	maxPacmanDesc   = 64 << 10
)

type pkgReader struct {
	root      string // "" on a real server; tests use a fake root
	now       func() time.Time
	rpm       func(ctx context.Context) (string, error)
	stamp     string
	report    *packageReport
	readAt    time.Time
	sendUntil time.Time
}

func newPkgReader() *pkgReader {
	return &pkgReader{now: time.Now, rpm: func(ctx context.Context) (string, error) {
		// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- fixed rpm path and arguments
		cmd := exec.CommandContext(ctx, "/usr/bin/rpm", "-qa", "--qf", `%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n`) // #nosec G204 -- fixed rpm path and arguments
		cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
		out, err := cmd.Output()
		return string(out), err
	}}
}

// manager finds the package database and a stamp that changes when packages change.
func (p *pkgReader) manager() (string, string) {
	for _, m := range []string{"dpkg", "rpm"} {
		for _, f := range pkgDBFiles[m] {
			if fi, err := os.Stat(filepath.Join(p.root, f)); err == nil && fi.Mode().IsRegular() {
				return m, f + "|" + strconv.FormatInt(fi.Size(), 10) + "|" + strconv.FormatInt(fi.ModTime().UnixNano(), 10)
			}
		}
	}
	if stamp, ok := pacmanStamp(filepath.Join(p.root, pacmanLocalDir)); ok {
		return "pacman", stamp
	}
	if stamp, ok := portageStamp(filepath.Join(p.root, portageDBDir)); ok {
		return "portage", stamp
	}
	return "", ""
}

// read returns the report to include in this metrics sample, or nil.
func (p *pkgReader) read() *packageReport {
	if p == nil {
		return nil
	}
	now := p.now()
	m, stamp := p.manager()
	if m == "" {
		return nil
	}
	if stamp != p.stamp || p.report == nil || now.Sub(p.readAt) >= pkgRefreshEvery {
		var items []pkgVersion
		switch m {
		case "dpkg":
			f, err := os.Open(filepath.Join(p.root, pkgDBFiles["dpkg"][0]))
			if err != nil {
				return nil
			}
			items = parseDpkgStatus(io.LimitReader(f, 64<<20))
			_ = f.Close() // read-only
		case "rpm":
			ctx, cancel := context.WithTimeout(context.Background(), rpmTimeout)
			out, err := p.rpm(ctx)
			cancel()
			if err != nil {
				return nil
			}
			items = parseRpmList(out)
		case "pacman":
			items = parsePacmanLocal(filepath.Join(p.root, pacmanLocalDir))
		case "portage":
			items = parsePortageDB(filepath.Join(p.root, portageDBDir))
		}
		p.stamp, p.readAt, p.sendUntil = stamp, now, now.Add(pkgResend)
		p.report = &packageReport{Manager: m, Items: items}
	}
	if now.Before(p.sendUntil) {
		return p.report
	}
	return nil
}

// parseDpkgStatus reads installed, watched packages from /var/lib/dpkg/status.
func parseDpkgStatus(r io.Reader) []pkgVersion {
	var out []pkgVersion
	var name, version, status string
	flush := func() {
		if status == "install ok installed" {
			out = addPkg(out, name, version)
		}
		name, version, status = "", "", ""
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue // a continued field (Description, Conffiles)
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Package":
			name = v
		case "Version":
			version = v
		case "Status":
			status = v
		}
	}
	flush()
	return sortPkgs(out)
}

// parseRpmList reads "name<TAB>epoch:version-release" lines from rpm -qa.
func parseRpmList(s string) []pkgVersion {
	var out []pkgVersion
	for _, line := range strings.Split(s, "\n") {
		name, version, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if ok {
			out = addPkg(out, name, strings.TrimPrefix(version, "0:"))
		}
	}
	return sortPkgs(out)
}

// pacmanStamp returns a stamp for /var/lib/pacman/local that changes whenever a
// package directory is added, removed or replaced.
func pacmanStamp(dir string) (string, bool) {
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return "", false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	return pacmanLocalDir + "|" + strconv.Itoa(len(entries)) + "|" + strconv.FormatInt(fi.ModTime().UnixNano(), 10), true
}

// parsePacmanDesc extracts %NAME% and %VERSION% from a pacman local desc file.
func parsePacmanDesc(r io.Reader) (name, version string) {
	sc := bufio.NewScanner(r)
	var section string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			section = ""
			continue
		}
		if strings.HasPrefix(line, "%") && strings.HasSuffix(line, "%") {
			section = line
			continue
		}
		switch section {
		case "%NAME%":
			name = line
			section = ""
		case "%VERSION%":
			version = line
			section = ""
		}
		if name != "" && version != "" {
			return name, version
		}
	}
	return name, version
}

// parsePacmanLocal reads installed, watched packages from /var/lib/pacman/local/*/desc.
func parsePacmanLocal(dir string) []pkgVersion {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []pkgVersion{}
	}
	var out []pkgVersion
	seen := 0
	for _, e := range entries {
		if seen >= maxPkgDBEntries {
			break
		}
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		seen++
		p := filepath.Join(dir, e.Name(), "desc")
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		f, err := os.Open(p) // #nosec G304 -- path built from os.ReadDir entry under /var/lib/pacman/local
		if err != nil {
			continue
		}
		name, version := parsePacmanDesc(io.LimitReader(f, maxPacmanDesc))
		_ = f.Close() // read-only
		out = addPkg(out, name, version)
	}
	return sortPkgs(out)
}

// portageStamp returns a stamp for /var/db/pkg that changes whenever a category
// directory is modified or its package count changes.
func portageStamp(dir string) (string, bool) {
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return "", false
	}
	cats, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	latest := fi.ModTime().UnixNano()
	total := 0
	for _, c := range cats {
		if !c.IsDir() || strings.HasPrefix(c.Name(), ".") {
			continue
		}
		if info, err := c.Info(); err == nil && info.ModTime().UnixNano() > latest {
			latest = info.ModTime().UnixNano()
		}
		if pkgs, err := os.ReadDir(filepath.Join(dir, c.Name())); err == nil {
			total += len(pkgs)
		}
	}
	return portageDBDir + "|" + strconv.Itoa(len(cats)) + "|" + strconv.Itoa(total) + "|" + strconv.FormatInt(latest, 10), true
}

// splitPortagePkg splits a Gentoo "<name>-<version>" directory name (e.g.
// "php-8.3.19-r1" -> "php", "8.3.19-r1"; "openssh-9.9_p1-r2" -> "openssh", "9.9_p1-r2").
func splitPortagePkg(pv string) (name, version string, ok bool) {
	for i := len(pv) - 2; i >= 1; i-- {
		if pv[i] == '-' && pv[i+1] >= '0' && pv[i+1] <= '9' {
			return pv[:i], pv[i+1:], true
		}
	}
	return "", "", false
}

// parsePortageDB reads installed, watched packages from /var/db/pkg/<category>/<name>-<ver>.
func parsePortageDB(dir string) []pkgVersion {
	cats, err := os.ReadDir(dir)
	if err != nil {
		return []pkgVersion{}
	}
	var out []pkgVersion
	seen := 0
	for _, c := range cats {
		if !c.IsDir() || strings.HasPrefix(c.Name(), ".") {
			continue
		}
		pkgs, err := os.ReadDir(filepath.Join(dir, c.Name()))
		if err != nil {
			continue
		}
		for _, p := range pkgs {
			if seen >= maxPkgDBEntries {
				return sortPkgs(out)
			}
			if !p.IsDir() || strings.HasPrefix(p.Name(), ".") {
				continue
			}
			seen++
			if name, version, ok := splitPortagePkg(p.Name()); ok {
				out = addPkg(out, name, version)
			}
		}
	}
	return sortPkgs(out)
}

func addPkg(out []pkgVersion, name, version string) []pkgVersion {
	if len(out) >= maxPackages || !watchedPkgRe.MatchString(name) || !pkgVersionRe.MatchString(version) {
		return out
	}
	for _, p := range out {
		if p.Name == name && p.Version == version {
			return out
		}
	}
	return append(out, pkgVersion{Name: name, Version: version})
}

func sortPkgs(p []pkgVersion) []pkgVersion {
	if p == nil {
		return []pkgVersion{}
	}
	sort.Slice(p, func(i, j int) bool {
		if p[i].Name != p[j].Name {
			return p[i].Name < p[j].Name
		}
		return p[i].Version < p[j].Version
	})
	return p
}
