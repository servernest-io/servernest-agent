// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"strings"
)

// A chosen MariaDB version comes from MariaDB's own package source. Its signing
// key (177F 4010 FE56 CA33 3630 0305 F165 6F24 C74C D1D8) is built into the
// agent, so the server never trusts a downloaded key.

//go:embed keys/mariadb.asc
var mariadbKey []byte

const (
	mariadbRepoBase = "https://dlm.mariadb.com/repo/mariadb-server/"
	mariadbAptKey   = "/usr/share/keyrings/servernest-mariadb.asc"
	mariadbAptSrc   = "/etc/apt/sources.list.d/servernest-mariadb.sources"
	mariadbAptPin   = "/etc/apt/preferences.d/servernest-mariadb"
	mariadbRpmKey   = "/etc/pki/rpm-gpg/RPM-GPG-KEY-servernest-mariadb"
	mariadbRpmRepo  = "/etc/yum.repos.d/servernest-mariadb.repo"
)

// Long-term versions. The newest systems have packages only for the last two.
var (
	mariadbAll    = map[string]bool{"10.11": true, "11.4": true, "11.8": true, "12.3": true}
	mariadbNewest = map[string]bool{"11.8": true, "12.3": true}
)

// mariadbRepoFor returns the package source for a version on a system, or ok=false.
func mariadbRepoFor(id, codename, versionID, v string) (url string, apt, ok bool) {
	major, _, _ := strings.Cut(versionID, ".")
	allowed := map[string]bool(nil)
	path := ""
	switch {
	case id == "debian" && codename == "bookworm", id == "ubuntu" && (codename == "jammy" || codename == "noble"):
		allowed, path, apt = mariadbAll, "/repo/"+id, true
	case id == "debian" && codename == "trixie", id == "ubuntu" && codename == "resolute":
		allowed, path, apt = mariadbNewest, "/repo/"+id, true
	case id != "rhel" && elSupported(id, major):
		allowed, path = mariadbAll, "/yum/rhel/"+major+"/x86_64"
	case id == "fedora" && versionID == "43":
		allowed, path = mariadbNewest, "/yum/fedora/43/x86_64"
	}
	if !allowed[v] {
		return "", false, false
	}
	return mariadbRepoBase + v + path, apt, true
}

func (e *AppEnv) osVersionID() string {
	b, err := os.ReadFile(e.path("/etc/os-release"))
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "VERSION_ID="); ok {
			return strings.Trim(v, `"'`)
		}
	}
	return ""
}

// addMariaDBRepo adds the source for version v. It does nothing once MariaDB is
// installed: a version is chosen once and never changed on a live database.
func (e *AppEnv) addMariaDBRepo(ctx context.Context, v string) error {
	id, code := e.osRelease()
	url, apt, ok := mariadbRepoFor(id, code, e.osVersionID(), v)
	if !ok {
		return errors.New("MariaDB " + v + " is not available for this system")
	}
	if e.mariadbInstalled() {
		return nil
	}
	if !apt {
		if err := writeAtomic(e.path(mariadbRpmKey), string(mariadbKey), 0o644); err != nil {
			return err
		}
		repo := "# Managed by ServerNest. The signing key is pinned in the agent.\n[servernest-mariadb]\nname=MariaDB " + v +
			"\nbaseurl=" + url + "\ngpgcheck=1\ngpgkey=file://" + mariadbRpmKey + "\nenabled=1\nmodule_hotfixes=1\n"
		return writeAtomic(e.path(mariadbRpmRepo), repo, 0o644)
	}
	if err := writeAtomic(e.path(mariadbAptKey), string(mariadbKey), 0o644); err != nil {
		return err
	}
	src := "# Managed by ServerNest. The signing key is pinned in the agent.\n" +
		"Types: deb\nURIs: " + url + "\nSuites: " + code + "\nComponents: main\nArchitectures: amd64\nSigned-By: " + mariadbAptKey + "\n"
	if err := writeAtomic(e.path(mariadbAptSrc), src, 0o644); err != nil {
		return err
	}
	// Keeps the chosen version even when the system's own MariaDB has a higher number.
	pin := "Package: *\nPin: origin dlm.mariadb.com\nPin-Priority: 1001\n"
	if err := writeAtomic(e.path(mariadbAptPin), pin, 0o644); err != nil {
		e.removeMariaDBRepo()
		return err
	}
	if out, err := e.Run(ctx, "apt-get", "update"); err != nil {
		e.removeMariaDBRepo()
		return fmt.Errorf("package lists could not be updated: %s", lastLine(out, err))
	}
	return nil
}

// removeMariaDBRepo cleans up after a failed install, so another version can be tried.
func (e *AppEnv) removeMariaDBRepo() {
	for _, f := range []string{mariadbAptSrc, mariadbAptPin, mariadbAptKey, mariadbRpmRepo, mariadbRpmKey} {
		_ = os.Remove(e.path(f))
	}
}

// mariadbPackages names what to install. MariaDB's own RPMs use other names than the system's.
func (e *AppEnv) mariadbPackages() []string {
	if _, err := os.Stat(e.path(mariadbRpmRepo)); err == nil {
		return []string{"MariaDB-server", "MariaDB-client"}
	}
	return []string{"mariadb-server"}
}
