// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"strings"
)

// MySQL comes from Oracle's own package source. Its signing key
// (BCA4 3417 C3B4 85DD 128E C6D4 B7B3 B788 A8D3 785C, valid until October 2027)
// is built into the agent, so the server never trusts a downloaded key.

//go:embed keys/mysql.asc
var mysqlKey []byte

const (
	mysqlRepoBase = "https://repo.mysql.com/"
	mysqlAptKey   = "/usr/share/keyrings/servernest-mysql.asc"
	mysqlAptSrc   = "/etc/apt/sources.list.d/servernest-mysql.sources"
	mysqlAptPin   = "/etc/apt/preferences.d/servernest-mysql"
	mysqlRpmKey   = "/etc/pki/rpm-gpg/RPM-GPG-KEY-servernest-mysql"
	mysqlRpmRepo  = "/etc/yum.repos.d/servernest-mysql.repo"
)

// Long-term versions only. Oracle publishes both for every system listed below.
var mysqlLTS = map[string]bool{"8.4": true, "9.7": true}

// mysqlRepoFor returns the package source for a version on a system, or ok=false.
// component is the apt component, and is empty for RPM systems.
func mysqlRepoFor(id, codename, versionID, v string) (url, component string, apt, ok bool) {
	if !mysqlLTS[v] {
		return "", "", false, false
	}
	major, _, _ := strings.Cut(versionID, ".")
	switch {
	case id == "debian" && (codename == "bookworm" || codename == "trixie"),
		id == "ubuntu" && (codename == "jammy" || codename == "noble" || codename == "resolute"):
		return mysqlRepoBase + "apt/" + id, "mysql-" + v + "-lts", true, true
	case id != "rhel" && elSupported(id, major):
		return mysqlRepoBase + "yum/mysql-" + v + "-community/el/" + major + "/x86_64/", "", false, true
	case id == "fedora" && versionID == "43":
		return mysqlRepoBase + "yum/mysql-" + v + "-community/fc/43/x86_64/", "", false, true
	}
	return "", "", false, false
}

// addMySQLRepo adds the source for version v. It does nothing once ServerNest's
// MySQL is installed: the engine and version are chosen once.
func (e *AppEnv) addMySQLRepo(ctx context.Context, v string) error {
	id, code := e.osRelease()
	url, component, apt, ok := mysqlRepoFor(id, code, e.osVersionID(), v)
	if !ok {
		return errors.New("MySQL " + v + " is not available for this system")
	}
	if e.mariadbInstalled() {
		return errors.New("this server already has MariaDB, and the database software can't be changed after install")
	}
	state := e.dbEngineState()
	if state == dbEngineMySQL && e.dbInstalled() {
		return nil
	}
	if _, err := os.Stat(e.path(mysqlBin)); err == nil && state == "" {
		return errors.New("this server already has a MySQL that ServerNest did not install, so ServerNest can't use it")
	}
	if err := e.setDBEngineState(dbEnginePending); err != nil {
		return err
	}
	if !apt {
		if err := writeAtomic(e.path(mysqlRpmKey), string(mysqlKey), 0o644); err != nil {
			e.removeMySQLRepo()
			return err
		}
		repo := "# Managed by ServerNest. The signing key is pinned in the agent.\n[servernest-mysql]\nname=MySQL " + v +
			"\nbaseurl=" + url + "\ngpgcheck=1\ngpgkey=file://" + mysqlRpmKey + "\nenabled=1\nmodule_hotfixes=1\n"
		if err := writeAtomic(e.path(mysqlRpmRepo), repo, 0o644); err != nil {
			e.removeMySQLRepo()
			return err
		}
		return nil
	}
	if err := writeAtomic(e.path(mysqlAptKey), string(mysqlKey), 0o644); err != nil {
		e.removeMySQLRepo()
		return err
	}
	src := "# Managed by ServerNest. The signing key is pinned in the agent.\n" +
		"Types: deb\nURIs: " + url + "\nSuites: " + code + "\nComponents: " + component + "\nArchitectures: amd64\nSigned-By: " + mysqlAptKey + "\n"
	if err := writeAtomic(e.path(mysqlAptSrc), src, 0o644); err != nil {
		e.removeMySQLRepo()
		return err
	}
	// Keeps Oracle's packages even when the system has its own MySQL with a higher number.
	pin := "Package: *\nPin: origin repo.mysql.com\nPin-Priority: 1001\n"
	if err := writeAtomic(e.path(mysqlAptPin), pin, 0o644); err != nil {
		e.removeMySQLRepo()
		return err
	}
	if out, err := e.Run(ctx, "apt-get", "update"); err != nil {
		e.removeMySQLRepo()
		return fmt.Errorf("package lists could not be updated: %s", lastLine(out, err))
	}
	return nil
}

// removeMySQLRepo cleans up after a failed install, so another choice can be made.
func (e *AppEnv) removeMySQLRepo() {
	for _, f := range []string{mysqlAptSrc, mysqlAptPin, mysqlAptKey, mysqlRpmRepo, mysqlRpmKey} {
		_ = os.Remove(e.path(f))
	}
	_ = os.Remove(e.path(mysqlConf))
	_ = os.Remove(e.dbEnginePath())
}

// mysqlPackages names what to install from Oracle's source.
func (e *AppEnv) mysqlPackages() []string {
	if _, err := os.Stat(e.path(mysqlRpmRepo)); err == nil {
		return []string{"mysql-community-server", "mysql-community-client"}
	}
	return []string{"mysql-community-server"}
}
