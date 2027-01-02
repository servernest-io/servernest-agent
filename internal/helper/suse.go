// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// openSUSE Leap builds on the Red Hat layout (same service names and folders for
// most things). This file holds what differs: zypper, package names and PHP paths.

var suseLayout bool

const (
	susePHP     = "8.4"
	susePoolDir = "/etc/php8/fpm/php-fpm.d/"
)

// HasZypper reports whether the server uses zypper. root is "/" outside tests.
func HasZypper(root string) bool {
	_, err := os.Stat(filepath.Join(root, "usr/bin/zypper"))
	return err == nil
}

// UseSUSELayout switches the helper to openSUSE names. Called once at start.
func UseSUSELayout() {
	UseRHELLayout()
	suseLayout = true
	rhelPHP, rhelPHPVersions = susePHP, []string{susePHP}
	rhelNoEPEL = true
	mariadbBin = "/usr/sbin/mariadbd"
	wazuhRpmRepo = "/etc/zypp/repos.d/servernest-wazuh.repo"
}

// Debian-style names that differ on openSUSE. A value may list several packages.
var susePackageNames = map[string]string{
	"mariadb-server":   "mariadb mariadb-client",
	"composer":         "php-composer2",
	"git":              "git-core",
	"auditd":           "audit", // servernest.io#428
	"openssh-client":   "openssh-clients",
	"certbot":          "python313-certbot",
	"python3-systemd":  "python313-systemd",
	"clamav-freshclam": "", // part of the clamav package there
}

// PHP extensions that differ. Debian's php-cli and php-xml bundle several that
// openSUSE ships one by one, and WordPress and Composer need them.
var suseExtNames = map[string]string{
	"cli": "php8-cli php8-ctype php8-tokenizer php8-fileinfo php8-iconv php8-phar php8-openssl php8-sodium php8-zlib php8-exif php8-opcache",
	"xml": "php8-dom php8-xmlreader php8-xmlwriter",
}

// susePackageName turns a Debian-style package name into openSUSE's.
func susePackageName(p string) string {
	if name, ok := susePackageNames[p]; ok {
		return name
	}
	ext, isPHP := strings.CutPrefix(p, "php-") // the default PHP, as in "php-cli"
	if m := rhelPkgRe.FindStringSubmatch(p); m != nil {
		ext, isPHP = m[3], true
	}
	if !isPHP {
		return p
	}
	if name, ok := suseExtNames[ext]; ok {
		return name
	}
	return "php8-" + ext
}

// zypperInstall installs from the sources the server already trusts: it never
// accepts a new signing key by itself.
func zypperInstall(ctx context.Context, run Exec, pkgs ...string) error {
	args := []string{"--wait", "--collect", "--quiet", "--", "zypper", "--non-interactive", "install", "--no-recommends"}
	for _, p := range pkgs {
		args = append(args, strings.Fields(susePackageName(p))...)
	}
	if out, err := run(ctx, "systemd-run", args...); err != nil {
		return fmt.Errorf("could not install %s: %s", strings.Join(pkgs, " "), lastLine(out, err))
	}
	return nil
}

// openSUSE's certbot package has no renewal timer, so ServerNest adds one.
const (
	suseRenewTimer     = "servernest-certbot-renew.timer"
	suseRenewService   = "servernest-certbot-renew.service"
	suseRenewUnit      = "[Unit]\nDescription=Renew HTTPS certificates (ServerNest)\n\n[Service]\nType=oneshot\nExecStart=/usr/bin/certbot renew --quiet\n"
	suseRenewTimerUnit = "[Unit]\nDescription=Renew HTTPS certificates twice a day (ServerNest)\n\n[Timer]\nOnCalendar=*-*-* 03,15:00:00\nRandomizedDelaySec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
)

// ensureSUSERenewal writes the renewal timer. The caller starts it.
func (e *AppEnv) ensureSUSERenewal(ctx context.Context) error {
	if !suseLayout {
		return nil
	}
	if err := writeAtomic(e.path("/etc/systemd/system/"+suseRenewService), suseRenewUnit, 0o644); err != nil {
		return err
	}
	if err := writeAtomic(e.path("/etc/systemd/system/"+suseRenewTimer), suseRenewTimerUnit, 0o644); err != nil {
		return err
	}
	if out, err := e.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("could not set up certificate renewal: %s", lastLine(out, err))
	}
	return nil
}
