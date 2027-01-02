// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Rocky Linux (Red Hat family) keeps files and services under other names than
// Debian. The app code uses the small helpers below, so both systems share it.

var rhelLayout bool

const (
	rhelSitesInc    = "/etc/nginx/conf.d/servernest-sites.conf"
	rhelMariadbBin  = "/usr/libexec/mariadbd"
	rhelMariadbConf = "/etc/my.cnf.d/60-servernest.cnf"
	rhelTuneConf    = "/etc/my.cnf.d/61-servernest-tuning.cnf"
)

// UseRHELLayout switches the helper to Red Hat names. Called once at start.
func UseRHELLayout() {
	rhelLayout = true
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		applyRHELRelease(string(b))
	}
	webUser = "nginx"
	mariadbBin = rhelMariadbBin
	mariadbConf = rhelMariadbConf
	dbTuneConf = rhelTuneConf
	mysqlConf, mysqlTuneConf, mysqlService = rhelMariadbConf, rhelTuneConf, "mysqld"
	sshService = "sshd.service"
	sshHardenConf = "/etc/ssh/sshd_config.d/00-servernest-hardening.conf"
	redisBin = "/usr/bin/valkey-server"
	redisCli = "/usr/bin/valkey-cli"
}

func phpBinPath(v string) string {
	if rhelRemi(v) {
		return remiRoot(v) + "/usr/bin/php"
	}
	if rhelLayout {
		return "/usr/bin/php"
	}
	return "/usr/bin/php" + v
}

// Packages that only exist in EPEL, the extra package source for Red Hat systems.
// Remi's image library for PHP (gd) needs libraries that only EPEL has.
var rhelEPEL = map[string]bool{"php7.4-gd": true, "php8.2-gd": true, "php8.4-gd": true, "php8.5-gd": true, "php8.3-memcached": true, "composer": true, "restic": true, "certbot": true, "fail2ban": true, "clamav": true, "clamav-freshclam": true, "htop": true}

// rhelNeedsEPEL reports whether package p only comes from EPEL on this system.
// Valkey (ServerNest's Redis) is in the system's own AppStream from EL 9 on, but only in EPEL on EL 8.
// Remi's image library for PHP (gd) needs libraries only EPEL has, for every version from Remi
// (8.3 is the system's own on EL 10, but comes from Remi on EL 8 and 9).
func rhelNeedsEPEL(p string) bool {
	if m := rhelPkgRe.FindStringSubmatch(p); m != nil && m[3] == "gd" && rhelRemi(m[1]+"."+m[2]) {
		return true
	}
	return rhelEPEL[p] || (p == "valkey" && rhelMajor == "8")
}

func phpCli(v string) string {
	if rhelRemi(v) {
		return remiRoot(v) + "/usr/bin/php"
	}
	if rhelLayout {
		return "php"
	}
	return "php" + v
}

func phpFpmBin(v string) string {
	if rhelRemi(v) {
		return remiRoot(v) + "/usr/sbin/php-fpm"
	}
	if rhelLayout {
		return "php-fpm"
	}
	return "php-fpm" + v
}

func phpFpmService(v string) string {
	if rhelRemi(v) {
		return remiName(v) + "-php-fpm"
	}
	if rhelLayout {
		return "php-fpm"
	}
	return "php" + v + "-fpm"
}

var rhelPackageNames = map[string]string{
	"php-mysql":        "php-mysqlnd",
	"php-curl":         "", // part of php-common there
	"php-zip":          "php-pecl-zip",
	"fail2ban":         "fail2ban-server", // the plain "fail2ban" package also pulls in sendmail
	"openssh-client":   "openssh-clients",
	"auditd":           "audit", // servernest.io#428
	"php8.3-redis":     "php-pecl-redis6",
	"php8.3-memcached": "php-pecl-memcached",
}

func dnfInstall(ctx context.Context, run Exec, pkgs ...string) error {
	if suseLayout {
		return zypperInstall(ctx, run, pkgs...)
	}
	// Package scripts run under their own SELinux label, which the helper's
	// NoNewPrivileges forbids. A separate job keeps that protection on the helper.
	for _, p := range pkgs {
		if rhelNeedsEPEL(p) && !rhelNoEPEL {
			// epel-release comes from Rocky's own signed Extras source and adds EPEL's key.
			if out, err := run(ctx, "systemd-run", "--wait", "--collect", "--quiet", "--", "dnf", "install", "-y", "epel-release"); err != nil {
				return fmt.Errorf("could not add the EPEL package source: %s%s", lastLine(out, err), epelHint())
			}
			break
		}
	}
	args := []string{"--wait", "--collect", "--quiet", "--", "dnf", "install", "-y", "--setopt=install_weak_deps=False"}
	for _, p := range pkgs {
		name := rhelPackageName(p)
		if name != "" {
			args = append(args, name)
		}
	}
	if out, err := run(ctx, "systemd-run", args...); err != nil {
		return fmt.Errorf("could not install %s: %s", strings.Join(pkgs, " "), lastLine(out, err))
	}
	return nil
}

// rhelPrepareWeb gives Nginx the sites folders the app code expects, labels
// the apps folder so SELinux lets the web server use it, and starts the
// services. SELinux stays on.
func (e *AppEnv) rhelPrepareWeb(ctx context.Context, php bool) error {
	if err := dnfInstall(ctx, e.Run, "policycoreutils-python-utils"); err != nil {
		return err
	}
	for _, d := range []string{nginxAvail, nginxEnable} {
		if err := os.MkdirAll(e.path(d), 0o755); err != nil {
			return err
		}
	}
	inc := "# Managed by ServerNest.\ninclude " + nginxEnable + "/*;\n"
	if err := writeAtomic(e.path(rhelSitesInc), inc, 0o644); err != nil {
		return err
	}
	if e.selinuxOn(ctx) {
		// Websites often need to reach payment services and outside APIs.
		if out, err := e.Run(ctx, "setsebool", "-P", "httpd_can_network_connect", "on"); err != nil {
			return fmt.Errorf("could not allow websites to connect out: %s", lastLine(out, err))
		}
		pattern := appsDir + "(/.*)?"
		if _, err := e.Run(ctx, "semanage", "fcontext", "-a", "-t", "httpd_sys_rw_content_t", pattern); err != nil {
			if out, err := e.Run(ctx, "semanage", "fcontext", "-m", "-t", "httpd_sys_rw_content_t", pattern); err != nil {
				return fmt.Errorf("could not set the SELinux label: %s", lastLine(out, err))
			}
		}
	}
	// PHP-FPM only for PHP apps, by its real name: "php-fpm" for the system's own PHP,
	// phpNN-php-fpm for one from Remi (EL 8 and 9 have no PHP of their own we use).
	units := []string{"nginx"}
	if php {
		v, err := e.phpVersion()
		if err != nil {
			return err
		}
		units = append(units, phpFpmService(v))
	}
	if out, err := e.Run(ctx, "systemctl", append([]string{"enable", "--now"}, units...)...); err != nil {
		return fmt.Errorf("could not start the web server: %s", lastLine(out, err))
	}
	// Visitors can't reach the sites while firewalld blocks the web ports.
	if out, _ := e.Run(ctx, "systemctl", "is-active", "firewalld"); strings.TrimSpace(out) == "active" {
		for _, svc := range []string{"http", "https"} {
			if out, err := e.Run(ctx, "firewall-cmd", "--permanent", "--add-service="+svc); err != nil {
				return fmt.Errorf("could not open the web ports: %s", lastLine(out, err))
			}
		}
		if out, err := e.Run(ctx, "firewall-cmd", "--reload"); err != nil {
			return fmt.Errorf("could not open the web ports: %s", lastLine(out, err))
		}
	}
	return nil
}

// selinuxOn is false on servers where SELinux is turned off, where labels and booleans can't be set.
func (e *AppEnv) selinuxOn(ctx context.Context) bool {
	_, err := e.Run(ctx, "selinuxenabled")
	return err == nil
}

// rhelLabel applies the SELinux label to a new app folder.
func (e *AppEnv) rhelLabel(ctx context.Context, home string) error {
	if !rhelLayout || !e.selinuxOn(ctx) {
		return nil
	}
	if out, err := e.Run(ctx, "restorecon", appsDir); err != nil {
		return fmt.Errorf("could not set the SELinux label: %s", lastLine(out, err))
	}
	if out, err := e.Run(ctx, "restorecon", "-R", filepath.Clean(home)); err != nil {
		return fmt.Errorf("could not set the SELinux label: %s", lastLine(out, err))
	}
	return nil
}

// rhelLabelDirs gives ServerNest's folders the SELinux labels of the service's
// own folders ({ours, theirs}), so the service can use them while SELinux stays on.
func (e *AppEnv) rhelLabelDirs(ctx context.Context, dirs ...[2]string) error {
	if !rhelLayout || !e.selinuxOn(ctx) {
		return nil
	}
	current, _ := e.Run(ctx, "semanage", "fcontext", "-l", "-C")
	for _, d := range dirs {
		if !strings.Contains(current, d[0]+" = "+d[1]) {
			if out, err := e.Run(ctx, "semanage", "fcontext", "-a", "-e", d[1], d[0]); err != nil {
				return fmt.Errorf("could not set the SELinux label: %s", lastLine(out, err))
			}
		}
		if err := os.MkdirAll(e.path(d[0]), 0o755); err != nil {
			return err
		}
		if out, err := e.Run(ctx, "restorecon", "-R", d[0]); err != nil {
			return fmt.Errorf("could not set the SELinux label: %s", lastLine(out, err))
		}
	}
	return nil
}

// runUnitInput starts a systemd-run job that reads input on stdin. args must
// contain "--pipe". On Rocky, --pipe fails when started from a service, so the
// input goes through a private file that systemd opens for the job. The job's
// output is dropped, because tools can repeat a secret from their input.
func (e *AppEnv) runUnitInput(ctx context.Context, input string, args []string) (string, error) {
	if !rhelLayout {
		return e.RunInput(ctx, input, "systemd-run", args...)
	}
	f, err := os.CreateTemp(e.path("/run/servernest-helper"), "input-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(input)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	out := make([]string, 0, len(args)+1)
	for _, a := range args {
		if a == "--pipe" {
			out = append(out, "-p", "StandardInput=file:"+f.Name(), "-p", "StandardOutput=null", "-p", "StandardError=null")
		} else {
			out = append(out, a)
		}
	}
	return e.Run(ctx, "systemd-run", out...)
}

// Other PHP versions on Rocky come from Remi's "safe" source. It installs each
// version in its own folder under /opt/remi, so Rocky's own PHP is never replaced.
// ServerNest writes the source file itself with a pinned key, because the
// remi-release package is not signed.
//
// Remi signs each Enterprise Linux version with its own key (#77), and each key
// verifies only its own version's packages (checked with rpmkeys -K in the lab):
//
//	EL 8:  2018 key 6B38 FEA7 231F 87F5 2B9C  A9D8 5550 9759 5F11 735A
//	EL 9:  2021 key B1AB F71E 14C9 D748 97E1  98A8 B195 27F1 478F 8947
//	EL 10: 2024 key CF1D F005 7CE8 5DFF 5B2F  2A37 C2FD 3B2C 2A09 48E4
//
// Fingerprints match rpms.remirepo.net/KEYS.txt and the RPM-GPG-KEY-remi.elN
// files inside remi-release-8/9.
var (
	//go:embed keys/remi-2024.asc
	remiKey []byte
	//go:embed keys/remi-2018-el8.asc
	remiKeyEL8 []byte
	//go:embed keys/remi-2021-el9.asc
	remiKeyEL9 []byte
)

// remiKeyFor returns the pinned Remi key for this Enterprise Linux major version.
func remiKeyFor(major string) []byte {
	switch major {
	case "8":
		return remiKeyEL8
	case "9":
		return remiKeyEL9
	}
	return remiKey
}

const (
	remiKeyFile  = "/etc/pki/rpm-gpg/RPM-GPG-KEY-servernest-remi"
	remiRepoFile = "/etc/yum.repos.d/servernest-remi-safe.repo"
)

// remiRepoConf is the Remi "safe" source for this Enterprise Linux major version.
// The enterprise path must match the system (EL 8, 9 and 10 each have their own
// tree); a hard-coded number 404s on the others.
func remiRepoConf() string {
	return "# Managed by ServerNest. Changes here are overwritten.\n" +
		"[servernest-remi-safe]\n" +
		"name=Remi's PHP packages for Enterprise Linux " + rhelMajor + "\n" +
		"baseurl=https://rpms.remirepo.net/enterprise/" + rhelMajor + "/safe/$basearch/\n" +
		"enabled=1\ngpgcheck=1\ngpgkey=file://" + remiKeyFile + "\n"
}

// The PHP version in the system's own packages, and the versions offered.
// EL gets the others from Remi; that source doesn't apply to Fedora.
// On EL 8 and 9 none of the offered versions is the OS-native one, so rhelPHP is
// emptied there and every version is installed from Remi.
var (
	rhelPHP         = "8.3" // EL 10's native PHP
	rhelPHPVersions = []string{"7.4", "8.2", "8.3", "8.4", "8.5"}
	rhelMajor       = "10"
	// The first PHP on EL 8 and 9, where the system's own PHP is too old: from Remi.
	rhelStackPHP = "8.4"
)

var rhelNoEPEL bool

// applyRHELRelease reads /etc/os-release and adjusts the Red Hat-family settings
// that depend on the exact distribution and version. Pure so it can be tested.
func applyRHELRelease(osRelease string) {
	if isFedora(osRelease) {
		rhelPHP, rhelPHPVersions = "8.4", []string{"8.4"}
		rhelNoEPEL = true // Fedora has these packages in its own sources
		return
	}
	id := osReleaseField(osRelease, "ID")
	rhelRedHat = id == "rhel"
	major, _, _ := strings.Cut(osReleaseField(osRelease, "VERSION_ID"), ".")
	if elSupported(id, major) {
		rhelMajor = major
		// EL 8 and 9 ship an older native PHP that we never offer, so route every
		// offered version through Remi by leaving no version matching the native one.
		if major == "8" || major == "9" {
			rhelPHP = ""
		}
	}
}

// rhelRedHat is true on Red Hat Enterprise Linux itself (not Rocky, Alma or CentOS).
// Its own sources have no epel-release package, so the owner must turn EPEL on (#77).
var rhelRedHat bool

func epelHint() string {
	if !rhelRedHat {
		return ""
	}
	return ". On Red Hat, turn on CodeReady Builder and EPEL first: https://docs.fedoraproject.org/en-US/epel/getting-started/"
}

// elSupported reports whether the agent's code handles a Red Hat-family version (#77):
// Rocky, AlmaLinux and RHEL 8, 9 and 10, and CentOS Stream 9 and 10 (Stream 8 is end of
// life). The installer, diagnose and the API accept only 9 and 10: version 8's RPM can't
// check the Ed25519 signatures on ServerNest's packages. The 8 support here is tested in
// the lab and ready for when it can.
func elSupported(id, major string) bool {
	switch id {
	case "rocky", "almalinux", "rhel":
		return major == "8" || major == "9" || major == "10"
	case "centos":
		return major == "9" || major == "10"
	}
	return false
}

func isFedora(osRelease string) bool {
	for _, l := range strings.Split(osRelease, "\n") {
		if strings.TrimSpace(l) == "ID=fedora" {
			return true
		}
	}
	return false
}

// osReleaseField returns the unquoted value of a KEY=VALUE line in os-release.
func osReleaseField(osRelease, key string) string {
	for _, l := range strings.Split(osRelease, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), key+"="); ok {
			return strings.Trim(v, `"'`)
		}
	}
	return ""
}

var rhelPkgRe = regexp.MustCompile(`^php([0-9])\.([0-9])-(.+)$`)

// Extensions whose package name differs on Rocky. Empty means built in.
var rhelExtNames = map[string]string{"mysql": "mysqlnd", "curl": "", "zip": "pecl-zip", "redis": "pecl-redis6", "memcached": "pecl-memcached"}

func rhelRemi(v string) bool     { return rhelLayout && v != rhelPHP }
func remiName(v string) string   { return "php" + strings.ReplaceAll(v, ".", "") }
func remiRoot(v string) string   { return "/opt/remi/" + remiName(v) + "/root" }
func remiRunDir(v string) string { return "/var/opt/remi/" + remiName(v) + "/run/php-fpm/" }

// rhelPackageName turns a Debian-style package name into Rocky's. "" means none is needed.
func rhelPackageName(p string) string {
	if name, ok := rhelPackageNames[p]; ok {
		return name
	}
	m := rhelPkgRe.FindStringSubmatch(p)
	if m == nil {
		return p
	}
	ext, v := m[3], m[1]+"."+m[2]
	if name, ok := rhelExtNames[ext]; ok {
		if name == "" {
			return ""
		}
		ext = name
	}
	if v == rhelPHP {
		return "php-" + ext
	}
	return remiName(v) + "-php-" + ext
}

// phpFpmPath is where PHP-FPM's program is for this version on Rocky.
func phpFpmPath(v string) string {
	if rhelRemi(v) {
		return phpFpmBin(v)
	}
	return "/usr/sbin/php-fpm"
}

// rhelInstallPHP installs one PHP version on Rocky and starts it.
func (e *AppEnv) rhelInstallPHP(ctx context.Context, v string) error {
	if !slices.Contains(rhelPHPVersions, v) {
		return fmt.Errorf("PHP %s is not available on this operating system", v)
	}
	if v != rhelPHP {
		if err := writeAtomic(e.path(remiKeyFile), string(remiKeyFor(rhelMajor)), 0o644); err != nil {
			return err
		}
		if err := writeAtomic(e.path(remiRepoFile), remiRepoConf(), 0o644); err != nil {
			return err
		}
	}
	if err := dnfInstall(ctx, e.Run, phpBasePackages(v)...); err != nil {
		return err
	}
	if out, err := e.Run(ctx, "systemctl", "enable", "--now", phpFpmService(v)); err != nil {
		return fmt.Errorf("could not start PHP %s: %s", v, lastLine(out, err))
	}
	return nil
}
