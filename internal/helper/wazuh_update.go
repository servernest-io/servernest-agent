// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"servernest.io/agent/internal/ops"
)

// Updating a Wazuh server to the version this agent installs (servernest.io#438 step 6). Only that
// version: ServerNest tested it with this agent; never a downgrade. A backup of the settings and keys
// comes first. The parts go one at a time in Wazuh's own order, each checked before the next.

// wazuhBackupDir keeps the last few backups, root only (certificates and keys are in them).
const wazuhBackupDir = "/var/lib/servernest/wazuh-backups"

const wazuhBackupsKept = 3

// wazuhBackupName is the archive's name inside a server backup (servernest.io#438 step 8).
const wazuhBackupName = "wazuh-settings.tar.gz"

// wazuhVersioned are the parts that carry Wazuh's version (Filebeat has its own, 7.10.2).
var wazuhVersioned = []string{"wazuh-indexer", "wazuh-manager", "wazuh-dashboard"}

// wazuhBackupPaths are the settings, users and keys of a Wazuh server. Alerts and the search
// database's data are not included: they are large and rebuild from the machines.
var wazuhBackupPaths = []string{
	"/var/ossec/etc", "/var/ossec/api/configuration",
	"/etc/wazuh-indexer", "/etc/wazuh-dashboard", "/etc/filebeat", "/etc/servernest/wazuh",
}

// wazuhVersionParts reads "4.14.10" (or "v4.14.10", "4.14.10-1") into numbers; ok is false otherwise.
func wazuhVersionParts(v string) (p [3]int, ok bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v = v[:i]
	}
	f := strings.Split(v, ".")
	if len(f) != 3 {
		return p, false
	}
	for i, s := range f {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > 9999 || s == "" {
			return p, false
		}
		p[i] = n
	}
	return p, true
}

// wazuhVersionLess says whether a is older than b. Unreadable versions are never "older".
func wazuhVersionLess(a, b string) bool {
	x, ok1 := wazuhVersionParts(a)
	y, ok2 := wazuhVersionParts(b)
	if !ok1 || !ok2 {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return false
}

// wazuhPackageVersion is the installed version of one package, "" when unknown.
func (e *AppEnv) wazuhPackageVersion(ctx context.Context, pkg string) string {
	var out string
	var err error
	if rhelLayout {
		out, err = e.Run(ctx, "rpm", "-q", "--qf", "%{VERSION}", pkg)
	} else {
		out, err = e.Run(ctx, "dpkg-query", "-W", "-f=${Version}", pkg)
	}
	if err != nil {
		return ""
	}
	if _, ok := wazuhVersionParts(out); !ok {
		return ""
	}
	v := strings.TrimSpace(out)
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v = v[:i]
	}
	return strings.TrimPrefix(v, "v")
}

// wazuhBackup writes the settings and keys into a new tar.gz (0600, root) and keeps the newest few.
func (e *AppEnv) wazuhBackup(now time.Time, version string) (string, error) {
	dir := e.path(wazuhBackupDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	name := "wazuh-" + now.UTC().Format("20060102-150405") + "-" + version + ".tar.gz"
	if _, ok := wazuhVersionParts(version); !ok {
		name = "wazuh-" + now.UTC().Format("20060102-150405") + ".tar.gz"
	}
	if err := e.wazuhWriteArchive(filepath.Join(dir, name)); err != nil {
		return "", err
	}
	e.wazuhBackupPrune(dir)
	return filepath.Join(wazuhBackupDir, name), nil
}

// wazuhWriteArchive writes the Wazuh settings, users and keys (no alerts) to a new tar.gz at final
// (a real path), 0600, all or nothing. The server backups use it too (servernest.io#438 step 8).
func (e *AppEnv) wazuhWriteArchive(final string) error {
	tmp, err := os.CreateTemp(filepath.Dir(final), ".backup-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	gz := gzip.NewWriter(tmp)
	tw := tar.NewWriter(gz)
	for _, p := range wazuhBackupPaths {
		if err := e.wazuhTarAdd(tw, p); err != nil {
			tmp.Close()
			return fmt.Errorf("could not back up %s: %w", p, err)
		}
	}
	if err := tw.Close(); err != nil {
		tmp.Close()
		return err
	}
	if err := gz.Close(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), final)
}

// wazuhTarAdd adds regular files and folders under root; links, sockets and devices are skipped.
func (e *AppEnv) wazuhTarAdd(tw *tar.Writer, root string) error {
	base := e.path(root)
	if _, err := os.Lstat(base); errors.Is(err, fs.ErrNotExist) {
		return nil // a part this server doesn't have
	}
	// Every open goes through os.Root and refuses a last-step link, so a file or folder swapped for
	// a link while we walk can't pull in anything outside this folder (gosec G122).
	r, err := os.OpenRoot(base)
	if err != nil {
		return err
	}
	defer r.Close()
	return fs.WalkDir(r.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 || (!d.IsDir() && !d.Type().IsRegular()) {
			return nil
		}
		name := filepath.ToSlash(filepath.Join(strings.TrimPrefix(root, "/"), rel))
		if d.IsDir() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			h, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			h.Name = name + "/"
			return tw.WriteHeader(h)
		}
		f, err := r.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil // gone since the folder was read
			}
			return err
		}
		defer f.Close()
		info, err := f.Stat() // what was opened, not what the name pointed to before
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		h, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		h.Name = name
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		_, err = io.Copy(tw, io.LimitReader(f, info.Size()))
		return err
	})
}

// wazuhBackupPrune removes all but the newest backups.
func (e *AppEnv) wazuhBackupPrune(dir string) {
	m, _ := filepath.Glob(filepath.Join(dir, "wazuh-*.tar.gz"))
	sort.Strings(m) // the names start with the time, so this is oldest first
	for len(m) > wazuhBackupsKept {
		_ = os.Remove(m[0])
		m = m[1:]
	}
}

// wazuhUpgradePackage installs the pinned version of one part, keeping our settings files.
func (e *AppEnv) wazuhUpgradePackage(ctx context.Context, pkg string) error {
	pin := wazuhPinned(pkg)
	if rhelLayout {
		// %config(noreplace) files stay; the package's new copy lands next to them as .rpmnew.
		return dnfInstall(ctx, e.Run, pin)
	}
	args := []string{"install", "-y", "--no-install-recommends", "--allow-change-held-packages",
		"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", pin}
	if out, err := e.Run(ctx, "apt-get", args...); err != nil {
		return errors.New(lastLine(out, err))
	}
	return nil
}

// wazuhServerUpdate updates every part of a Wazuh server to this agent's version.
func (e *AppEnv) wazuhServerUpdate(ctx context.Context, op *ops.Operation) (any, error) {
	if err := emptyPayload(op); err != nil {
		return nil, err
	}
	if !e.wazuhIsServer() {
		return nil, errors.New("this server is not a Wazuh server")
	}
	// The oldest part decides, so a stopped update can be finished by trying again.
	installed := map[string]string{}
	for _, p := range wazuhVersioned {
		installed[p] = e.wazuhPackageVersion(ctx, p)
	}
	current := e.wazuhOldestPart(ctx)
	if current == "" {
		return nil, errors.New("could not read the installed Wazuh version")
	}
	if !wazuhVersionLess(current, wazuhServerVersion) {
		return nil, fmt.Errorf("Wazuh %s is already installed; this agent installs %s, so there is nothing to update", current, wazuhServerVersion)
	}
	// Fail before stopping anything: the backup and the pinned Filebeat template come first.
	backup, err := e.wazuhBackup(time.Now(), current)
	if err != nil {
		return nil, fmt.Errorf("the update did not start, because the backup failed: %w", err)
	}
	tmpl, err := e.wazuhGet(ctx, wazuhTemplateDL)
	if err != nil {
		return nil, fmt.Errorf("the update did not start: %w", err)
	}
	stopped := fmt.Sprintf("The settings from before are saved in %s on this server.", backup)
	fail := func(part string, err error) (any, error) {
		// Bring back whatever was stopped, so the server keeps working on what it has.
		for _, u := range []string{"wazuh-indexer", "wazuh-manager", "filebeat", "wazuh-dashboard"} {
			_, _ = e.Run(ctx, "systemctl", "start", u)
		}
		_ = e.wazuhRepoClose(ctx)
		return nil, fmt.Errorf("the update stopped while updating %s: %v. %s", part, err, stopped)
	}
	if err := e.wazuhRepoOpen(ctx); err != nil {
		return fail("the package source", err)
	}
	// Wazuh's order: the dashboard and Filebeat stop first, then the search database, then the
	// manager, then Filebeat's template, then the dashboard.
	for _, u := range []string{"wazuh-dashboard", "filebeat"} {
		if out, err := e.Run(ctx, "systemctl", "stop", u); err != nil {
			return fail(u, errors.New(lastLine(out, err)))
		}
	}
	steps := []struct {
		pkg, unit string
		wait      func() error
	}{
		{"wazuh-indexer", "wazuh-indexer", func() error { return e.wazuhWaitPort(ctx, 9200, 5*time.Minute, "The Wazuh search database") }},
		{"wazuh-manager", "wazuh-manager", func() error { return e.wazuhWaitAPI(ctx, 5*time.Minute) }},
		{"filebeat", "filebeat", func() error { return e.wazuhFilebeatTemplate(ctx, tmpl) }},
		{"wazuh-dashboard", "wazuh-dashboard", func() error { return e.wazuhWaitPort(ctx, wazuhDashPort, 5*time.Minute, "The Wazuh dashboard") }},
	}
	for _, s := range steps {
		// A part already at this version (an earlier try got that far) is only checked again.
		if v, ok := installed[s.pkg]; !ok || wazuhVersionLess(v, wazuhServerVersion) {
			if err := e.wazuhUpgradePackage(ctx, s.pkg); err != nil {
				return fail(s.pkg, err)
			}
		}
		if out, err := e.Run(ctx, "systemctl", "restart", s.unit); err != nil {
			return fail(s.pkg, errors.New(lastLine(out, err)))
		}
		if err := s.wait(); err != nil {
			return fail(s.pkg, err)
		}
	}
	if err := e.wazuhRepoClose(ctx); err != nil {
		return fail("the package source", err)
	}
	// The package may bring new defaults next to ours; our managed files win again.
	for _, name := range []string{"tls", "self_watch", "api_limits"} {
		for _, f := range wazuhHardItems()[name] {
			if err := e.wazuhHardApply(ctx, f); err != nil {
				return fail("the security settings", err)
			}
		}
	}
	res := e.wazuhStatus(ctx)
	res["backup"] = backup // where the settings from before are kept
	return res, nil
}

// wazuhFilebeatTemplate writes the pinned template and loads it into the search database.
func (e *AppEnv) wazuhFilebeatTemplate(ctx context.Context, tmpl []byte) error {
	if err := e.wazuhWriteOwned(wazuhFilebeatTemplate, tmpl, 0o644, "root"); err != nil {
		return err
	}
	if out, err := e.Run(ctx, "filebeat", "setup", "--index-management", "-E", "output.logstash.enabled=false"); err != nil {
		return fmt.Errorf("could not load the Filebeat template: %s", lastLine(out, err))
	}
	return nil
}

// wazuhRepoOpen lets the pinned versions in: Debian holds the packages, the RHEL family keeps
// Wazuh's package source off between updates.
func (e *AppEnv) wazuhRepoOpen(ctx context.Context) error {
	if rhelLayout {
		return writeAtomic(e.path(wazuhRpmRepo), wazuhRepo("1"), 0o644)
	}
	if out, err := e.Run(ctx, "apt-get", "update"); err != nil {
		return fmt.Errorf("package lists could not be updated: %s", lastLine(out, err))
	}
	return nil
}

// wazuhRepoClose puts the hold (or the switched-off package source) back.
func (e *AppEnv) wazuhRepoClose(ctx context.Context) error {
	if rhelLayout {
		return writeAtomic(e.path(wazuhRpmRepo), wazuhRepo("0"), 0o644)
	}
	if out, err := e.Run(ctx, "apt-mark", append([]string{"hold"}, wazuhServerPackages...)...); err != nil {
		return fmt.Errorf("could not hold the Wazuh versions: %s", lastLine(out, err))
	}
	return nil
}

// wazuhOldestPart is the oldest installed version of the Wazuh parts, "" when one can't be read.
func (e *AppEnv) wazuhOldestPart(ctx context.Context) string {
	oldest := ""
	for _, p := range wazuhVersioned {
		v := e.wazuhPackageVersion(ctx, p)
		if v == "" {
			return ""
		}
		if oldest == "" || wazuhVersionLess(v, oldest) {
			oldest = v
		}
	}
	return oldest
}
