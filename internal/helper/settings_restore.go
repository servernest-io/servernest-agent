// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Putting the customer's settings back when ServerNest is removed (servernest.io#570).
//
// Removing ServerNest could leave a server worse off than before: automatic updates turned off stayed
// off (also for Forge's or Ploi's own updates), and a ufw or firewalld that ServerNest's firewall
// replaced stayed off. "install.sh --uninstall" now runs "servernest-agent restore-settings" first.
//
// ServerNest never edits the files of other tools: it adds its own files next to them. So putting
// things back mostly means removing ServerNest's files, which brings back what the system, the
// customer or their panel had set up. What can't be seen from the files is what ServerNest remembered
// before its first change: whether the update timers were on (autoupdates-before.json) and which
// firewall it replaced (the replaced-ufw and replaced-firewalld markers).
//
// Each part is tried, also when another one fails. The apps stay as they are, as before.

// RestoreArg is the command install.sh runs, as root, before the agent is removed.
const RestoreArg = "restore-settings"

// RestoreSettings puts back automatic updates, SSH and the firewall the way they were before
// ServerNest changed them. It returns what could not be put back, as plain sentences.
func (e *AppEnv) RestoreSettings(ctx context.Context) []string {
	var problems []string
	for _, part := range []struct {
		name string
		run  func(context.Context) error
	}{
		{"automatic updates", e.restoreUpdates},
		{"SSH", e.restoreSSH},
		{"firewall", e.restoreFirewall},
	} {
		if err := part.run(ctx); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %s", part.name, err))
		}
	}
	return problems
}

// removeIfThere removes a file and says whether it was there.
func (e *AppEnv) removeIfThere(p string) (bool, error) {
	err := os.Remove(e.path(p))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// restoreUpdates removes ServerNest's update files for every system it may have written them on, and
// sets the update timers back to how they were before. A timer ServerNest knows nothing about stays as
// it is.
func (e *AppEnv) restoreUpdates(ctx context.Context) error {
	var errs []string
	// openSUSE: ServerNest's own service runs this agent's program, which is about to go.
	if _, err := os.Stat(e.path(zypperTimerPath)); err == nil {
		if out, err := e.Run(ctx, "systemctl", "disable", "--now", zypperAutoTimer); err != nil {
			errs = append(errs, "the update timer could not be turned off: "+lastLine(out, err))
		}
	}
	changed := false
	for _, p := range []string{auConf, auTimerDrop, dnfAutoConf, dnfAutoSvcDrop, dnfAutoTimeDrop,
		dnf5AutoSvcDrop, dnf5AutoTimeDrop, zypperSvcPath, zypperTimerPath} {
		gone, err := e.removeIfThere(p)
		if err != nil {
			errs = append(errs, err.Error())
		}
		changed = changed || gone
	}
	// dnf 5 has no folder for extra files, so ServerNest wrote automatic.conf itself and kept the old one.
	if gone, err := e.restoreDnf5Conf(); err != nil {
		errs = append(errs, err.Error())
	} else {
		changed = changed || gone
	}
	if changed {
		if out, err := e.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			errs = append(errs, lastLine(out, err))
		}
	}
	if before, ok := e.auBeforeRead(); ok {
		for timer, wasOn := range before.Timers {
			if !auTimerRe.MatchString(timer) {
				continue
			}
			verb := "disable"
			if wasOn {
				verb = "enable"
			}
			if out, err := e.Run(ctx, "systemctl", verb, "--now", timer); err != nil {
				errs = append(errs, fmt.Sprintf("%s could not be set back: %s", timer, lastLine(out, err)))
			}
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// auTimerRe is a timer name ServerNest may have recorded in autoupdates-before.json.
var auTimerRe = regexp.MustCompile(`^(apt-daily|apt-daily-upgrade|dnf-automatic|dnf5-automatic)\.timer$`)

// restoreDnf5Conf puts back the automatic.conf someone else wrote, or removes ServerNest's own.
func (e *AppEnv) restoreDnf5Conf() (bool, error) {
	conf := e.path(dnf5AutoConf)
	b, err := os.ReadFile(conf) // #nosec G304 -- fixed path under the system root
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || !strings.HasPrefix(string(b), dnfAutoHeader) {
		return false, err // not ours: leave it
	}
	saved := e.path(dnf5AutoConfSaved)
	if _, err := os.Lstat(saved); err == nil {
		return true, os.Rename(saved, conf)
	}
	return true, os.Remove(conf)
}

// restoreSSH removes ServerNest's SSH settings file, so sshd uses the server's own settings again. sshd
// must accept the result, or the file stays: a server that can't start sshd is worse than one that
// keeps root login off.
func (e *AppEnv) restoreSSH(ctx context.Context) error {
	unlock, err := e.sshLock()
	if err != nil {
		return err
	}
	defer unlock()
	_, _ = e.Run(ctx, "systemctl", "stop", sshUndoUnit+".timer")
	path := e.path(sshHardenConf)
	old, err := os.ReadFile(path) // #nosec G304 -- fixed path under the system root
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	if out, err := e.Run(ctx, "sshd", "-t"); err != nil {
		_ = writeAtomic(path, string(old), 0o644)
		return fmt.Errorf("sshd refused the server's own settings, so ServerNest's stay: %s", lastLine(out, err))
	}
	return e.sshReload(ctx)
}

// restoreFirewall turns ServerNest's firewall off and turns back on the ufw or firewalld it replaced
// (fwPersist does that, the same as turning the firewall off in the dashboard). Only then are
// ServerNest's own rules dropped, so the server is never left with neither.
func (e *AppEnv) restoreFirewall(ctx context.Context) error {
	unit := filepath.Join(unitDir, fwUnit)
	used := false
	for _, p := range []string{unit, fwConfFile} {
		if _, err := os.Stat(e.path(p)); err == nil {
			used = true
		}
	}
	// The markers live in the state folder, not under the system root.
	for _, p := range []string{e.fwReplacedUFW(), e.fwReplacedFirewalld()} {
		if _, err := os.Stat(p); err == nil {
			used = true
		}
	}
	if !used {
		return nil
	}
	unlock, err := e.fwLock()
	if err != nil {
		return err
	}
	defer unlock()
	_, _ = e.Run(ctx, "systemctl", "stop", fwUndoUnit+".timer")
	// The firewall ServerNest replaced comes back first. If it can't, nothing else changes: ServerNest's
	// firewall keeps protecting the server, now and after a restart.
	if _, err := os.Stat(e.fwReplacedFirewalld()); err == nil {
		if out, err := e.Run(ctx, "systemctl", "enable", "--now", "firewalld"); err != nil {
			return fmt.Errorf("firewalld could not be turned back on, so ServerNest's firewall stays: %s", lastLine(out, err))
		}
	}
	if _, err := os.Stat(e.fwReplacedUFW()); err == nil {
		if out, err := e.Run(ctx, "ufw", "--force", "enable"); err != nil {
			return fmt.Errorf("ufw could not be turned back on, so ServerNest's firewall stays: %s", lastLine(out, err))
		}
	}
	if err := e.fwPersist(ctx, fwConfig{}); err != nil {
		return err
	}
	if out, err := e.Run(ctx, "nft", "delete", "table", "inet", "servernest"); err != nil && !strings.Contains(out, "No such file") {
		return fmt.Errorf("ServerNest's firewall rules could not be removed: %s", lastLine(out, err))
	}
	if _, err := e.removeIfThere(unit); err != nil {
		return err
	}
	if out, err := e.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return errors.New(lastLine(out, err))
	}
	return nil
}
