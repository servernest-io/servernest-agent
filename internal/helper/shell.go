// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"servernest.io/agent/internal/ops"
)

// Shell (SSH) access per app: opt-in, keys only. It swaps the app user's nologin for a
// real shell and lifts the SFTP-only and chroot limits for that one user in the sshd
// drop-in (see sshConfig). Keys, forwarding and passwords stay as the shared block sets them.

const (
	loginShell = "/bin/bash"
	noLogin    = "/usr/sbin/nologin"
)

func (e *AppEnv) shellApp(op *ops.Operation) (appRecord, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return appRecord{}, err
	}
	if !appNameRe.MatchString(p.Name) {
		return appRecord{}, errors.New("unknown app")
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return rec, err
	}
	if rec.SystemUser != appUser(p.Name) {
		return rec, errors.New("the app record on the server is damaged")
	}
	return rec, nil
}

func (e *AppEnv) setLoginShell(ctx context.Context, user, shell string) error {
	if out, err := e.Run(ctx, "usermod", "--shell", shell, user); err != nil {
		return fmt.Errorf("could not change the login shell: %s", lastLine(out, err))
	}
	return nil
}

func (e *AppEnv) shellEnable(ctx context.Context, op *ops.Operation) (any, error) {
	rec, err := e.shellApp(op)
	if err != nil {
		return nil, err
	}
	if !e.hasSSHD() {
		return nil, errors.New("this server has no SSH server (openssh-server). Install it first")
	}
	if _, err := os.Stat(e.path(loginShell)); err != nil {
		return nil, errors.New("this server has no " + loginShell)
	}
	next := rec
	next.Shell = true
	// The sshd settings go last: until they change, the user is still limited to SFTP.
	if err := e.setLoginShell(ctx, rec.SystemUser, loginShell); err != nil {
		return nil, err
	}
	err = e.writeSFTPKeys(next)
	if err == nil {
		err = e.saveApp(next)
	}
	if err == nil {
		err = e.writeSSHConfig(ctx)
	}
	if err != nil {
		e.shellRollback(ctx, rec)
		return nil, err
	}
	return e.sftpInfo(ctx, next, false), nil
}

// shellRollback puts the app back as it was when turning the shell on failed.
func (e *AppEnv) shellRollback(ctx context.Context, rec appRecord) {
	_ = e.saveApp(rec)
	_ = e.writeSSHConfig(ctx) // no change if sshd refused the new file: the old one is already back
	_ = e.writeSFTPKeys(rec)
	if !rec.Shell {
		_ = e.setLoginShell(ctx, rec.SystemUser, noLogin)
	}
}

// shellDisable fails closed: every step runs even if an earlier one failed, and the
// record says "off" from the start. Running it again is safe.
func (e *AppEnv) shellDisable(ctx context.Context, op *ops.Operation) (any, error) {
	rec, err := e.shellApp(op)
	if err != nil {
		return nil, err
	}
	next := rec
	next.Shell = false
	var errs []string
	note := func(err error) {
		if err != nil {
			errs = append(errs, err.Error())
		}
	}
	note(e.saveApp(next))
	note(e.writeSFTPKeys(next))
	note(e.setLoginShell(ctx, rec.SystemUser, noLogin))
	note(e.writeSSHConfig(ctx))
	// Last, so nobody can log back in between.
	e.endShell(ctx, rec.SystemUser)
	if len(errs) > 0 {
		return nil, fmt.Errorf("shell access was turned off, but something went wrong; please try again: %s", strings.Join(errs, "; "))
	}
	return e.sftpInfo(ctx, next, false), nil
}

// endShell closes the user's sessions and clears what a shell could have left behind.
// terminate-user stops the whole session cgroup, so background programs started from a
// shell end too; PHP-FPM and ServerNest's jobs are system services and are not touched.
// Each step may have nothing to do, so errors are ignored.
func (e *AppEnv) endShell(ctx context.Context, user string) {
	if !strings.HasPrefix(user, "app-") {
		return
	}
	_, _ = e.Run(ctx, "loginctl", "terminate-user", user)
	_, _ = e.Run(ctx, "loginctl", "disable-linger", user)
	_, _ = e.Run(ctx, "crontab", "-r", "-u", user)
	e.endSFTPSessions(ctx, user)
}
