// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Changing one app reloads PHP-FPM for the whole server. With PHP-FPM's default
// process_control_timeout of 0, the reload stops every worker at once, so requests
// that are running on other apps get a 502. A short timeout lets them finish first.
// The setting lives in its own file in each version's pool folder, which every
// supported system includes from its main php-fpm.conf, so the distribution's own
// file stays untouched.

const (
	fpmGlobalName = "00-servernest-global.conf"
	fpmGlobalConf = "; Managed by ServerNest. Lets running requests finish (up to 10 s)\n" +
		"; when PHP-FPM reloads, so changing one app does not cut requests on the others.\n" +
		"[global]\n" +
		"process_control_timeout = 10s\n"
)

// fpmGlobalFile is the managed global settings file for one PHP version.
func fpmGlobalFile(v string) string {
	return filepath.Join(filepath.Dir(poolFile(v, "x")), fpmGlobalName)
}

// fpmSocketWait is how long to wait for a new pool's socket after a reload: a
// graceful reload starts the new pools only once running requests are done.
var fpmSocketWait = 15 * time.Second

// GracefulPHPReloads writes the managed file for every installed PHP version where it
// is missing or different, checks the config, and reloads that version once so the
// setting is active. A version whose config check fails is put back as it was.
func GracefulPHPReloads(ctx context.Context, e *AppEnv) error {
	var errs []string
	for _, v := range e.installedPHP() {
		if err := e.fpmGraceful(ctx, v); err != nil {
			errs = append(errs, "PHP "+v+": "+err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (e *AppEnv) fpmGraceful(ctx context.Context, v string) error {
	p := e.path(fpmGlobalFile(v))
	if _, err := os.Stat(filepath.Dir(p)); err != nil {
		return nil // no pool folder: this version has no PHP-FPM to set up
	}
	old, err := os.ReadFile(p)
	if err == nil && string(old) == fpmGlobalConf {
		return nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := writeAtomic(p, fpmGlobalConf, 0o644); err != nil {
		return err
	}
	if out, err := e.Run(ctx, phpFpmBin(v), "-t"); err != nil {
		if old != nil {
			_ = writeAtomic(p, string(old), 0o644)
		} else {
			_ = os.Remove(p)
		}
		return fmt.Errorf("PHP-FPM rejected the reload setting: %s", lastLine(out, err))
	}
	// Only reloads a running PHP-FPM. This one reload still uses the old setting.
	if out, err := e.Run(ctx, "systemctl", "try-reload-or-restart", phpFpmService(v)); err != nil {
		return fmt.Errorf("could not reload PHP-FPM: %s", lastLine(out, err))
	}
	return nil
}

// waitPoolSocket waits until PHP-FPM has opened the app's socket for this version.
// It returns false if the socket did not appear in time; callers check the site after.
func (e *AppEnv) waitPoolSocket(ctx context.Context, name, ver string) bool {
	sock := e.path(socketPath(name, ver))
	deadline := time.Now().Add(fpmSocketWait)
	for {
		if _, err := os.Stat(sock); err == nil {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(200 * time.Millisecond):
		}
	}
}
