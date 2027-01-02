// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

// Package debugmode implements time-limited debug logging and scrubbed support
// bundle generation for servernest-agent (servernest.io#514).
package debugmode

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultPath is the root-owned marker file holding the RFC3339 expiry time.
	// Readable (0644) by the unprivileged agent user so both agent and helper
	// switch log levels live without restarting.
	DefaultPath     = "/etc/servernest/debug"
	DefaultDuration = 2 * time.Hour
	MinDuration     = time.Minute
	MaxDuration     = 24 * time.Hour
)

// Enable writes the debug expiry timestamp atomically to path.
func Enable(path string, now time.Time, d time.Duration) (time.Time, error) {
	if d < MinDuration || d > MaxDuration {
		return time.Time{}, fmt.Errorf("debug duration must be between %v and %v", MinDuration, MaxDuration)
	}
	until := now.UTC().Add(d).Truncate(time.Second)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return time.Time{}, err
	}
	tmp, err := os.CreateTemp(dir, ".debug-*")
	if err != nil {
		return time.Time{}, err
	}
	tmpName := tmp.Name()
	if _, err := tmp.WriteString(until.Format(time.RFC3339) + "\n"); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return time.Time{}, err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return time.Time{}, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return time.Time{}, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return time.Time{}, err
	}
	return until, nil
}

// Disable removes the debug marker file. Missing files are not an error.
func Disable(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Until reports whether debug mode is currently active at now and when it expires.
func Until(path string, now time.Time) (time.Time, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, false
	}
	line := strings.TrimSpace(string(b))
	if len(line) > 64 {
		return time.Time{}, false
	}
	until, err := time.Parse(time.RFC3339, line)
	if err != nil || !until.After(now.UTC()) {
		return time.Time{}, false
	}
	// Never honor a marker more than MaxDuration in the future.
	if until.After(now.UTC().Add(MaxDuration + time.Minute)) {
		return time.Time{}, false
	}
	return until.UTC(), true
}

// ApplyLevel sets lv to slog.LevelDebug while debug mode is active, or base otherwise.
func ApplyLevel(path string, now time.Time, base slog.Level, lv *slog.LevelVar) bool {
	if _, ok := Until(path, now); ok {
		lv.Set(slog.LevelDebug)
		return true
	}
	lv.Set(base)
	return false
}

// WatchLevel polls path every interval and updates lv live until ctx is cancelled.
func WatchLevel(ctx context.Context, path string, base slog.Level, lv *slog.LevelVar, interval time.Duration, now func() time.Time) {
	if now == nil {
		now = time.Now
	}
	if interval <= 0 {
		interval = time.Minute
	}
	ApplyLevel(path, now(), base, lv)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			ApplyLevel(path, now(), base, lv)
		}
	}
}
