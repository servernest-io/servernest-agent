// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// PHP settings per app, from a fixed list with safe ranges. No raw ini text is
// ever accepted: each value is checked here and written by this code.
// The same ranges are checked by the API (config/servernest.php: php_settings).

// PHPSettings are the values a customer can change. Zero values mean "default".
type PHPSettings struct {
	MemoryMB         int    `json:"memory_limit_mb"`
	UploadMB         int    `json:"upload_max_mb"`
	PostMB           int    `json:"post_max_mb"`
	MaxExecutionSecs int    `json:"max_execution_time"`
	MaxInputVars     int    `json:"max_input_vars"`
	DisplayErrors    bool   `json:"display_errors"`
	Timezone         string `json:"timezone"`
	OPcache          *bool  `json:"opcache"`
	// Workers is how many requests PHP handles at once. 0 means the default.
	Workers int `json:"php_workers,omitempty"`
}

const defaultPHPWorkers = 5

// DefaultPHPSettings are used for new apps and for any value left out.
func DefaultPHPSettings() PHPSettings {
	on := true
	return PHPSettings{Workers: defaultPHPWorkers, MemoryMB: 256, UploadMB: 64, PostMB: 64, MaxExecutionSecs: 60, MaxInputVars: 1000, Timezone: "UTC", OPcache: &on}
}

func inRange(name string, v, lo, hi int) error {
	if v < lo || v > hi {
		return fmt.Errorf("%s must be between %d and %d", name, lo, hi)
	}
	return nil
}

// Validate checks every value. It is the only gate before values reach a config file.
func (s PHPSettings) Validate() error {
	for _, c := range []struct {
		n         string
		v, lo, hi int
	}{
		{"memory limit (MB)", s.MemoryMB, 64, 2048},
		{"upload size (MB)", s.UploadMB, 2, 1024},
		{"form post size (MB)", s.PostMB, 2, 1024},
		{"max execution time (seconds)", s.MaxExecutionSecs, 10, 300},
		{"max input vars", s.MaxInputVars, 1000, 10000},
	} {
		if err := inRange(c.n, c.v, c.lo, c.hi); err != nil {
			return err
		}
	}
	if s.Workers != 0 {
		if err := inRange("PHP workers", s.Workers, 1, 64); err != nil {
			return err
		}
	}
	if s.PostMB < s.UploadMB {
		return errors.New("form post size must be at least the upload size")
	}
	if s.Timezone != "UTC" {
		// "Local" passes time.LoadLocation (it means the helper's own zone) but is not a zone name PHP knows.
		if len(s.Timezone) > 64 || !tzRe.MatchString(s.Timezone) || strings.Contains(s.Timezone, "..") || s.Timezone == "Local" {
			return errors.New("unknown timezone")
		}
		if _, err := time.LoadLocation(s.Timezone); err != nil {
			return errors.New("unknown timezone")
		}
	}
	if s.OPcache == nil {
		return errors.New("opcache must be on or off")
	}
	return nil
}

// withDefaults fills values that are not set (older app records have none).
func (s *PHPSettings) withDefaults() PHPSettings {
	d := DefaultPHPSettings()
	if s == nil {
		return d
	}
	out := *s
	if out.MemoryMB == 0 {
		out.MemoryMB = d.MemoryMB
	}
	if out.UploadMB == 0 {
		out.UploadMB = d.UploadMB
	}
	if out.PostMB == 0 {
		out.PostMB = d.PostMB
	}
	if out.MaxExecutionSecs == 0 {
		out.MaxExecutionSecs = d.MaxExecutionSecs
	}
	if out.MaxInputVars == 0 {
		out.MaxInputVars = d.MaxInputVars
	}
	if out.Timezone == "" {
		out.Timezone = d.Timezone
	}
	if out.OPcache == nil {
		out.OPcache = d.OPcache
	}
	if out.Workers == 0 {
		out.Workers = d.Workers
	}
	return out
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// poolSettings is the part of the pool file that comes from the customer's settings.
// php_admin_* so app code can't raise the limits with ini_set().
func poolSettings(s PHPSettings) string {
	return "php_admin_value[memory_limit] = " + strconv.Itoa(s.MemoryMB) + "M\n" +
		"php_admin_value[upload_max_filesize] = " + strconv.Itoa(s.UploadMB) + "M\n" +
		"php_admin_value[post_max_size] = " + strconv.Itoa(s.PostMB) + "M\n" +
		"php_admin_value[max_execution_time] = " + strconv.Itoa(s.MaxExecutionSecs) + "\n" +
		"php_admin_value[max_input_vars] = " + strconv.Itoa(s.MaxInputVars) + "\n" +
		"php_admin_flag[display_errors] = " + onOff(s.DisplayErrors) + "\n" +
		"php_admin_value[date.timezone] = " + s.Timezone + "\n" +
		"php_admin_flag[opcache.enable] = " + onOff(*s.OPcache) + "\n" +
		"request_terminate_timeout = " + strconv.Itoa(s.MaxExecutionSecs+30) + "s\n"
}

func (e *AppEnv) appPHPSettings(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name     string      `json:"name"`
		Settings PHPSettings `json:"settings"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	if err := p.Settings.Validate(); err != nil {
		return nil, err
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	if rec.Runtime != "php" || !phpVerRe.MatchString(rec.PHPVersion) {
		return nil, errors.New("this app does not use PHP")
	}

	poolP := e.path(poolFile(rec.PHPVersion, rec.Name))
	oldPool, err := os.ReadFile(poolP)
	// A pool removed by hand is written again (servernest.io#337: "Use PHP x again").
	poolGone := errors.Is(err, os.ErrNotExist)
	if err != nil && !poolGone {
		return nil, errors.New("the app's PHP or web server config is missing")
	}
	putPool := func() {
		if poolGone {
			_ = os.Remove(poolP)
		} else {
			_ = writeAtomic(poolP, string(oldPool), 0o644)
		}
	}
	web, err := e.openWeb(ctx, rec.Name, false)
	if err != nil {
		return nil, errors.New("the app's PHP or web server config is missing")
	}
	beforeOK, _ := e.siteAnswers(ctx, rec.Domain)
	fpm := phpFpmService(rec.PHPVersion)
	restore := func() {
		putPool()
		web.putBack()
		_, _ = e.Run(ctx, "systemctl", "reload", fpm)
		_ = e.webReload(ctx, web.stack, "reload")
	}

	next := rec
	s := p.Settings
	next.PHP = &s
	if err := writeAtomic(poolP, poolConfig(next), 0o644); err != nil {
		return nil, err
	}
	if out, err := e.Run(ctx, phpFpmBin(rec.PHPVersion), "-t"); err != nil {
		putPool()
		return nil, fmt.Errorf("PHP-FPM rejected the settings: %s", lastLine(out, err))
	}
	if err := web.write(next, false); err != nil {
		putPool()
		return nil, err
	}
	if err := web.test(ctx, "the change"); err != nil {
		putPool()
		web.putBack()
		return nil, err
	}
	if out, err := e.Run(ctx, "systemctl", "reload", fpm); err != nil {
		restore()
		return nil, fmt.Errorf("could not reload PHP: %s", lastLine(out, err))
	}
	if poolGone {
		e.waitPoolSocket(ctx, rec.Name, rec.PHPVersion)
	}
	if err := web.reload(ctx); err != nil {
		restore()
		return nil, err
	}
	if beforeOK {
		for i := 0; i < probeRounds; i++ {
			time.Sleep(probeSettle)
			if ok, status := e.siteAnswers(ctx, rec.Domain); !ok {
				restore()
				return nil, fmt.Errorf("the site stopped working with the new settings (%s), so the old ones were put back", status)
			}
		}
	}
	if err := e.saveApp(next); err != nil {
		return nil, err
	}
	return map[string]any{"name": rec.Name, "settings": s}, nil
}
