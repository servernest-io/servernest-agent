// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"servernest.io/agent/internal/ops"
)

// Maintenance mode for the switch-over of a moved app (servernest.io#267): while the last database copy
// runs and the domain moves, the old app must not take new orders or sign-ups. The app's own PHP pool
// gets one extra file, prepended to every PHP request, that answers 503 "back in a few minutes".
// It works the same with Nginx, Apache or both, because all PHP of an app goes through its pool.
// Static files are still served; nothing in the app's folder changes.

const maintenanceFile = "/usr/share/servernest/maintenance.php"

const maintenancePHP = `<?php
// Managed by ServerNest (servernest.io#267): this site is being moved. Every PHP request gets this page
// until ServerNest turns maintenance off again.
http_response_code(503);
header('Retry-After: 300');
header('Cache-Control: no-store');
header('Content-Type: text/html; charset=utf-8');
echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
	. '<meta name="robots" content="noindex"><title>Back in a few minutes</title>'
	. '<style>body{font:16px/1.5 system-ui,sans-serif;color:#1f2937;background:#f6f7f9;display:grid;place-items:center;min-height:100vh;margin:0}'
	. 'main{max-width:28rem;padding:2rem;text-align:center}h1{font-size:1.5rem;margin:0 0 .5rem}</style></head>'
	. '<body><main><h1>Back in a few minutes</h1><p>This site is moving to a new server. Please try again shortly.</p></main></body></html>';
exit;
`

// maintenancePool is the pool lines for maintenance: the extra file may be read, and runs first.
func maintenancePool(r appRecord) string {
	if !r.Maintenance {
		return ""
	}
	return ":" + maintenanceFile + "\nphp_admin_value[auto_prepend_file] = " + maintenanceFile
}

// maintenanceSet is app.maintenance.set: turn maintenance on or off for one PHP app.
func (e *AppEnv) maintenanceSet(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		App string `json:"app"`
		On  bool   `json:"on"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.App) {
		return nil, errors.New("unknown app")
	}
	rec, err := e.readApp(p.App)
	if err != nil {
		return nil, err
	}
	if rec.Runtime != "php" || !phpVerRe.MatchString(rec.PHPVersion) {
		return nil, errors.New("maintenance mode is only for PHP apps")
	}
	if p.On {
		if err := os.MkdirAll(e.path(filepath.Dir(maintenanceFile)), 0o755); err != nil {
			return nil, err
		}
		if err := writeAtomic(e.path(maintenanceFile), maintenancePHP, 0o644); err != nil {
			return nil, err
		}
	}
	poolP := e.path(poolFile(rec.PHPVersion, rec.Name))
	old, err := os.ReadFile(poolP)
	if err != nil {
		return nil, errors.New("the app's PHP config is missing")
	}
	next := rec
	next.Maintenance = p.On
	if err := writeAtomic(poolP, poolConfig(next), 0o644); err != nil {
		return nil, err
	}
	if out, err := e.Run(ctx, phpFpmBin(rec.PHPVersion), "-t"); err != nil {
		_ = writeAtomic(poolP, string(old), 0o644)
		return nil, fmt.Errorf("PHP-FPM rejected the change: %s", lastLine(out, err))
	}
	fpm := phpFpmService(rec.PHPVersion)
	if out, err := e.Run(ctx, "systemctl", "reload", fpm); err != nil {
		_ = writeAtomic(poolP, string(old), 0o644)
		_, _ = e.Run(ctx, "systemctl", "reload", fpm)
		return nil, fmt.Errorf("could not reload PHP: %s", lastLine(out, err))
	}
	if err := e.saveApp(next); err != nil {
		return nil, err
	}
	return map[string]any{"maintenance": p.On}, nil
}
