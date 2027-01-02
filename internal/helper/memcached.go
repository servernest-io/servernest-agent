// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"servernest.io/agent/internal/ops"
)

// Memcached per app, as an alternative to Redis.
//
// Same design as Redis: one small process per app, as the app's user, with no
// network port. Memcached has no password on a Unix socket, so the socket's
// folder is the lock: 0700 and owned by the app's user. Other apps and the web
// server can't open it.

const (
	memcachedTemplate = "servernest-memcached@.service"
	memcachedBin      = "/usr/bin/memcached"
	memcachedMinMB    = 32
	memcachedMaxMB    = 1024
)

type appMemcached struct {
	MemoryMB int `json:"memory_mb"`
}

func memcachedUnit(app string) string { return "servernest-memcached@" + app + ".service" }
func memcachedSocket(app string) string {
	return "/run/servernest-memcached/" + app + "/memcached.sock"
}
func memcachedInfoFile(app string) string {
	return filepath.Join(appsDir, app, ".servernest", "memcached.env")
}
func memcachedDropIn(app string) string {
	return filepath.Join(unitDir, "servernest-memcached@"+app+".service.d", "limits.conf")
}

const memcachedUnitFile = `# Managed by ServerNest. Changes here are overwritten.
[Unit]
Description=ServerNest Memcached for app %i
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/memcached -s /run/servernest-memcached/%i/memcached.sock -a 0700 -m ${MEMCACHED_MB} -c 512 -t 2
User=app-%i
Group=app-%i
RuntimeDirectory=servernest-memcached/%i
RuntimeDirectoryMode=0700
Restart=always
RestartSec=2
TimeoutStopSec=15
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
CapabilityBoundingSet=
SystemCallArchitectures=native
TasksMax=32
LimitNOFILE=4096

[Install]
WantedBy=multi-user.target
`

func memcachedLimits(memMB int) string {
	return "# Managed by ServerNest. Changes here are overwritten.\n[Service]\nEnvironment=MEMCACHED_MB=" + strconv.Itoa(memMB) +
		"\nMemoryMax=" + strconv.Itoa(memMB*3/2+32) + "M\n"
}

func (e *AppEnv) ensureMemcached(ctx context.Context, rec appRecord) error {
	if _, err := os.Stat(e.path(memcachedBin)); err != nil {
		if err := e.installNoStart(ctx, "Memcached must not start during its install.", "memcached"); err != nil {
			return err
		}
		// The package's own shared Memcached has no login. ServerNest doesn't use it, and any local user could.
		_, _ = e.Run(ctx, "systemctl", "disable", "--now", "memcached.service")
	}
	if err := e.rhelLabelDirs(ctx, [2]string{"/run/servernest-memcached", "/run/memcached"}); err != nil {
		return err
	}
	if out, _ := e.Run(ctx, phpCli(rec.PHPVersion), "-m"); !hasModule(out, "memcached") {
		return aptInstall(ctx, e.Run, "php"+rec.PHPVersion+"-memcached")
	}
	return nil
}

func (e *AppEnv) writeMemcachedInfo(rec appRecord) error {
	content := "# Managed by ServerNest. Connection details for this app's Memcached.\n" +
		"MEMCACHED_SOCKET=" + memcachedSocket(rec.Name) + "\nMEMCACHED_HOST=" + memcachedSocket(rec.Name) + "\nMEMCACHED_PORT=0\n"
	return e.writeAppPrivate(rec, memcachedInfoFile(rec.Name), content) // servernest.io#516
}

func (e *AppEnv) memcachedEnable(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name     string `json:"name"`
		MemoryMB int    `json:"memory_mb"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	if err := inRange("Memcached memory (MB)", p.MemoryMB, memcachedMinMB, memcachedMaxMB); err != nil {
		return nil, err
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	if rec.Runtime != "php" || !phpVerRe.MatchString(rec.PHPVersion) {
		return nil, errors.New("Memcached is only for PHP apps")
	}
	unit := memcachedUnit(rec.Name)
	dropIn := e.path(memcachedDropIn(rec.Name))

	if rec.Memcached != nil { // only the memory limit changes
		old, err := snapFile(dropIn)
		if err != nil {
			return nil, err
		}
		if err := writeAtomic(dropIn, memcachedLimits(p.MemoryMB), 0o644); err != nil {
			return nil, err
		}
		_, _ = e.Run(ctx, "systemctl", "daemon-reload")
		if out, err := e.Run(ctx, "systemctl", "restart", unit); err != nil {
			_ = old.restore()
			_, _ = e.Run(ctx, "systemctl", "daemon-reload")
			_, _ = e.Run(ctx, "systemctl", "restart", unit)
			return nil, fmt.Errorf("Memcached did not restart: %s", lastLine(out, err))
		}
		next := rec
		next.Memcached = &appMemcached{MemoryMB: p.MemoryMB}
		if err := e.saveApp(next); err != nil {
			return nil, err
		}
		return map[string]any{"name": rec.Name, "memory_mb": p.MemoryMB, "socket": memcachedSocket(rec.Name)}, nil
	}

	if err := e.ensureMemcached(ctx, rec); err != nil {
		return nil, err
	}
	undo := func(cause error) (any, error) {
		e.removeMemcached(ctx, rec.Name)
		return nil, cause
	}
	if err := writeAtomic(e.path(filepath.Join(unitDir, memcachedTemplate)), memcachedUnitFile, 0o644); err != nil {
		return undo(err)
	}
	if err := writeAtomic(dropIn, memcachedLimits(p.MemoryMB), 0o644); err != nil {
		return undo(err)
	}
	if err := e.writeMemcachedInfo(rec); err != nil {
		return undo(fmt.Errorf("could not save the connection details: %v", err))
	}
	_, _ = e.Run(ctx, "systemctl", "daemon-reload")
	if out, err := e.Run(ctx, "systemctl", "enable", "--now", unit); err != nil {
		return undo(fmt.Errorf("Memcached did not start: %s", lastLine(out, err)))
	}
	if out, err := e.Run(ctx, "systemctl", "reload", phpFpmService(rec.PHPVersion)); err != nil {
		return undo(fmt.Errorf("could not reload PHP: %s", lastLine(out, err)))
	}
	next := rec
	next.Memcached = &appMemcached{MemoryMB: p.MemoryMB}
	if err := e.saveApp(next); err != nil {
		return undo(err)
	}
	return map[string]any{"name": rec.Name, "memory_mb": p.MemoryMB, "socket": memcachedSocket(rec.Name), "info_file": memcachedInfoFile(rec.Name)}, nil
}

func (e *AppEnv) memcachedDisable(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	e.removeMemcached(ctx, rec.Name)
	next := rec
	next.Memcached = nil
	if err := e.saveApp(next); err != nil {
		return nil, err
	}
	return map[string]any{"name": rec.Name, "enabled": false}, nil
}

// removeMemcached stops the app's Memcached and deletes its files (also used when the app is deleted).
func (e *AppEnv) removeMemcached(ctx context.Context, app string) {
	_, _ = e.Run(ctx, "systemctl", "disable", "--now", memcachedUnit(app))
	_ = os.Remove(e.path(memcachedDropIn(app)))
	_ = os.Remove(filepath.Dir(e.path(memcachedDropIn(app))))
	_ = e.removeAppPrivate(app, memcachedInfoFile(app)) // servernest.io#516
	_, _ = e.Run(ctx, "systemctl", "daemon-reload")
}
