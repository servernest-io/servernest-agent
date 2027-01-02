// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

// Redis per app, as an object cache.
//
// Every app gets its own small Redis process (not a shared one), running as the
// app's user, with no network port: only a Unix socket in a folder that only
// the app's user can open. So one app can never see another app's keys, and
// each app has its own memory limit. It also needs a password; the config holds
// only its SHA-256 hash. The password goes into the app's private connection
// file and back to the API sealed, like database passwords.

const (
	redisConfDir  = "/etc/servernest-redis"
	redisTemplate = "servernest-redis@.service"
	redisMinMB    = 32
	redisMaxMB    = 1024
)

// Rocky has no Redis package. It ships Valkey, which works the same way for apps.
var (
	redisBin = "/usr/bin/redis-server"
	redisCli = "/usr/bin/redis-cli"
)

type appRedis struct {
	MemoryMB int `json:"memory_mb"`
}

func redisUnit(app string) string   { return "servernest-redis@" + app + ".service" }
func redisSocket(app string) string { return "/run/servernest-redis/" + app + "/redis.sock" }

// redisDataDir is Redis' working folder. Nothing is saved there. On Rocky it is
// the socket folder, because SELinux won't let systemd make one under /var/lib.
func redisDataDir(app string) string {
	if rhelLayout {
		return "/run/servernest-redis/" + app
	}
	return "/var/lib/servernest-redis/" + app
}

// redisUnitText is the systemd template for this system.
func redisUnitText() string {
	if !rhelLayout {
		return redisUnitFile
	}
	t := strings.ReplaceAll(redisUnitFile, "/usr/bin/redis-server", redisBin)
	return strings.NewReplacer("StateDirectory=servernest-redis/%i\n", "", "StateDirectoryMode=0700\n", "").Replace(t)
}

func redisConf(app string) string { return filepath.Join(redisConfDir, app+".conf") }
func redisCredFile(app string) string {
	return filepath.Join(appsDir, app, ".servernest", "redis.env")
}
func redisDropIn(app string) string {
	return filepath.Join(unitDir, "servernest-redis@"+app+".service.d", "limits.conf")
}

// RedisActions returns the Redis handlers.
func RedisActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"app.redis.enable":  e.redisEnable,
		"app.redis.disable": e.redisDisable,
	}
}

const redisUnitFile = `# Managed by ServerNest. Changes here are overwritten.
[Unit]
Description=ServerNest Redis for app %i
After=network.target

[Service]
Type=notify
ExecStart=/usr/bin/redis-server /etc/servernest-redis/%i.conf
User=app-%i
Group=app-%i
RuntimeDirectory=servernest-redis/%i
RuntimeDirectoryMode=0700
StateDirectory=servernest-redis/%i
StateDirectoryMode=0700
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

// redisConfig is the app's Redis config: cache only (nothing saved to disk),
// no TCP, admin and debug commands off, least recently used keys dropped when full.
func redisConfig(app string, memMB int, passHash string) string {
	return "# Managed by ServerNest. Changes here are overwritten.\n" +
		"port 0\nunixsocket " + redisSocket(app) + "\nunixsocketperm 700\n" +
		"daemonize no\nsupervised systemd\nprotected-mode yes\n" +
		"dir " + redisDataDir(app) + "\nsave \"\"\nappendonly no\n" +
		"maxmemory " + strconv.Itoa(memMB) + "mb\nmaxmemory-policy allkeys-lru\n" +
		"maxclients 1000\ntimeout 300\nloglevel notice\nlogfile \"\"\n" +
		"enable-debug-command no\nenable-module-command no\nenable-protected-configs no\n" +
		// No CONFIG, ACL, SHUTDOWN, REPLICAOF, DEBUG...; cache tools (FLUSHDB, INFO, KEYS) stay.
		"user default on sanitize-payload #" + passHash + " ~* &* +@all -@admin -@dangerous +flushdb +flushall +info +keys\n"
}

func redisLimits(memMB int) string {
	// Room for Redis' own memory and fragmentation above the cache size.
	return "# Managed by ServerNest. Changes here are overwritten.\n[Service]\nMemoryMax=" + strconv.Itoa(memMB*3/2+32) + "M\n"
}

func (e *AppEnv) ensureRedis(ctx context.Context, rec appRecord) error {
	if _, err := os.Stat(e.path(redisBin)); err != nil {
		pkg, shared := "redis-server", "redis-server.service"
		if rhelLayout {
			pkg, shared = "valkey", "valkey.service"
		}
		if err := aptInstall(ctx, e.Run, pkg); err != nil {
			return err
		}
		// The package starts its own shared Redis on 127.0.0.1:6379 without a
		// password. ServerNest doesn't use it, and any local user could, so turn it off.
		_, _ = e.Run(ctx, "systemctl", "disable", "--now", shared)
	}
	if err := e.rhelLabelDirs(ctx, [2]string{"/run/servernest-redis", "/run/valkey"}, [2]string{redisConfDir, "/etc/valkey"}); err != nil {
		return err
	}
	ext := "php" + rec.PHPVersion + "-redis"
	if out, _ := e.Run(ctx, phpCli(rec.PHPVersion), "-m"); !hasModule(out, "redis") {
		if err := aptInstall(ctx, e.Run, ext); err != nil {
			return err
		}
	}
	return nil
}

func hasModule(phpM, mod string) bool {
	for _, l := range strings.Split(phpM, "\n") {
		if strings.EqualFold(strings.TrimSpace(l), mod) {
			return true
		}
	}
	return false
}

func (e *AppEnv) redisEnable(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name      string `json:"name"`
		MemoryMB  int    `json:"memory_mb"`
		RevealKey string `json:"reveal_key"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	if err := inRange("Redis memory (MB)", p.MemoryMB, redisMinMB, redisMaxMB); err != nil {
		return nil, err
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	if rec.Runtime != "php" || !phpVerRe.MatchString(rec.PHPVersion) {
		return nil, errors.New("Redis is only for PHP apps")
	}
	unit := redisUnit(rec.Name)
	already := rec.Redis != nil
	confP := e.path(redisConf(rec.Name))

	// Only the memory limit changes: keep the password.
	if already {
		old, err := os.ReadFile(confP)
		if err != nil {
			return nil, errors.New("the app's Redis config is missing; turn Redis off and on again")
		}
		hash := ""
		for _, l := range strings.Split(string(old), "\n") {
			if i := strings.Index(l, " #"); strings.HasPrefix(l, "user default ") && i > 0 {
				hash, _, _ = strings.Cut(l[i+2:], " ")
			}
		}
		if len(hash) != 64 {
			return nil, errors.New("the app's Redis config is damaged; turn Redis off and on again")
		}
		if err := e.writeRedisFiles(rec, p.MemoryMB, hash); err != nil {
			return nil, err
		}
		_, _ = e.Run(ctx, "systemctl", "daemon-reload")
		if out, err := e.Run(ctx, "systemctl", "restart", unit); err != nil {
			return nil, fmt.Errorf("Redis did not restart: %s", lastLine(out, err))
		}
		next := rec
		next.Redis = &appRedis{MemoryMB: p.MemoryMB}
		if err := e.saveApp(next); err != nil {
			return nil, err
		}
		return map[string]any{"name": rec.Name, "memory_mb": p.MemoryMB, "socket": redisSocket(rec.Name), "changed_password": false}, nil
	}

	revealKey, err := parseRevealKey(p.RevealKey)
	if err != nil {
		return nil, err
	}
	if err := e.ensureRedis(ctx, rec); err != nil {
		return nil, err
	}
	password, err := newPassword()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(password))
	undo := func(cause error) (any, error) {
		e.removeRedis(ctx, rec.Name)
		return nil, cause
	}
	if err := writeAtomic(e.path(filepath.Join(unitDir, redisTemplate)), redisUnitText(), 0o644); err != nil {
		return undo(err)
	}
	if err := e.writeRedisFiles(rec, p.MemoryMB, hex.EncodeToString(sum[:])); err != nil {
		return undo(err)
	}
	if err := e.writeRedisCredentials(rec, password); err != nil {
		return undo(fmt.Errorf("could not save the connection details: %v", err))
	}
	_, _ = e.Run(ctx, "systemctl", "daemon-reload")
	if out, err := e.Run(ctx, "systemctl", "enable", "--now", unit); err != nil {
		return undo(fmt.Errorf("Redis did not start: %s", lastLine(out, err)))
	}
	// Check it answers with the password (given in the environment, never in argv).
	if e.RunEnv != nil {
		if out, err := e.RunEnv(ctx, []string{"REDISCLI_AUTH=" + password}, redisCli, "-s", redisSocket(rec.Name), "PING"); err != nil || !strings.Contains(out, "PONG") {
			return undo(fmt.Errorf("Redis started but does not answer: %s", lastLine(out, err)))
		}
	}
	// PHP needs a reload to load the redis extension if it was just installed.
	if out, err := e.Run(ctx, "systemctl", "reload", phpFpmService(rec.PHPVersion)); err != nil {
		return undo(fmt.Errorf("could not reload PHP: %s", lastLine(out, err)))
	}
	next := rec
	next.Redis = &appRedis{MemoryMB: p.MemoryMB}
	if err := e.saveApp(next); err != nil {
		return undo(err)
	}
	sealed, err := box.SealAnonymous(nil, []byte(password), revealKey, rand.Reader)
	if err != nil {
		return undo(err)
	}
	return map[string]any{"name": rec.Name, "memory_mb": p.MemoryMB, "socket": redisSocket(rec.Name),
		"credentials_file": redisCredFile(rec.Name), "changed_password": true,
		"sealed_password": base64.StdEncoding.EncodeToString(sealed)}, nil
}

func (e *AppEnv) writeRedisFiles(rec appRecord, memMB int, hash string) error {
	_, gid, err := e.Lookup(rec.SystemUser)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(e.path(redisConfDir), 0o755); err != nil {
		return err
	}
	// Root-owned, readable by the app's group (Redis runs as the app user). It holds only a hash.
	p := e.path(redisConf(rec.Name))
	if err := writeAtomic(p, redisConfig(rec.Name, memMB, hash), 0o640); err != nil {
		return err
	}
	if err := os.Chown(p, 0, gid); err != nil && e.Root == "" {
		return err
	}
	return writeAtomic(e.path(redisDropIn(rec.Name)), redisLimits(memMB), 0o644)
}

func (e *AppEnv) writeRedisCredentials(rec appRecord, password string) error {
	content := "# Managed by ServerNest. Connection details for this app's Redis.\n" +
		"REDIS_SCHEME=unix\nREDIS_PATH=" + redisSocket(rec.Name) + "\nREDIS_HOST=" + redisSocket(rec.Name) +
		"\nREDIS_PORT=0\nREDIS_PASSWORD=" + password + "\n"
	return e.writeAppPrivate(rec, redisCredFile(rec.Name), content) // servernest.io#516
}

func (e *AppEnv) redisDisable(ctx context.Context, op *ops.Operation) (any, error) {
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
	e.removeRedis(ctx, rec.Name)
	next := rec
	next.Redis = nil
	if err := e.saveApp(next); err != nil {
		return nil, err
	}
	return map[string]any{"name": rec.Name, "enabled": false}, nil
}

// removeRedis stops the app's Redis and deletes its files (also used when the app is deleted).
func (e *AppEnv) removeRedis(ctx context.Context, app string) {
	_, _ = e.Run(ctx, "systemctl", "disable", "--now", redisUnit(app))
	_ = os.Remove(e.path(redisConf(app)))
	_ = os.Remove(e.path(redisDropIn(app)))
	_ = os.Remove(filepath.Dir(e.path(redisDropIn(app))))
	_ = e.removeAppPrivate(app, redisCredFile(app)) // never through a planted .servernest link (servernest.io#516)
	_ = os.RemoveAll(e.path(filepath.Join("/var/lib/servernest-redis", app)))
	_, _ = e.Run(ctx, "systemctl", "daemon-reload")
}
