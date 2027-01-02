// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"servernest.io/agent/internal/ops"
)

// Managed runtime apps (Node.js, Python, Go) run as hardened systemd services
// under their own unprivileged Linux user, listening only on 127.0.0.1
// (servernest.io#589).

const (
	runtimeMinPort         = 3000
	runtimeMaxPort         = 65000
	runtimeMaxCmdLen       = 500
	runtimeDefaultLogLines = 100
	runtimeMaxLogLines     = 500
	runtimeServicePrefix   = "servernest-app-"
	runtimeServiceSuffix   = ".service"
)

var runtimeSupported = map[string]bool{
	"node":   true,
	"python": true,
	"go":     true,
}

// runtimeDisallowedBins lists shells and privilege-escalation / admin tools
// that must never be used as the start command executable or token.
var runtimeDisallowedBins = map[string]bool{
	"sh":           true,
	"bash":         true,
	"dash":         true,
	"zsh":          true,
	"csh":          true,
	"ksh":          true,
	"fish":         true,
	"ash":          true,
	"tcsh":         true,
	"sudo":         true,
	"su":           true,
	"doas":         true,
	"pkexec":       true,
	"runuser":      true,
	"chroot":       true,
	"nsenter":      true,
	"systemctl":    true,
	"chmod":        true,
	"chown":        true,
	"useradd":      true,
	"usermod":      true,
	"rm":           true,
	"dd":           true,
	"mkfs":         true,
	"mount":        true,
	"umount":       true,
	"iptables":     true,
	"nft":          true,
	"ufw":          true,
	"firewall-cmd": true,
}

type runtimeRecord struct {
	Name       string `json:"name"`
	Runtime    string `json:"runtime"`
	Port       int    `json:"port"`
	StartCmd   string `json:"start_cmd"`
	SystemUser string `json:"system_user"`
	AppDir     string `json:"app_dir"`
	Unit       string `json:"unit"`
}

// RuntimeActions returns the managed runtime app handlers.
func RuntimeActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"runtime.create":  e.runtimeCreate,
		"runtime.start":   e.runtimeStart,
		"runtime.stop":    e.runtimeStop,
		"runtime.restart": e.runtimeRestart,
		"runtime.delete":  e.runtimeDelete,
		"runtime.status":  e.runtimeStatus,
		"runtime.logs":    e.runtimeLogs,
	}
}

func validRuntimeName(name string) bool {
	return appNameRe.MatchString(name) && !strings.Contains(name, "--")
}

func runtimeServiceName(name string) string {
	return runtimeServicePrefix + name + runtimeServiceSuffix
}

func runtimeUnitPath(name string) string {
	return filepath.Join(unitDir, runtimeServiceName(name))
}

func runtimeAppDir(name string) string {
	return filepath.Join(appsDir, name)
}

func (e *AppEnv) runtimeRecordPath(name string) string {
	return filepath.Join(e.StateDir, "runtime", name+".json")
}

func (e *AppEnv) readRuntimeRecord(name string) (runtimeRecord, error) {
	var rec runtimeRecord
	b, err := os.ReadFile(e.runtimeRecordPath(name))
	if err != nil {
		return rec, err
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		return rec, err
	}
	return rec, nil
}

func (e *AppEnv) writeRuntimeRecord(rec runtimeRecord) error {
	dir := filepath.Join(e.StateDir, "runtime")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(e.runtimeRecordPath(rec.Name), string(b)+"\n", 0o600)
}

func (e *AppEnv) allRuntimeRecords() []runtimeRecord {
	entries, err := os.ReadDir(filepath.Join(e.StateDir, "runtime"))
	if err != nil {
		return nil
	}
	var out []runtimeRecord
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		name := strings.TrimSuffix(ent.Name(), ".json")
		if rec, err := e.readRuntimeRecord(name); err == nil {
			out = append(out, rec)
		}
	}
	return out
}

func validateRuntimePort(port int) error {
	if port < runtimeMinPort || port > runtimeMaxPort {
		return fmt.Errorf("the port must be a number from %d to %d", runtimeMinPort, runtimeMaxPort)
	}
	if what, ok := proxyReservedPorts[port]; ok {
		return fmt.Errorf("port %d belongs to %s and can't be used by a runtime app", port, what)
	}
	return nil
}

func (e *AppEnv) runtimePortFree(name string, port int) error {
	for _, r := range e.allRuntimeRecords() {
		if r.Name != name && r.Port == port {
			return fmt.Errorf("the runtime app %s already uses port %d", r.Name, port)
		}
	}
	for _, a := range e.allApps() {
		if a.Runtime == runtimeProxy && a.Proxy != nil && a.Proxy.Port == port {
			return fmt.Errorf("the app %s already uses port %d", a.Name, port)
		}
	}
	return nil
}

// parseRuntimeCommand validates a start command and returns clean, shell-free tokens.
func parseRuntimeCommand(cmd string) ([]string, error) {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return nil, errors.New("start_cmd cannot be empty")
	}
	if len(trimmed) > runtimeMaxCmdLen {
		return nil, fmt.Errorf("start_cmd can be at most %d characters", runtimeMaxCmdLen)
	}
	if strings.ContainsAny(trimmed, "\n\r\x00\t;&|`$()<>\\\"'!*?{}[]~") {
		return nil, errors.New("start_cmd contains disallowed shell characters")
	}
	tokens := strings.Fields(trimmed)
	if len(tokens) == 0 {
		return nil, errors.New("start_cmd cannot be empty")
	}
	for i, tok := range tokens {
		if strings.Contains(tok, "..") {
			return nil, errors.New("start_cmd cannot contain parent directory references")
		}
		base := filepath.Base(tok)
		if i == 0 {
			if len(tok) > 0 && strings.IndexByte("+-@:", tok[0]) >= 0 {
				return nil, errors.New("start_cmd cannot begin with a systemd ExecStart prefix (+, -, @, :)")
			}
			if runtimeDisallowedBins[base] {
				return nil, fmt.Errorf("start_cmd cannot execute %s", base)
			}
			for _, badPrefix := range []string{"/tmp/", "/var/tmp/", "/dev/shm/"} {
				if strings.HasPrefix(tok, badPrefix) {
					return nil, errors.New("start_cmd cannot execute from a temporary directory")
				}
			}
		} else if base == "sudo" || base == "su" || base == "doas" || base == "pkexec" || base == "runuser" {
			return nil, fmt.Errorf("start_cmd cannot invoke %s", base)
		}
	}
	return tokens, nil
}

func runtimeUnitContent(rec runtimeRecord, tokens []string) string {
	execLine := strings.Join(tokens, " ")
	envFile := filepath.Join(rec.AppDir, ".env")
	return "# Managed by ServerNest. Changes here are overwritten.\n" +
		"[Unit]\n" +
		"Description=ServerNest " + rec.Runtime + " runtime app " + rec.Name + "\n" +
		"After=network.target\n\n" +
		"[Service]\n" +
		"Type=simple\n" +
		"User=" + rec.SystemUser + "\n" +
		"Group=" + rec.SystemUser + "\n" +
		"WorkingDirectory=" + rec.AppDir + "\n" +
		"EnvironmentFile=-" + envFile + "\n" +
		"Environment=PORT=" + strconv.Itoa(rec.Port) + "\n" +
		"Environment=HOST=127.0.0.1\n" +
		"ExecStart=" + execLine + "\n" +
		"Restart=on-failure\n" +
		"RestartSec=5\n" +
		"NoNewPrivileges=yes\n" +
		"PrivateTmp=yes\n" +
		"PrivateDevices=yes\n" +
		"ProtectSystem=strict\n" +
		"ProtectHome=yes\n" +
		"ProtectKernelTunables=yes\n" +
		"ProtectKernelModules=yes\n" +
		"ProtectControlGroups=yes\n" +
		"RestrictSUIDSGID=yes\n" +
		"LockPersonality=yes\n" +
		"ReadWritePaths=" + rec.AppDir + "\n" +
		"SyslogIdentifier=servernest-app-" + rec.Name + "\n\n" +
		"[Install]\n" +
		"WantedBy=multi-user.target\n"
}

func (e *AppEnv) ensureRuntimeUserAndDir(ctx context.Context, name, u, appDir string) error {
	uid, gid, err := e.Lookup(u)
	if err != nil {
		if out, uerr := e.Run(ctx, "useradd", "--system", "--user-group", "--no-create-home",
			"--home-dir", appDir, "--shell", "/usr/sbin/nologin", u); uerr != nil {
			return fmt.Errorf("could not create the Linux user: %s", lastLine(out, uerr))
		}
		uid, gid, err = e.Lookup(u)
		if err != nil {
			return fmt.Errorf("new user not found: %v", err)
		}
	}

	if err := os.MkdirAll(e.path(appsDir), 0o711); err != nil {
		return err
	}
	if err := os.Chmod(e.path(appsDir), 0o711); err != nil {
		return err
	}

	hostAppDir := e.path(appDir)
	if st, err := os.Lstat(hostAppDir); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return errors.New("app directory is not a safe directory")
		}
	} else if errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(hostAppDir, 0o750); err != nil {
			return err
		}
		if err := os.Chown(hostAppDir, uid, gid); err != nil && e.Root == "" {
			return err
		}
	} else {
		return err
	}

	root, err := os.OpenRoot(hostAppDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	// Open .env inside the pinned directory root with O_NOFOLLOW|O_NONBLOCK and
	// fchmod the open descriptor so an app user cannot win a symlink swap race
	// between Lstat and Chmod (servernest.io#663 F3).
	f, err := root.OpenFile(".env", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err == nil {
		st, serr := f.Stat()
		if serr != nil || !st.Mode().IsRegular() {
			_ = f.Close()
			return errors.New(".env must be a regular file")
		}
		cerr := f.Chmod(0o600)
		_ = f.Close()
		if cerr != nil {
			return cerr
		}
	} else if errors.Is(err, fs.ErrNotExist) {
		nf, cerr := root.OpenFile(".env", os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
		if cerr != nil {
			return cerr
		}
		_, werr := nf.WriteString("# Managed by ServerNest\n")
		var oerr error
		if werr == nil && e.Root == "" {
			oerr = nf.Chown(uid, gid)
		}
		clerr := nf.Close()
		if werr != nil {
			return werr
		}
		if oerr != nil {
			return oerr
		}
		if clerr != nil {
			return clerr
		}
	} else {
		return errors.New(".env must be a regular file")
	}
	return nil
}

func (e *AppEnv) runtimeCreate(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name     string `json:"name"`
		Runtime  string `json:"runtime"`
		Port     int    `json:"port"`
		StartCmd string `json:"start_cmd"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !validRuntimeName(p.Name) {
		return nil, errors.New("app names use 3-28 lowercase letters, digits and dashes")
	}
	if !runtimeSupported[p.Runtime] {
		return nil, errors.New("runtime must be node, python or go")
	}
	if err := validateRuntimePort(p.Port); err != nil {
		return nil, err
	}
	tokens, err := parseRuntimeCommand(p.StartCmd)
	if err != nil {
		return nil, err
	}
	if err := e.runtimePortFree(p.Name, p.Port); err != nil {
		return nil, err
	}

	// Refuse collisions with existing web apps, runtime apps, Linux users, folders, or units
	// (servernest.io#663 F2), matching appCreate's collision guards.
	u := appUser(p.Name)
	appDir := runtimeAppDir(p.Name)
	if _, err := os.Stat(e.recordPath(p.Name)); err == nil {
		return nil, errors.New("an app with this name already exists on the server")
	}
	if _, err := os.Stat(e.runtimeRecordPath(p.Name)); err == nil {
		return nil, errors.New("a runtime app with this name already exists on the server")
	}
	if _, _, err := e.Lookup(u); err == nil {
		return nil, fmt.Errorf("the Linux user %s already exists; choose another app name", u)
	}
	if _, err := os.Lstat(e.path(appDir)); err == nil {
		return nil, fmt.Errorf("the folder %s already exists; choose another app name", appDir)
	}
	if _, err := os.Lstat(e.path(runtimeUnitPath(p.Name))); err == nil {
		return nil, fmt.Errorf("the service unit %s already exists; choose another app name", runtimeServiceName(p.Name))
	}

	if err := e.ensureRuntimeUserAndDir(ctx, p.Name, u, appDir); err != nil {
		return nil, err
	}

	unitName := runtimeServiceName(p.Name)
	rec := runtimeRecord{
		Name:       p.Name,
		Runtime:    p.Runtime,
		Port:       p.Port,
		StartCmd:   strings.Join(tokens, " "),
		SystemUser: u,
		AppDir:     appDir,
		Unit:       unitName,
	}

	unitFile := e.path(runtimeUnitPath(p.Name))
	if err := os.MkdirAll(filepath.Dir(unitFile), 0o755); err != nil {
		return nil, err
	}
	if err := writeAtomic(unitFile, runtimeUnitContent(rec, tokens), 0o644); err != nil {
		return nil, err
	}
	if err := e.writeRuntimeRecord(rec); err != nil {
		return nil, err
	}
	if out, err := e.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return nil, fmt.Errorf("systemd could not reload: %s", lastLine(out, err))
	}
	if out, err := e.Run(ctx, "systemctl", "enable", "--now", unitName); err != nil {
		return nil, fmt.Errorf("could not enable or start %s: %s", unitName, lastLine(out, err))
	}

	return map[string]any{
		"name":     rec.Name,
		"runtime":  rec.Runtime,
		"port":     rec.Port,
		"host":     "127.0.0.1",
		"unit":     rec.Unit,
		"user":     rec.SystemUser,
		"app_dir":  rec.AppDir,
		"env_file": filepath.Join(rec.AppDir, ".env"),
	}, nil
}

func (e *AppEnv) runtimeNamePayload(op *ops.Operation) (string, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return "", err
	}
	if !validRuntimeName(p.Name) {
		return "", errors.New("unknown runtime app")
	}
	return p.Name, nil
}

func (e *AppEnv) requireRuntimeApp(name string) (string, error) {
	unitName := runtimeServiceName(name)
	_, recErr := e.readRuntimeRecord(name)
	_, unitErr := os.Stat(e.path(runtimeUnitPath(name)))
	if recErr != nil && unitErr != nil {
		return "", errors.New("unknown runtime app")
	}
	return unitName, nil
}

func (e *AppEnv) runtimeControl(ctx context.Context, op *ops.Operation, action string) (any, error) {
	name, err := e.runtimeNamePayload(op)
	if err != nil {
		return nil, err
	}
	unitName, err := e.requireRuntimeApp(name)
	if err != nil {
		return nil, err
	}
	if out, err := e.Run(ctx, "systemctl", action, unitName); err != nil {
		return nil, fmt.Errorf("could not %s %s: %s", action, unitName, lastLine(out, err))
	}
	activeOut, _ := e.Run(ctx, "systemctl", "is-active", unitName)
	return map[string]any{
		"name":   name,
		"unit":   unitName,
		"action": action,
		"active": strings.TrimSpace(activeOut) == "active",
	}, nil
}

func (e *AppEnv) runtimeStart(ctx context.Context, op *ops.Operation) (any, error) {
	return e.runtimeControl(ctx, op, "start")
}

func (e *AppEnv) runtimeStop(ctx context.Context, op *ops.Operation) (any, error) {
	return e.runtimeControl(ctx, op, "stop")
}

func (e *AppEnv) runtimeRestart(ctx context.Context, op *ops.Operation) (any, error) {
	return e.runtimeControl(ctx, op, "restart")
}

func (e *AppEnv) runtimeDelete(ctx context.Context, op *ops.Operation) (any, error) {
	name, err := e.runtimeNamePayload(op)
	if err != nil {
		return nil, err
	}
	unitName := runtimeServiceName(name)
	_, _ = e.Run(ctx, "systemctl", "disable", "--now", unitName)
	if err := os.Remove(e.path(runtimeUnitPath(name))); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	_, _ = e.Run(ctx, "systemctl", "daemon-reload")
	if err := os.Remove(e.runtimeRecordPath(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return map[string]any{
		"name":    name,
		"unit":    unitName,
		"deleted": true,
	}, nil
}

func (e *AppEnv) runtimeStatus(ctx context.Context, op *ops.Operation) (any, error) {
	name, err := e.runtimeNamePayload(op)
	if err != nil {
		return nil, err
	}
	unitName, err := e.requireRuntimeApp(name)
	if err != nil {
		return nil, err
	}
	out, err := e.Run(ctx, "systemctl", "show", unitName,
		"--property=ActiveState,SubState,MainPID,ExecMainStartTimestamp", "--no-pager")
	if err != nil {
		return nil, fmt.Errorf("could not read status for %s: %s", unitName, lastLine(out, err))
	}
	props := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			props[k] = v
		}
	}
	pid, _ := strconv.Atoi(props["MainPID"])
	res := map[string]any{
		"name":         name,
		"unit":         unitName,
		"active_state": props["ActiveState"],
		"sub_state":    props["SubState"],
		"main_pid":     pid,
		"running":      props["ActiveState"] == "active",
	}
	if ts := props["ExecMainStartTimestamp"]; ts != "" {
		res["started_at"] = ts
	}
	if rec, err := e.readRuntimeRecord(name); err == nil {
		res["runtime"] = rec.Runtime
		res["port"] = rec.Port
		res["host"] = "127.0.0.1"
	}
	return res, nil
}

func (e *AppEnv) runtimeLogs(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name  string `json:"name"`
		Lines int    `json:"lines,omitempty"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !validRuntimeName(p.Name) {
		return nil, errors.New("unknown runtime app")
	}
	linesReq := p.Lines
	if linesReq == 0 {
		linesReq = runtimeDefaultLogLines
	}
	if linesReq < 1 || linesReq > runtimeMaxLogLines {
		return nil, fmt.Errorf("lines must be between 1 and %d", runtimeMaxLogLines)
	}
	unitName, err := e.requireRuntimeApp(p.Name)
	if err != nil {
		return nil, err
	}

	run := e.RunLarge
	if run == nil {
		run = e.Run
	}
	out, err := run(ctx, "journalctl", "-u", unitName, "-n", strconv.Itoa(linesReq), "--no-pager")
	if err != nil {
		return nil, fmt.Errorf("could not read logs for %s: %s", unitName, scrubSecret(scrubSecrets(lastLine(out, err))))
	}

	lines, truncated := scrubAndCapJournalLines(out, linesReq)
	return map[string]any{
		"name":      p.Name,
		"unit":      unitName,
		"lines":     lines,
		"truncated": truncated,
	}, nil
}

func scrubAndCapJournalLines(raw string, maxLines int) ([]string, bool) {
	trimmed := strings.TrimRight(raw, "\n")
	if trimmed == "" {
		return []string{}, false
	}
	parts := strings.Split(trimmed, "\n")
	truncated := false
	if len(parts) > maxLines {
		parts = parts[len(parts)-maxLines:]
		truncated = true
	}
	lines := make([]string, 0, len(parts))
	used := 0
	for i := len(parts) - 1; i >= 0; i-- {
		l := scrubSecret(scrubSecrets(parts[i]))
		if len(l) > logMaxLineLen {
			l = strings.ToValidUTF8(l[:logMaxLineLen], "")
		}
		j, _ := json.Marshal(l)
		if len(lines) == logMaxLines || used+len(j)+1 > logMaxResultBytes {
			truncated = true
			break
		}
		used += len(j) + 1
		lines = append(lines, l)
	}
	for i, j := 0, len(lines)-1; i < j; i, j = i+1, j-1 {
		lines[i], lines[j] = lines[j], lines[i]
	}
	return lines, truncated
}
