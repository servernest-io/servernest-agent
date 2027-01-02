// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

// Command servernest-agent is the ServerNest Linux agent.
//
//	servernest-agent version
//	servernest-agent config validate [-config PATH]
//	servernest-agent diagnose [-config PATH] [-json]
//	servernest-agent identity init [-config PATH]
//	servernest-agent enroll [-config PATH] [-force] [-name NAME]   (install code on stdin)
//	servernest-agent run [-config PATH]
//	servernest-agent debug <on [duration]|off|status>
//	servernest-agent support-file [-config PATH] [-out PATH]
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"servernest.io/agent/internal/agent"
	"servernest.io/agent/internal/config"
	"servernest.io/agent/internal/debugmode"
	"servernest.io/agent/internal/diagnose"
	"servernest.io/agent/internal/enroll"
	"servernest.io/agent/internal/helper"
	"servernest.io/agent/internal/identity"
	"servernest.io/agent/internal/ops"
	"servernest.io/agent/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if helper.HasZypper("/") {
		helper.UseSUSELayout()
	} else if helper.HasDNF("/") { // also covers the timed undo commands
		helper.UseRHELLayout()
	}
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, version.String())
		return 0
	case "config":
		if len(args) < 2 || args[1] != "validate" {
			usage(stderr)
			return 2
		}
		return configValidate(args[2:], stdout, stderr)
	case "diagnose":
		return diag(args[1:], stdout, stderr)
	case "identity":
		if len(args) < 2 || args[1] != "init" {
			usage(stderr)
			return 2
		}
		return identityInit(args[2:], stdout, stderr)
	case "enroll":
		return enrollCmd(args[1:], os.Stdin, stdout, stderr)
	case "run":
		return serve(args[1:], stderr)
	case "helper":
		return helperCmd(args[1:], stderr)
	case helper.FirewallUndoArg:
		return firewallUndoCmd(args[1:], stderr)
	case helper.UpdateRunArg:
		return updateRunCmd(args[1:], stderr)
	case helper.SSHUndoArg:
		return sshUndoCmd(args[1:], stderr)
	case helper.RestoreArg:
		return restoreSettingsCmd(args[1:], stdout, stderr)
	case helper.ClamScanArg:
		return clamScanCmd(helper.ClamScanArg, args[1:], stderr)
	case helper.WebScanArg:
		return clamScanCmd(helper.WebScanArg, args[1:], stderr)
	case helper.WazuhRetentionArg:
		return wazuhRetentionCmd(args[1:], stderr)
	case helper.ZypperPatchArg:
		return zypperPatchCmd(args[1:], stdout, stderr)
	case helper.SSHAccountsArg:
		return sshAccountsCmd(stdout, stderr)
	case helper.SSHKeysArg:
		return sshKeysCmd(stdout, stderr)
	case "key":
		if len(args) < 2 || args[1] != "fingerprint" {
			usage(stderr)
			return 2
		}
		return keyFingerprintCmd(args[2:], stdout, stderr)
	case "debug":
		return debugCmd(args[1:], stdout, stderr)
	case "support-file":
		return supportFileCmd(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
}

// helperCmd runs the root helper (systemd unit servernest-helper).
func helperCmd(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("helper", flag.ContinueOnError)
	fs.SetOutput(stderr)
	socket := fs.String("socket", config.DefaultHelperSocket, "Unix socket path")
	keyFile := fs.String("key", "/etc/servernest/ops-signing.pub", "root-owned copy of the operation public key")
	idFile := fs.String("server-id-file", "/etc/servernest/server-id", "root-owned file with this server's ID")
	stateDir := fs.String("state-dir", "/var/lib/servernest-helper", "helper journal directory")
	agentUser := fs.String("agent-user", "servernest-agent", "the only user allowed to connect")
	cfgFile := fs.String("config", config.DefaultPath, "root-owned agent config; its transfer_url (or api_url) is the only place database dumps may go")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	helperLevel := new(slog.LevelVar)
	helperLevel.Set(slog.LevelInfo)
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: helperLevel})).With("service", "servernest-helper", "version", version.Version)
	if os.Geteuid() != 0 {
		log.Error("the helper must run as root")
		return 1
	}
	u, err := user.Lookup(*agentUser)
	if err != nil {
		log.Error("agent user not found", "error", err.Error())
		return 1
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	for _, f := range []string{*keyFile, *idFile} {
		if err := helper.CheckRootOwned(f); err != nil {
			log.Error("refusing to start", "error", err.Error())
			return 1
		}
	}
	key, err := ops.LoadPublicKeyFile(*keyFile)
	if err != nil {
		log.Error("operation key", "error", err.Error())
		return 1
	}
	idb, err := os.ReadFile(*idFile)
	if err != nil {
		log.Error("server id", "error", err.Error())
		return 1
	}
	if err := os.MkdirAll(*stateDir, 0o700); err != nil {
		log.Error("state dir", "error", err.Error())
		return 1
	}
	journal, err := ops.OpenJournal(*stateDir, time.Now)
	if err != nil {
		log.Error("journal", "error", err.Error())
		return 1
	}
	controlHost := helper.ControlHost(*cfgFile)
	if controlHost == "" {
		log.Warn("agent config unreadable: database dump transfers are turned off", "config", *cfgFile)
	}
	// What an interrupted database transfer left behind (servernest.io#265): dump files go, and
	// any safety copy of a database taken before an import is kept and reported.
	for _, note := range helper.TransferLeftovers(*stateDir) {
		log.Warn("database transfer leftover", "note", note)
	}
	handlers := helper.Actions(helper.SystemExec, "/usr/share/zoneinfo", time.Now)
	env := helperAppEnv(*stateDir, controlHost)
	for _, m := range []map[string]ops.Handler{helper.AppActions(env), helper.DatabaseActions(env), helper.ExternalDBActions(env), helper.SelfHostedActions(env), helper.DBSettingsActions(env), helper.SlowQueryActions(env), helper.DBDataActions(env), helper.DBTransferActions(env), helper.BackupActions(env), helper.PHPActions(env), helper.JobActions(env), helper.AppLogActions(env), helper.DBUpdateActions(env), helper.ComposerActions(env), helper.RedisActions(env), helper.CacheActions(env), helper.SSLActions(env), helper.CustomActions(env), helper.SFTPActions(env), helper.StackActions(env), helper.MigrateActions(env), helper.WordPressActions(env), helper.InstallerActions(env), helper.GitActions(env), helper.SafeUpdateActions(env), helper.StagingActions(env),
		helper.WazuhActions(env), helper.FirewallActions(env), helper.Fail2banActions(env), helper.AutoUpdateActions(env), helper.SSHHardeningActions(env), helper.ClamAVActions(env), helper.ImunifyActions(env), helper.SecurityActions(env), helper.ToolActions(env), helper.MailActions(env), helper.SecurityPatchActions(env), helper.FileAlertActions(env), helper.AgentUpdateActions(env), helper.HistoryActions(env), helper.RuntimeActions(env)} {
		for t, h := range m {
			handlers[t] = h
		}
	}
	// A firewall change still waiting for its check when the helper starts was never confirmed
	// (the helper or the server restarted meanwhile): put the previous rules back now.
	if err := env.FirewallUndo(context.Background(), "the helper restarted before the change was confirmed"); err != nil {
		log.Error("firewall undo at start-up", "error", err.Error())
	}
	if err := env.SSHUndo(context.Background(), "the helper restarted before the change was confirmed"); err != nil {
		log.Error("ssh undo at start-up", "error", err.Error())
	}
	// Servers set up by an older agent get the default site for unknown names now,
	// not only at their next app change (servernest.io#280).
	rctx, rcancel := context.WithTimeout(context.Background(), 2*time.Minute)
	warnings, err := env.RepairDefaultSite(rctx)
	rcancel()
	if err != nil {
		log.Error("default site at start-up", "error", err.Error())
	}
	for _, w := range warnings {
		log.Warn("default site at start-up", "warning", w)
	}
	// Apps with a wildcard written by an older agent get their exact names in a
	// file that loads before every wildcard (servernest.io#285).
	actx, acancel := context.WithTimeout(context.Background(), 2*time.Minute)
	if err := env.RepairApacheSplit(actx); err != nil {
		log.Error("apache order at start-up", "error", err.Error())
	}
	acancel()
	// Update rules written by an older agent get Ubuntu Pro's sources, and a server Forge or Ploi
	// manages now leaves PHP to them (servernest.io#568).
	if helper.HasAPT("/") {
		uctx, ucancel := context.WithTimeout(context.Background(), time.Minute)
		if err := env.RefreshAutoUpdateRules(uctx); err != nil {
			log.Error("update rules at start-up", "error", err.Error())
		}
		ucancel()
	}
	if !helper.HasAPT("/") {
		switch {
		case helper.HasDNF("/"):
			helper.LimitToPreview(handlers)
		case helper.HasZypper("/"):
			helper.LimitToSUSE(handlers)
		case helper.HasPacman("/"), helper.HasEmerge("/"):
			helper.LimitToRolling(handlers)
		default:
			helper.LimitToRolling(handlers)
		}
	}
	changes := &helper.ChangeWindows{}
	srv := &helper.Server{
		Socket: *socket, AgentUID: uid, AgentGID: gid, Handlers: handlers, Log: log, Confirm: env.ConfirmChange, Changes: changes,
		Verifier: &ops.Verifier{Key: key, ServerID: strings.TrimSpace(string(idb)), Journal: journal, Now: time.Now,
			Known: func(t string) bool { _, ok := handlers[t]; return ok }},
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go debugmode.WatchLevel(ctx, debugmode.DefaultPath, slog.LevelInfo, helperLevel, time.Minute, time.Now)
	// App usage for the dashboard (read-only), written next to the socket for the agent.
	stats := &helper.Stats{Env: env, Out: filepath.Join(filepath.Dir(*socket), filepath.Base(helper.StatsFile)), GID: gid, Log: log, Now: time.Now, Containers: helper.NewContainers()}
	go stats.Run(ctx)
	// "Check for new commits" for apps deployed from Git. It only reads; ServerNest starts the deploy.
	polls := &helper.GitPoller{Env: env, Out: filepath.Join(filepath.Dir(*socket), filepath.Base(helper.GitPollFile)), GID: gid, Log: log, Now: time.Now, Busy: srv.Busy}
	go polls.Run(ctx)
	// Website file alerts (#204): the signs of a hacked site, every few minutes. It only reads app files.
	files := &helper.FileWatcher{Env: env, Out: filepath.Join(filepath.Dir(*socket), filepath.Base(helper.FileAlertsFile)), GID: gid, Log: log, Now: time.Now, Changes: changes}
	go files.Run(ctx)
	// SSH key alerts (#220): keys that appeared or went away for root and login accounts. It only reads.
	sshKeys := &helper.SSHKeyWatcher{Env: env, Out: filepath.Join(filepath.Dir(*socket), filepath.Base(helper.SSHKeyChangesFile)), GID: gid, Log: log, Now: time.Now}
	go sshKeys.Run(ctx)
	// Disk health (#195): smartctl in a short, limited unit every 30 minutes. It only reads.
	disks := &helper.DiskHealth{Cmd: helper.SystemExecLarge, Out: filepath.Join(filepath.Dir(*socket), filepath.Base(helper.DiskHealthFile)), GID: gid, Log: log, Now: time.Now}
	go disks.Run(ctx)
	// A migration that lost contact must not leave its one-time login behind.
	go func() {
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			helper.SweepMigrations(ctx, env, time.Now())
			helper.SweepUndoPoints(env, time.Now())
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	if err := helper.HardenSiteConfigs(ctx, env); err != nil {
		log.Error("could not update site configs", "error", err.Error())
	}
	if err := helper.GracefulPHPReloads(ctx, env); err != nil {
		log.Error("could not set graceful PHP-FPM reloads", "error", err.Error())
	}
	go func() { // may restart Wazuh, so it doesn't hold up the socket
		if err := helper.WazuhWebStartup(ctx, env); err != nil {
			log.Error("could not update Wazuh website watching", "error", err.Error())
		}
	}()
	if err := srv.Serve(ctx); err != nil {
		log.Error("helper stopped", "error", err.Error())
		return 1
	}
	return 0
}

// firewallUndoCmd is run as root by a systemd timer when a firewall change was not confirmed in time.
// helperAppEnv is the helper's real environment. The outbound checks need Resolve and OwnAddrs
// (servernest.io#281, #520); TestHelperAppEnvWiring checks they are set.
func helperAppEnv(stateDir, controlHost string) *helper.AppEnv {
	return &helper.AppEnv{Run: helper.SystemExec, RunInput: helper.SystemExecInput, RunEnv: helper.SystemExecEnv, RunLarge: helper.SystemExecLarge, Stream: helper.SystemStream, Dial: (&net.Dialer{}).DialContext, StateDir: stateDir, ControlHost: controlHost, Lookup: helper.LookupUser, Probe: helper.HTTPProbe, Page: helper.HomePage, Health: helper.HealthPage, TLSProbe: helper.TLSProbe, Resolve: helper.LookupHost, OwnAddrs: helper.InterfaceAddrs}
}

func firewallUndoCmd(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet(helper.FirewallUndoArg, flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", "/var/lib/servernest-helper", "helper state directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "must run as root")
		return 1
	}
	env := &helper.AppEnv{Run: helper.SystemExec, RunLarge: helper.SystemExecLarge, StateDir: *stateDir}
	if err := env.FirewallUndo(context.Background(), "ServerNest could not reach its gateway after the change"); err != nil {
		fmt.Fprintln(stderr, "firewall undo:", err)
		return 1
	}
	return 0
}

// updateRunCmd is the agent update job (servernest.io#147), started by the helper with systemd-run
// so it runs outside the helper's own cgroup. It reads what to do from the helper's update.json.
func updateRunCmd(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet(helper.UpdateRunArg, flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", "/var/lib/servernest-helper", "helper state directory")
	socket := fs.String("socket", config.DefaultHelperSocket, "helper socket, to check it answers")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "must run as root")
		return 1
	}
	env := &helper.AppEnv{Run: helper.SystemExec, RunLarge: helper.SystemExecLarge, StateDir: *stateDir, PingHelper: helper.Ping}
	if err := env.UpdateRun(context.Background(), *socket); err != nil {
		fmt.Fprintln(stderr, "agent update:", err)
		return 1
	}
	return 0
}

// sshUndoCmd is run as root by a systemd timer when an SSH change was not confirmed in time.
func sshUndoCmd(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet(helper.SSHUndoArg, flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", "/var/lib/servernest-helper", "helper state directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "must run as root")
		return 1
	}
	env := &helper.AppEnv{Run: helper.SystemExec, RunLarge: helper.SystemExecLarge, StateDir: *stateDir}
	if err := env.SSHUndo(context.Background(), "ServerNest could not confirm the server and SSH still answer after the change"); err != nil {
		fmt.Fprintln(stderr, "ssh undo:", err)
		return 1
	}
	return 0
}

// restoreSettingsCmd puts back the update, SSH and firewall settings ServerNest changed. install.sh
// runs it as root when the agent is removed (servernest.io#570). Exit 1 means some part could not be
// put back; each problem is printed on its own line.
func restoreSettingsCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(helper.RestoreArg, flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", "/var/lib/servernest-helper", "helper state directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "must run as root")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	env := &helper.AppEnv{Run: helper.SystemExec, RunLarge: helper.SystemExecLarge, StateDir: *stateDir}
	problems := env.RestoreSettings(ctx)
	for _, p := range problems {
		fmt.Fprintln(stderr, p)
	}
	if len(problems) > 0 {
		return 1
	}
	fmt.Fprintln(stdout, "Update, SSH and firewall settings are back as they were before ServerNest.")
	return 0
}

// sshAccountsCmd prints one JSON line about login accounts. The helper runs it under systemd-run,
// because the helper's own ProtectHome hides home folders.
func sshAccountsCmd(stdout, stderr io.Writer) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "must run as root")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	env := &helper.AppEnv{Run: helper.SystemExec, RunLarge: helper.SystemExecLarge}
	scan, err := env.ScanSSHAccounts(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "scan:", err)
		return 1
	}
	return writeJSON(stdout, stderr, scan)
}

// sshKeysCmd is what the SSH key check unit runs: fingerprints, types and comments only.
func sshKeysCmd(stdout, stderr io.Writer) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "must run as root")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	env := &helper.AppEnv{Run: helper.SystemExec, RunLarge: helper.SystemExecLarge}
	scan, err := env.ScanSSHKeys(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "scan:", err)
		return 1
	}
	return writeJSON(stdout, stderr, scan)
}

// keyFingerprintCmd prints the short label of the helper's sealing key, the same one the
// dashboard shows on the server's Maintenance tab (servernest.io#275). Read-only, root only.
func keyFingerprintCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("key fingerprint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", "/var/lib/servernest-helper", "helper state directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "must run as root")
		return 1
	}
	return printKeyFingerprint(&helper.AppEnv{StateDir: *stateDir}, stdout, stderr)
}

func printKeyFingerprint(env *helper.AppEnv, stdout, stderr io.Writer) int {
	fp, err := env.BoxKeyFingerprint()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, fp)
	return 0
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	if err := json.NewEncoder(stdout).Encode(v); err != nil {
		fmt.Fprintln(stderr, "encode:", err)
		return 1
	}
	return 0
}

// clamScanCmd is what the scan unit runs: signatures, then the scan. Report only.
func clamScanCmd(name string, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", "/var/lib/servernest-helper", "helper state directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "must run as root")
		return 1
	}
	env := &helper.AppEnv{Run: helper.SystemExec, RunLarge: helper.SystemExecLarge, StateDir: *stateDir}
	run := env.ClamScanRun
	if name == helper.WebScanArg {
		run = env.WebScanRun
	}
	if err := run(context.Background()); err != nil {
		fmt.Fprintln(stderr, "scan:", err)
		return 1
	}
	return 0
}

// wazuhRetentionCmd is run by the daily timer on a Wazuh server (servernest.io#426).
func wazuhRetentionCmd(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet(helper.WazuhRetentionArg, flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", "/var/lib/servernest-helper", "helper state directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "must run as root")
		return 1
	}
	env := &helper.AppEnv{Run: helper.SystemExec, RunLarge: helper.SystemExecLarge, StateDir: *stateDir}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Minute)
	defer cancel()
	if err := env.WazuhRetentionRun(ctx); err != nil {
		fmt.Fprintln(stderr, "wazuh retention:", err)
		return 1
	}
	return 0
}

// zypperPatchCmd is the patch step of the openSUSE update service (servernest.io#484): like
// "zypper patch", but a held package only skips the patches that update it.
func zypperPatchCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(helper.ZypperPatchArg, flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", "/var/lib/servernest-helper", "helper state directory")
	kind := fs.String("kind", "security", "security or all")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "must run as root")
		return 1
	}
	env := &helper.AppEnv{Run: helper.SystemExec, RunLarge: helper.SystemExecLarge, StateDir: *stateDir}
	ctx, cancel := context.WithTimeout(context.Background(), 170*time.Minute)
	defer cancel()
	if err := env.ZypperPatchRun(ctx, *kind, stdout); err != nil {
		fmt.Fprintln(stderr, "zypper patch:", err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Usage: servernest-agent <command>

Commands:
  version                 Print version information
  config validate         Check the configuration file
  diagnose [-json]        Check this server's compatibility (read-only)
  identity init           Create this server's private key and a certificate request
  enroll                  Connect this server using an install code (read from stdin); -name NAME for fleet codes
  run                     Run the agent service (used by systemd)
  helper                  Run the root helper for approved changes (used by systemd, as root)
  key fingerprint         Show this server's sealing key label, to compare with the dashboard (as root)
  debug <on|off|status>   Turn temporary debug logging on/off (auto-disables, no restart needed)
  support-file [-out]     Create a scrubbed support archive to review before sending (as root)

Flags:
  -config PATH            Config file (default `+config.DefaultPath+`)
`)
}

func configFlag(fs *flag.FlagSet) *string {
	return fs.String("config", config.DefaultPath, "config file path")
}

func configValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("config validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := configFlag(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if _, err := config.Load(*path); err != nil {
		fmt.Fprintf(stderr, "config invalid:\n%v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "config OK: %s\n", *path)
	return 0
}

func diag(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diagnose", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := configFlag(fs)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg := config.Defaults()
	if c, err := config.Load(*path); err == nil {
		cfg = c
	}
	r := diagnose.Run(context.Background(), "", cfg.GatewayURL)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(r)
	} else {
		fmt.Fprintf(stdout, "%s %s (%s), kernel %s, host %s\n", r.OSID, r.OSVersion, r.Architecture, r.Kernel, r.Hostname)
		for _, c := range r.Checks {
			fmt.Fprintf(stdout, "  [%s] %s: %s\n", c.Status, c.Name, c.Detail)
		}
	}
	if !r.Supported {
		return 1
	}
	return 0
}

func serve(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := configFlag(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintf(stderr, "config invalid:\n%v\n", err)
		return 1
	}
	var baseLevel slog.Level
	_ = baseLevel.UnmarshalText([]byte(cfg.LogLevel))
	lv := new(slog.LevelVar)
	lv.Set(baseLevel)
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lv}))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go debugmode.WatchLevel(ctx, debugmode.DefaultPath, baseLevel, lv, time.Minute, time.Now)
	if err := agent.New(cfg, log).Run(ctx); err != nil {
		log.Error("agent failed", "error", err)
		return 1
	}
	return 0
}

// identityInit creates the private key (kept on this server) and a CSR to sign.
func identityInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("identity init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := configFlag(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintf(stderr, "config invalid:\n%v\n", err)
		return 1
	}
	csr, err := identity.Init(cfg.StateDir)
	if err != nil {
		fmt.Fprintln(stderr, "identity init failed:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Private key is in %s (it never leaves this server).\nCertificate request: %s\n", cfg.StateDir, csr)
	return 0
}

// enrollCmd reads the install code from stdin (never from arguments, so it
// does not appear in shell history or process listings).
func enrollCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := configFlag(fs)
	force := fs.Bool("force", false, "enroll again even if a certificate exists")
	name := fs.String("name", "", "server name to ask for (fleet install codes only; default: this machine's hostname)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *name != "" && !enroll.ValidName(*name) {
		fmt.Fprintln(stderr, "the server name can only have lowercase letters, numbers and dashes (for example web-1)")
		return 2
	}
	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintf(stderr, "config invalid:\n%v\n", err)
		return 1
	}
	token, err := enroll.ReadToken(stdin)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}
	res, err := enroll.RunWith(context.Background(), client, cfg.APIURL, cfg.StateDir, token, enroll.Options{Force: *force, Name: *name})
	if err != nil {
		fmt.Fprintln(stderr, "enrollment failed:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Enrolled as %s.\n", res.ServerID)
	if res.WaitingForApproval {
		// The installer looks for this line.
		fmt.Fprintln(stdout, "Waiting for approval.")
	}
	return 0
}

// debugCmd turns temporary debug logging on/off or prints its status (servernest.io#514).
func debugCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: servernest-agent debug <on [duration]|off|status>")
		return 2
	}
	switch args[0] {
	case "on":
		if os.Geteuid() != 0 {
			fmt.Fprintln(stderr, "must run as root")
			return 1
		}
		dur := debugmode.DefaultDuration
		if len(args) > 1 {
			parsed, err := time.ParseDuration(args[1])
			if err != nil {
				fmt.Fprintf(stderr, "invalid duration %q (example: 30m, 2h)\n", args[1])
				return 2
			}
			dur = parsed
		}
		until, err := debugmode.Enable(debugmode.DefaultPath, time.Now(), dur)
		if err != nil {
			fmt.Fprintln(stderr, "debug on failed:", err)
			return 1
		}
		fmt.Fprintf(stdout, "Debug logging enabled until %s (auto-disables; no restart needed).\n", until.Format(time.RFC3339))
		return 0
	case "off":
		if os.Geteuid() != 0 {
			fmt.Fprintln(stderr, "must run as root")
			return 1
		}
		if err := debugmode.Disable(debugmode.DefaultPath); err != nil {
			fmt.Fprintln(stderr, "debug off failed:", err)
			return 1
		}
		fmt.Fprintln(stdout, "Debug logging turned off.")
		return 0
	case "status":
		if until, ok := debugmode.Until(debugmode.DefaultPath, time.Now()); ok {
			fmt.Fprintf(stdout, "Debug logging is ON until %s.\n", until.Format(time.RFC3339))
		} else {
			fmt.Fprintln(stdout, "Debug logging is off.")
		}
		return 0
	default:
		fmt.Fprintln(stderr, "usage: servernest-agent debug <on [duration]|off|status>")
		return 2
	}
}

// supportFileCmd writes a scrubbed support archive the customer can review before sending (#514).
func supportFileCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("support-file", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := configFlag(fs)
	defaultOut := fmt.Sprintf("/root/servernest-support-%s.tar.gz", time.Now().UTC().Format("20060102-150405"))
	outPath := fs.String("out", defaultOut, "output tar.gz file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "must run as root")
		return 1
	}
	gw := ""
	if cfg, err := config.Load(*cfgPath); err == nil {
		gw = cfg.GatewayURL
	}
	sid := ""
	if b, err := os.ReadFile("/etc/servernest/server-id"); err == nil {
		sid = strings.TrimSpace(string(b))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := debugmode.WriteSupportBundle(ctx, debugmode.SupportOptions{
		OutPath:    *outPath,
		ConfigPath: *cfgPath,
		DebugPath:  debugmode.DefaultPath,
		ServerID:   sid,
		GatewayURL: gw,
		Now:        time.Now().UTC(),
		Run:        helper.SystemExecLarge,
	})
	if err != nil {
		fmt.Fprintln(stderr, "support-file failed:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Wrote %s (%s).\n", res.Path, strings.Join(res.Files, ", "))
	fmt.Fprintln(stdout, "Look at the contents before you send it (tar -tzf / tar -xOzf), and attach it to a support message in the ServerNest dashboard — never share it via a public link.")
	return 0
}
