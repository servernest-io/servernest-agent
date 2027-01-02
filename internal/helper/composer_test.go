// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// composerSys is a PHP system with an app "shop", the PHP 8.4 CLI and a fake systemctl show.
func composerSys(t *testing.T) (*fakeSys, *AppEnv, *string) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	_ = os.MkdirAll(filepath.Join(f.root, "/usr/bin"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, "/usr/bin/php8.4"), nil, 0o755)
	show := ""
	inner := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) > 0 && args[0] == "show" {
			f.calls = append(f.calls, name+" "+strings.Join(args, " "))
			return show, nil
		}
		if name == "apt-get" && len(args) > 0 && args[0] == "install" {
			_ = os.WriteFile(filepath.Join(f.root, composerBin), nil, 0o755)
		}
		if name == "journalctl" {
			f.calls = append(f.calls, name+" "+strings.Join(args, " "))
			return "Installing dependencies from lock file\nGenerating optimized autoload files\n", nil
		}
		return inner(ctx, name, args...)
	}
	return f, env, &show
}

func shopFile(t *testing.T, f *fakeSys, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.root, appsDir, "shop", name), []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
}

func TestComposerRunIsSandboxedAndFixed(t *testing.T) {
	f, env, _ := composerSys(t)
	h := ComposerActions(env)
	if _, err := h["app.composer.run"](context.Background(), phpOp("app.composer.run", `{"name":"shop","action":"install"}`)); err == nil || !strings.Contains(err.Error(), "composer.json") {
		t.Fatalf("missing composer.json not refused: %v", err)
	}
	shopFile(t, f, "composer.json", `{}`)
	out, err := h["app.composer.run"](context.Background(), phpOp("app.composer.run", `{"name":"shop","action":"install"}`))
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["php_version"] != "8.4" {
		t.Fatalf("out %v", out)
	}
	calls := strings.Join(f.calls, "\n")
	if !strings.Contains(calls, "apt-get install -y --no-install-recommends composer") {
		t.Fatal("composer not installed from OS packages")
	}
	var run string
	for _, c := range f.calls {
		if strings.HasPrefix(c, "systemd-run ") {
			run = c
		}
	}
	for _, want := range []string{"--unit=servernest-app-shop-composer ", "-p User=app-shop", "-p ProtectSystem=strict", "-p ReadWritePaths=/srv/apps/shop",
		"-p NoNewPrivileges=yes", "-p RemainAfterExit=yes", "-E HOME=/srv/apps/shop", "/usr/bin/timeout --kill-after=30 1200 /usr/bin/php8.4 /usr/bin/composer install --no-dev --optimize-autoloader --no-interaction --no-progress --no-ansi"} {
		if !strings.Contains(run, want) {
			t.Fatalf("systemd-run misses %q:\n%s", want, run)
		}
	}
	if strings.Contains(run, "/bin/sh") {
		t.Fatal("no shell may be used")
	}
}

func TestComposerRunRefuses(t *testing.T) {
	f, env, show := composerSys(t)
	shopFile(t, f, "composer.json", `{}`)
	h := ComposerActions(env)
	for _, p := range []string{`{"name":"shop","action":"require"}`, `{"name":"shop","action":"install; rm -rf /"}`, `{"name":"shop","action":"install","args":"--dev"}`,
		`{"name":"../etc","action":"install"}`, `{"name":"nope","action":"install"}`} {
		if _, err := h["app.composer.run"](context.Background(), phpOp("app.composer.run", p)); err == nil {
			t.Errorf("%s accepted", p)
		}
	}
	*show = "ActiveState=active\nSubState=running\n"
	if _, err := h["app.composer.run"](context.Background(), phpOp("app.composer.run", `{"name":"shop","action":"update"}`)); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("second run not refused: %v", err)
	}
	// A composer.json that is a link (for example to a root-only file) is refused.
	*show = ""
	_ = os.Remove(filepath.Join(f.root, appsDir, "shop", "composer.json"))
	_ = os.Symlink("/etc/shadow", filepath.Join(f.root, appsDir, "shop", "composer.json"))
	if _, err := h["app.composer.run"](context.Background(), phpOp("app.composer.run", `{"name":"shop","action":"install"}`)); err == nil {
		t.Fatal("symlinked composer.json accepted")
	}
}

func TestComposerStatus(t *testing.T) {
	f, env, show := composerSys(t)
	shopFile(t, f, "composer.json", `{}`)
	h := ComposerActions(env)
	out, err := h["app.composer.status"](context.Background(), phpOp("app.composer.status", `{"name":"shop"}`))
	if err != nil || out.(map[string]any)["state"] != "none" {
		t.Fatalf("no run yet: %v %v", out, err)
	}
	*show = "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=0123456789abcdef0123456789abcdef\nDescription=ServerNest composer update for app shop\n"
	out, err = h["app.composer.status"](context.Background(), phpOp("app.composer.status", `{"name":"shop"}`))
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if m["state"] != "succeeded" || m["action"] != "update" || len(m["log"].([]string)) != 2 || m["has_lock"] != false {
		t.Fatalf("status %v", m)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "journalctl _SYSTEMD_INVOCATION_ID=0123456789abcdef0123456789abcdef") {
		t.Fatal("log not limited to this run")
	}
	for show2, want := range map[string]string{
		"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainStatus=2\n":   "failed",
		"LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainStatus=124\n": "timed_out",
		"LoadState=loaded\nActiveState=active\nSubState=running\n":                                      "running",
	} {
		*show = show2
		out, _ = h["app.composer.status"](context.Background(), phpOp("app.composer.status", `{"name":"shop"}`))
		if got := out.(map[string]any)["state"]; got != want {
			t.Errorf("state %v, want %s", got, want)
		}
	}
}

func TestParseAudit(t *testing.T) {
	advs, ab, err := parseAudit([]byte(`{"advisories":{"symfony/http-kernel":[{"advisoryId":"PKSA-1","packageName":"symfony/http-kernel","affectedVersions":">=6.0,<6.4.2","title":"Bad thing","cve":"CVE-2026-1","link":"https://symfony.com/cve","severity":"high"}],
		"evil/pkg":[{"packageName":"evil/pkg","title":"x","link":"javascript:alert(1)"}]},"abandoned":{"old/pkg":"new/pkg","gone/pkg":null}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(advs) != 2 || advs[0].Package != "evil/pkg" || advs[0].Link != "" || advs[1].CVE != "CVE-2026-1" || advs[1].Severity != "high" {
		t.Fatalf("advisories %+v", advs)
	}
	if ab["old/pkg"] != "new/pkg" || ab["gone/pkg"] != "" {
		t.Fatalf("abandoned %v", ab)
	}
	advs, ab, err = parseAudit([]byte(`{"advisories":[],"abandoned":[]}`))
	if err != nil || len(advs) != 0 || len(ab) != 0 {
		t.Fatalf("empty: %v %v %v", advs, ab, err)
	}
	if _, _, err := parseAudit([]byte("PHP Warning: nope")); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestComposerAuditNeedsLock(t *testing.T) {
	f, env, _ := composerSys(t)
	shopFile(t, f, "composer.json", `{}`)
	if _, err := ComposerActions(env)["app.composer.audit"](context.Background(), phpOp("app.composer.audit", `{"name":"shop"}`)); err == nil || !strings.Contains(err.Error(), "composer.lock") {
		t.Fatalf("audit without lock: %v", err)
	}
}

func TestFinishedComposerRunDoesNotCountAsRunning(t *testing.T) {
	if composerRunning(map[string]string{"ActiveState": "active", "SubState": "exited"}) {
		t.Fatal("a finished run must not block a restore")
	}
	if !composerRunning(map[string]string{"ActiveState": "active", "SubState": "running"}) {
		t.Fatal("a working run must count")
	}
}
