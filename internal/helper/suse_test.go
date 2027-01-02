// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"servernest.io/agent/internal/ops"
)

func TestSusePackageName(t *testing.T) {
	for in, want := range map[string]string{
		"php8.4-fpm":     "php8-fpm",
		"php-fpm":        "php8-fpm",
		"php-xml":        "php8-dom php8-xmlreader php8-xmlwriter",
		"php8.4-mysql":   "php8-mysql",
		"php8.4-xml":     "php8-dom php8-xmlreader php8-xmlwriter",
		"composer":       "php-composer2",
		"mariadb-server": "mariadb mariadb-client",
		"nginx":          "nginx",
	} {
		if got := susePackageName(in); got != want {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
	if !strings.Contains(susePackageName("php8.4-cli"), "php8-tokenizer") {
		t.Error("php-cli must bring the extensions Debian bundles with it")
	}
}

func TestZypperInstallNeverTrustsNewKeys(t *testing.T) {
	var got []string
	run := func(_ context.Context, name string, args ...string) (string, error) {
		got = append([]string{name}, args...)
		return "", nil
	}
	if err := zypperInstall(context.Background(), run, "php8.4-xml", "nginx"); err != nil {
		t.Fatal(err)
	}
	if got[0] != "systemd-run" || !slices.Contains(got, "--no-recommends") || !slices.Contains(got, "php8-dom") || !slices.Contains(got, "nginx") {
		t.Fatalf("wrong command: %v", got)
	}
	if slices.ContainsFunc(got, func(a string) bool {
		return strings.Contains(a, "gpg-auto-import") || strings.Contains(a, "no-gpg-checks")
	}) {
		t.Fatalf("must not weaken signature checks: %v", got)
	}
}

func TestHasZypper(t *testing.T) {
	root := t.TempDir()
	if HasZypper(root) {
		t.Fatal("no zypper yet")
	}
	_ = os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "usr/bin/zypper"), nil, 0o755)
	if !HasZypper(root) {
		t.Fatal("zypper should be found")
	}
}

func TestSUSEActionsOnlyTested(t *testing.T) {
	for _, a := range []string{"app.create", "db.create", "app.sftp.key.add", "app.git.deploy", "backup.run", "backup.restore"} {
		if !suseActions[a] {
			t.Errorf("%s should be allowed", a)
		}
	}
	for _, a := range []string{"wazuh.server.install"} {
		if suseActions[a] {
			t.Errorf("%s is not built for openSUSE yet", a)
		}
	}
}

func TestLimitToSUSERefusesOthers(t *testing.T) {
	ran := false
	ok := func(context.Context, *ops.Operation) (any, error) { ran = true; return "ok", nil }
	h := map[string]ops.Handler{"app.create": ok, "wazuh.server.install": ok}
	LimitToSUSE(h)
	if _, err := h["wazuh.server.install"](context.Background(), nil); !errors.Is(err, ErrPreview) || ran {
		t.Fatalf("wazuh must be refused: err=%v ran=%v", err, ran)
	}
	if _, err := h["app.create"](context.Background(), nil); err != nil || !ran {
		t.Fatalf("app.create should run: %v", err)
	}
}

func TestSUSEGetsItsOwnRenewalTimer(t *testing.T) {
	suseLayout = true
	t.Cleanup(func() { suseLayout = false })
	if certbotTimer() != suseRenewTimer {
		t.Fatalf("got %s", certbotTimer())
	}
	if !strings.Contains(suseRenewTimerUnit, "Persistent=true") || !strings.Contains(suseRenewUnit, "certbot renew") {
		t.Fatal("renewal units are wrong")
	}
	if got := susePackageName("certbot"); got != "python313-certbot" {
		t.Fatalf("certbot package: %s", got)
	}
	if got := strings.Fields(susePackageName("clamav-freshclam")); len(got) != 0 {
		t.Fatalf("clamav-freshclam should add nothing: %v", got)
	}
}
