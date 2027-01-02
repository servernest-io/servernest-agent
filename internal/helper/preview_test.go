// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"servernest.io/agent/internal/ops"
)

func TestLimitToPreviewRefusesAllButSafeActions(t *testing.T) {
	ran := 0
	run := func(context.Context, *ops.Operation) (any, error) { ran++; return "done", nil }
	h := map[string]ops.Handler{"system.reboot": run, "app.varnish.disable": run, "app.varnish.enable": run}
	LimitToPreview(h)
	if _, err := h["system.reboot"](context.Background(), nil); err != nil || ran != 1 {
		t.Fatalf("reboot should run: err=%v ran=%d", err, ran)
	}
	for _, name := range []string{"app.varnish.disable", "app.varnish.enable"} {
		if _, err := h[name](context.Background(), nil); !errors.Is(err, ErrPreview) {
			t.Fatalf("%s: got %v", name, err)
		}
	}
	if ran != 1 {
		t.Fatalf("a refused action ran: %d", ran)
	}
}

func TestHasAPT(t *testing.T) {
	root := t.TempDir()
	if HasAPT(root) {
		t.Fatal("empty root has no apt")
	}
	if err := os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "usr/bin/apt-get"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if !HasAPT(root) {
		t.Fatal("apt-get should be found")
	}
}

func TestHasDNF(t *testing.T) {
	root := t.TempDir()
	if HasDNF(root) {
		t.Fatal("no dnf yet")
	}
	if err := os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "usr/bin/dnf"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if !HasDNF(root) {
		t.Fatal("dnf should be found")
	}
}

// The security overview is read-only and only combines checks that already run on every system.
// It was missing from both lists, so the overview page never refreshed on dnf and openSUSE servers (#77).
func TestSecurityOverviewRunsOnEverySystem(t *testing.T) {
	parts := []string{"firewall.status", "fail2ban.status", "autoupdates.status", "ssh.status", "clamav.status"}
	for name, list := range map[string]map[string]bool{"dnf": previewActions, "openSUSE": suseActions} {
		for _, p := range parts {
			if !list[p] {
				t.Fatalf("%s: %s should be allowed", name, p)
			}
		}
		if !list["security.status"] {
			t.Fatalf("%s: security.status should be allowed", name)
		}
	}
	ran := 0
	run := func(context.Context, *ops.Operation) (any, error) { ran++; return "ok", nil }
	for _, limit := range []func(map[string]ops.Handler){LimitToPreview, LimitToSUSE} {
		h := map[string]ops.Handler{"security.status": run}
		limit(h)
		if _, err := h["security.status"](context.Background(), nil); err != nil {
			t.Fatalf("security.status refused: %v", err)
		}
	}
	if ran != 2 {
		t.Fatalf("ran %d times, want 2", ran)
	}
}
