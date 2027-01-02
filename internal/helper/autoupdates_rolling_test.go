// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"servernest.io/agent/internal/ops"
)

func TestHasPacmanAndEmerge(t *testing.T) {
	root := t.TempDir()
	if HasPacman(root) || HasEmerge(root) {
		t.Fatal("empty root should not have pacman or emerge")
	}
	mustWrite(t, filepath.Join(root, "usr/bin/pacman"), "")
	if !HasPacman(root) || HasEmerge(root) {
		t.Fatal("expected HasPacman only")
	}
	mustWrite(t, filepath.Join(root, "usr/bin/emerge"), "")
	if !HasEmerge(root) {
		t.Fatal("expected HasEmerge")
	}
}

func TestLimitToRolling(t *testing.T) {
	called := ""
	ok := func(name string) ops.Handler {
		return func(context.Context, *ops.Operation) (any, error) {
			called = name
			return map[string]any{"ok": true}, nil
		}
	}
	h := map[string]ops.Handler{
		"history.read":       ok("history.read"),
		"autoupdates.status": ok("autoupdates.status"),
		"app.create":         ok("app.create"),
		"db.create":          ok("db.create"),
	}
	LimitToRolling(h)
	if _, err := h["history.read"](context.Background(), nil); err != nil || called != "history.read" {
		t.Fatalf("history.read refused: err=%v called=%q", err, called)
	}
	if _, err := h["autoupdates.status"](context.Background(), nil); err != nil || called != "autoupdates.status" {
		t.Fatalf("autoupdates.status refused: err=%v called=%q", err, called)
	}
	for _, blocked := range []string{"app.create", "db.create"} {
		called = ""
		if _, err := h[blocked](context.Background(), nil); !errors.Is(err, ErrPreview) || called != "" {
			t.Fatalf("%s should return ErrPreview, got err=%v called=%q", blocked, err, called)
		}
	}
}

func TestParsePacmanUpdatesAndArchAudit(t *testing.T) {
	out := "linux 6.12.1.arch1-1 -> 6.12.4.arch1-1\nopenssl 3.4.0-1 -> 3.4.1-1\nignored junk line\n"
	got := parsePacmanUpdates(out)
	if len(got) != 2 || got[0].Name != "linux" || got[0].To != "6.12.4.arch1-1" || got[1].Name != "openssl" {
		t.Fatalf("parsePacmanUpdates = %+v", got)
	}
	audit := "openssl\nPackage curl is affected by CVE-2026-99999\nopenssl\n"
	sec := parseArchAudit(audit)
	if !reflect.DeepEqual(sec, []string{"openssl", "curl"}) {
		t.Fatalf("parseArchAudit = %v", sec)
	}
}

func TestParseEmergePretendAndGlsaCheck(t *testing.T) {
	out := "[ebuild     U  ] dev-libs/openssl-3.4.1 [3.4.0] USE=\"asm\"\n[binary     U  ] net-misc/curl-8.11.0 [8.10.1]\nTotal: 2 packages (2 upgrades)\n"
	got := parseEmergePretend(out)
	if !reflect.DeepEqual(got, []string{"dev-libs/openssl-3.4.1", "net-misc/curl-8.11.0"}) {
		t.Fatalf("parseEmergePretend = %v", got)
	}
	glsa := "202612-01 [N] OpenSSL: remote crash ( dev-libs/openssl )\n202611-04 [U] Old applied\n202612-02 [N] Curl: leak\n"
	ids := parseGlsaCheck(glsa)
	if !reflect.DeepEqual(ids, []string{"202612-01", "202612-02"}) {
		t.Fatalf("parseGlsaCheck = %v", ids)
	}
}

func TestPacmanAutoStatusAndInstall(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "usr/bin/pacman"), "")
	mustWrite(t, filepath.Join(root, "usr/bin/checkupdates"), "")
	mustWrite(t, filepath.Join(root, "usr/bin/arch-audit"), "")
	if err := os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
	var calls []string
	e := &AppEnv{
		Root: root,
		Run: func(_ context.Context, name string, args ...string) (string, error) {
			cmd := name + " " + strings.Join(args, " ")
			calls = append(calls, cmd)
			switch name {
			case checkupdatesBin:
				return "openssl 3.4.0-1 -> 3.4.1-1\n", nil
			case archAuditBin:
				return "openssl\n", nil
			default:
				return "upgraded openssl", nil
			}
		},
	}
	st := e.pacmanAutoStatus(context.Background())
	if st["manager"] != "pacman" || st["pending_count"] != 1 || st["security_count"] != 1 {
		t.Fatalf("pacmanAutoStatus = %+v", st)
	}
	if _, err := e.pacmanAutoInstall(context.Background()); err != nil {
		t.Fatalf("pacmanAutoInstall: %v", err)
	}
	if !strings.Contains(strings.Join(calls, "\n"), "systemd-run --wait --collect --quiet -- /usr/bin/pacman -Syu --noconfirm") {
		t.Fatalf("expected systemd-run pacman -Syu call, got %v", calls)
	}
}

func TestEmergeAutoStatusAndOpenRCInstall(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "usr/bin/emerge"), "")
	mustWrite(t, filepath.Join(root, "usr/bin/glsa-check"), "")
	// No /run/systemd/system: simulates OpenRC Gentoo.
	var calls []string
	e := &AppEnv{
		Root: root,
		Run: func(_ context.Context, name string, args ...string) (string, error) {
			cmd := name + " " + strings.Join(args, " ")
			calls = append(calls, cmd)
			switch name {
			case emergeBin:
				if strings.Contains(cmd, "--pretend") {
					return "[ebuild     U  ] dev-libs/openssl-3.4.1 [3.4.0]\n", nil
				}
				return "completed emerge", nil
			case glsaCheckBin:
				return "202612-01 [N] OpenSSL\n", nil
			default:
				return "", nil
			}
		},
	}
	st := e.emergeAutoStatus(context.Background())
	if st["manager"] != "portage" || st["pending_count"] != 1 || st["security_count"] != 1 {
		t.Fatalf("emergeAutoStatus = %+v", st)
	}
	if _, err := e.emergeAutoInstall(context.Background()); err != nil {
		t.Fatalf("emergeAutoInstall: %v", err)
	}
	if strings.Contains(strings.Join(calls, "\n"), "systemd-run") {
		t.Fatalf("OpenRC Gentoo should not invoke systemd-run: %v", calls)
	}
	if !strings.Contains(strings.Join(calls, "\n"), "/usr/bin/emerge --update --deep --newuse") {
		t.Fatalf("expected direct emerge call, got %v", calls)
	}
}
