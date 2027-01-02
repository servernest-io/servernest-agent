// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"servernest.io/agent/internal/ops"
)

func imunifyOp(typ, payload string) *ops.Operation {
	return &ops.Operation{ID: "op_imunify_1", Type: typ, Payload: json.RawMessage(payload)}
}

func setupImunifyFake(t *testing.T, binPath string) (*fakeSys, *AppEnv, *[][]string) {
	t.Helper()
	f, env := newFakeSys(t, false, false)
	if binPath != "" {
		full := filepath.Join(f.root, binPath)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var calls [][]string
	env.Run = func(_ context.Context, name string, args ...string) (string, error) {
		calls = append(calls, append([]string{name}, args...))
		return "", nil
	}
	return f, env, &calls
}

func TestImunifyStatusNotInstalled(t *testing.T) {
	_, env, calls := setupImunifyFake(t, "")
	res, err := ImunifyActions(env)["imunify.status"](context.Background(), imunifyOp("imunify.status", `{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got := res.(imunifyStatusResult)
	if got.Installed || got.Edition != "none" || got.ServiceActive || got.Licensed {
		t.Fatalf("unexpected result when not installed: %+v", got)
	}
	if len(*calls) != 0 {
		t.Fatalf("expected no commands when not installed, got %v", *calls)
	}
}

func TestImunifyStatus360AndTruncation(t *testing.T) {
	_, env, calls := setupImunifyFake(t, imunify360Bin)
	var items []string
	for i := 0; i < imunifyMaxMalicious+5; i++ {
		items = append(items, fmt.Sprintf(`{"file":"/srv/apps/shop/file-%d\n.php","malicious_type":"SMW-SA-%d","status":"infected","scan_id":"sc-1"}`, i, i))
	}
	malJSON := `{"items":[` + strings.Join(items, ",") + `]}`

	env.Run = func(_ context.Context, name string, args ...string) (string, error) {
		*calls = append(*calls, append([]string{name}, args...))
		cmd := strings.Join(args, " ")
		switch {
		case name == "systemctl" && cmd == "is-active imunify360":
			return "active\n", nil
		case name == imunify360Bin && cmd == "rstatus --json":
			return `{"items":{"status":true,"license_type":"imunify360","expiration":1798761600}}`, nil
		case name == imunify360Bin && cmd == "malware scan list --json":
			return `{"items":[{"scan_id":"sc-1","status":"completed","path":"/srv/apps/shop","started":1700000000,"completed":1700000120,"total_files":1234,"total_malicious":55}]}`, nil
		case name == imunify360Bin && cmd == "malware malicious list --json":
			return malJSON, nil
		default:
			return "", fmt.Errorf("unexpected command: %s %s", name, cmd)
		}
	}

	res, err := ImunifyActions(env)["imunify.status"](context.Background(), imunifyOp("imunify.status", `{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got := res.(imunifyStatusResult)
	if !got.Installed || got.Edition != "imunify360" || got.Binary != "imunify360-agent" {
		t.Fatalf("unexpected detection: %+v", got)
	}
	if !got.ServiceActive || got.ServiceStatus != "active" || !got.Licensed || got.LicenseExpires == "" {
		t.Fatalf("unexpected service/license: %+v", got)
	}
	if got.LastScan == nil || got.LastScan.ScanID != "sc-1" || got.LastScan.TotalFiles != 1234 || got.LastScan.MaliciousCount != 55 || got.LastScan.Running {
		t.Fatalf("unexpected last scan: %+v", got.LastScan)
	}
	if got.MaliciousTotal != imunifyMaxMalicious+5 || len(got.MaliciousFiles) != imunifyMaxMalicious || !got.Truncated {
		t.Fatalf("expected bounded 50 malicious files with truncated=true, got total=%d len=%d truncated=%v",
			got.MaliciousTotal, len(got.MaliciousFiles), got.Truncated)
	}
	if strings.Contains(got.MaliciousFiles[0].Path, "\n") {
		t.Fatalf("expected control chars escaped in path: %q", got.MaliciousFiles[0].Path)
	}
}

func TestImunifyStatusAVAndPartialFailures(t *testing.T) {
	_, env, _ := setupImunifyFake(t, imunifyAVBin)
	env.Run = func(_ context.Context, name string, args ...string) (string, error) {
		cmd := strings.Join(args, " ")
		switch {
		case name == "systemctl" && cmd == "is-active imunify-antivirus":
			return "inactive\n", errors.New("exit 3")
		case name == imunifyAVBin && cmd == "rstatus --json":
			return `{"status":"ok","license_type":"imunifyav+"}`, nil
		case name == imunifyAVBin && cmd == "malware scan list --json":
			return "not-json", nil
		case name == imunifyAVBin && cmd == "malware malicious list --json":
			return "", errors.New("daemon unavailable")
		default:
			return "", fmt.Errorf("unexpected command: %s %s", name, cmd)
		}
	}

	res, err := ImunifyActions(env)["imunify.status"](context.Background(), imunifyOp("imunify.status", `{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got := res.(imunifyStatusResult)
	if !got.Installed || got.Edition != "imunifyav+" || got.Binary != "imunify-antivirus" {
		t.Fatalf("unexpected AV detection: %+v", got)
	}
	if got.ServiceActive || got.ServiceStatus != "inactive" || !got.Licensed {
		t.Fatalf("unexpected service/license: %+v", got)
	}
	if len(got.Warnings) != 2 {
		t.Fatalf("expected 2 warnings for partial failures, got %v", got.Warnings)
	}
}

func TestImunifyStatusRejectsNonEmptyPayload(t *testing.T) {
	_, env, calls := setupImunifyFake(t, imunify360Bin)
	for _, p := range []string{`null`, `[]`, `{"extra":1}`} {
		if _, err := ImunifyActions(env)["imunify.status"](context.Background(), imunifyOp("imunify.status", p)); err == nil {
			t.Fatalf("expected error for payload %s", p)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("expected no commands on invalid payload, got %v", *calls)
	}
}

func TestImunifyScanSuccess(t *testing.T) {
	f, env, calls := setupImunifyFake(t, imunify360Bin)
	for _, dir := range []string{"/srv/apps/shop/public", "/var/www/html"} {
		if err := os.MkdirAll(filepath.Join(f.root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env.Run = func(_ context.Context, name string, args ...string) (string, error) {
		*calls = append(*calls, append([]string{name}, args...))
		return `{"items":{"scan_id":"sc-99","status":"queued"}}`, nil
	}

	for _, target := range []string{"/srv/apps/shop", "/srv/apps/shop/public", "/var/www", "/var/www/html"} {
		res, err := ImunifyActions(env)["imunify.scan"](context.Background(), imunifyOp("imunify.scan", fmt.Sprintf(`{"path":%q}`, target)))
		if err != nil {
			t.Fatalf("scan %s failed: %v", target, err)
		}
		m := res.(map[string]any)
		if m["started"] != true || m["path"] != target || m["scan_id"] != "sc-99" || m["status"] != "queued" {
			t.Fatalf("unexpected scan response for %s: %+v", target, m)
		}
	}
	if len(*calls) != 4 {
		t.Fatalf("expected 4 CLI calls, got %d", len(*calls))
	}
	want := []string{imunify360Bin, "malware", "on-demand", "start", "--path", "/srv/apps/shop", "--json"}
	if strings.Join((*calls)[0], " ") != strings.Join(want, " ") {
		t.Fatalf("unexpected CLI args: got %v want %v", (*calls)[0], want)
	}
}

func TestImunifyScanValidationAndSafety(t *testing.T) {
	f, env, calls := setupImunifyFake(t, imunify360Bin)
	if err := os.MkdirAll(filepath.Join(f.root, "/srv/apps/shop"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(f.root, "/etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(f.root, "/etc"), filepath.Join(f.root, "/srv/apps/escape")); err != nil {
		t.Fatal(err)
	}

	badPayloads := []string{
		`{}`,
		`{"path":123}`,
		`{"path":"/srv/apps/shop","extra":1}`,
		`{"path":""}`,
		`{"path":"/etc"}`,
		`{"path":"/srv/apps"}`,
		`{"path":"/srv/apps/"}`,
		`{"path":"/srv/apps/shop/"}`,
		`{"path":"/srv/apps/.."}`,
		`{"path":"/srv/apps/shop/../etc"}`,
		`{"path":"/var/www/../etc"}`,
		`{"path":"/srv/apps/A"}`,
		`{"path":"/srv/apps/shop;id"}`,
		`{"path":"/srv/apps/shop/bad dir"}`,
		`{"path":"/srv/apps/missing"}`,
		`{"path":"/srv/apps/escape"}`,
	}
	for _, p := range badPayloads {
		if _, err := ImunifyActions(env)["imunify.scan"](context.Background(), imunifyOp("imunify.scan", p)); err == nil {
			t.Errorf("expected error for payload %s", p)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("expected zero CLI calls on rejected scan inputs, got %v", *calls)
	}
}

func TestImunifyScanNotInstalled(t *testing.T) {
	f, env, calls := setupImunifyFake(t, "")
	if err := os.MkdirAll(filepath.Join(f.root, "/var/www"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ImunifyActions(env)["imunify.scan"](context.Background(), imunifyOp("imunify.scan", `{"path":"/var/www"}`)); err == nil {
		t.Fatal("expected error when Imunify is not installed")
	}
	if len(*calls) != 0 {
		t.Fatalf("expected no CLI calls when not installed, got %v", *calls)
	}
}

func TestImunifyPreviewActionsRegistered(t *testing.T) {
	for _, typ := range []string{"imunify.status", "imunify.scan"} {
		if !previewActions[typ] {
			t.Errorf("%s must be enabled in previewActions for RHEL/Rocky/AlmaLinux", typ)
		}
	}
}
