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

// toolSys is a fake system where installing a package creates its binary.
func toolSys(t *testing.T) (*[]string, *AppEnv) {
	t.Helper()
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755)
	var calls []string
	bin := map[string]string{"git": "git", "git-core": "git", "jq": "jq", "htop": "htop", "sqlite": "sqlite3", "sqlite3": "sqlite3", "zip": "zip"}
	run := func(_ context.Context, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		for _, a := range args {
			if b, ok := bin[a]; ok {
				_ = os.WriteFile(filepath.Join(root, "usr/bin", b), nil, 0o755)
			}
		}
		return "", nil
	}
	return &calls, &AppEnv{Run: run, Root: root, StateDir: filepath.Join(root, "state")}
}

func TestToolsStatusAndInstall(t *testing.T) {
	calls, env := toolSys(t)
	h := ToolActions(env)
	_ = os.WriteFile(filepath.Join(env.Root, "usr/bin/curl"), nil, 0o755)
	out, err := h["tools.status"](context.Background(), phpOp("tools.status", `{}`))
	if err != nil || strings.Join(out.(map[string]any)["installed"].([]string), ",") != "curl" {
		t.Fatalf("status %v %v", out, err)
	}
	out, err = h["tools.install"](context.Background(), phpOp("tools.install", `{"tools":["git","jq","git","curl"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(out.(map[string]any)["installed"].([]string), ","); got != "git,curl,jq" {
		t.Fatalf("installed %s", got)
	}
	if strings.Join(*calls, "\n") != "apt-get install -y --no-install-recommends git jq" {
		t.Fatalf("calls %v", *calls)
	}
}

func TestToolsInstallUsesSystemNames(t *testing.T) {
	calls, env := toolSys(t)
	rhelLayout = true
	t.Cleanup(func() { rhelLayout = false })
	if _, err := ToolActions(env)["tools.install"](context.Background(), phpOp("tools.install", `{"tools":["git","sqlite3","htop"]}`)); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(*calls, "\n")
	if !strings.Contains(all, "dnf install -y epel-release") || !strings.Contains(all, "dnf install -y --setopt=install_weak_deps=False git-core sqlite htop") {
		t.Fatalf("calls %v", *calls)
	}
}

func TestToolsInstallRefusesOthers(t *testing.T) {
	calls, env := toolSys(t)
	h := ToolActions(env)
	for _, p := range []string{`{"tools":[]}`, `{"tools":["nmap"]}`, `{"tools":["git; rm -rf /"]}`, `{"tools":["-o","git"]}`, `{"tools":["../git"]}`,
		`{"tools":["git"],"extra":1}`, `{"tools":"git"}`, `{"tools":["git","zip","unzip","curl","wget","rsync","htop","jq","sqlite3","smartmontools","git"]}`} {
		if _, err := h["tools.install"](context.Background(), phpOp("tools.install", p)); err == nil {
			t.Fatalf("accepted %s", p)
		}
	}
	if _, err := h["tools.status"](context.Background(), phpOp("tools.status", `{"x":1}`)); err == nil {
		t.Fatal("status took options")
	}
	if len(*calls) != 0 {
		t.Fatalf("ran %v", *calls)
	}
}

func TestToolsInstallReportsMissingBinary(t *testing.T) {
	_, env := toolSys(t)
	if _, err := ToolActions(env)["tools.install"](context.Background(), phpOp("tools.install", `{"tools":["wget"]}`)); err == nil || !strings.Contains(err.Error(), "wget was not found") {
		t.Fatalf("err = %v", err)
	}
}
