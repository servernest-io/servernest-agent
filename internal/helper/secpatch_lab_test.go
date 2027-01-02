// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build labpatch

package helper

// Lab-only test of security.patch against the real package tools. It changes the
// machine it runs on, so it only builds with -tags labpatch and only runs with
// SN_LAB_PATCH=1. Use a throwaway container, never a customer server:
//
//	go test -c -tags labpatch -o patchtry ./internal/helper
//	SN_LAB_PATCH=1 SN_PATCH='{"software":"nginx",...}' ./patchtry -test.run TestLabPatch -test.v
//
// SN_PATCH_BREAK=nginx.service makes that unit look stopped after the upgrade, to test the undo.
//
// PHP security (servernest.io#286): php.security.status, then php.security.update for
// SN_PHP_BRANCH (if set), then the status again:
//
//	SN_LAB_PATCH=1 SN_PHP_BRANCH=8.3 ./patchtry -test.run TestLabPHPSecurity -test.v
//
// Other websites (servernest.io#567): finds the sites the real Nginx / Apache answer for, loads them
// through the real web server, runs SN_SITES_BREAK (an argument list, split on spaces) and expects the
// sites in SN_SITES_WANT to count as broken, then SN_SITES_FIX and expects them working again:
//
//	SN_LAB_PATCH=1 SN_SITES_WANT=blog.example.org SN_SITES_BREAK='mv /var/www/blog /var/www/blog.off' \
//	  SN_SITES_FIX='mv /var/www/blog.off /var/www/blog' ./patchtry -test.run TestLabOtherSites -test.v

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLabPatch(t *testing.T) {
	if os.Getenv("SN_LAB_PATCH") != "1" {
		t.Skip("lab only")
	}
	state := t.TempDir()
	broken := os.Getenv("SN_PATCH_BREAK")
	var upgraded bool
	run := func(ctx context.Context, name string, args ...string) (string, error) {
		line := strings.Join(args, " ")
		if name == "systemd-run" {
			undo := strings.Contains(line, "-- dpkg ") || strings.Contains(line, "-- rpm ")
			upgraded = !undo // stays "stopped" until the undo has run
		}
		if broken != "" && upgraded && name == "systemctl" && len(args) == 3 && args[0] == "is-active" && args[2] == broken {
			return "failed\n", os.ErrInvalid
		}
		out, err := SystemExecLarge(ctx, name, args...)
		t.Logf("$ %s %s -> err=%v\n%s", name, line, err, tail(out))
		return out, err
	}
	env := &AppEnv{Run: run, RunLarge: SystemExecLarge, StateDir: state}
	out, err := SecurityPatchActions(env)["security.patch"](context.Background(), phpOp("security.patch", os.Getenv("SN_PATCH")))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	t.Logf("result:\n%s", b)
	left, _ := filepath.Glob(filepath.Join(state, patchPointDir, "point", "*"))
	t.Logf("restore point files left: %v", left)
}

func TestLabPHPSecurity(t *testing.T) {
	if os.Getenv("SN_LAB_PATCH") != "1" {
		t.Skip("lab only")
	}
	switch {
	case HasZypper("/"): // openSUSE (servernest.io#293)
		UseSUSELayout()
	case !HasAPT("/"):
		UseRHELLayout()
	}
	run := func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := SystemExecLarge(ctx, name, args...)
		t.Logf("$ %s %s -> err=%v\n%s", name, strings.Join(args, " "), err, tail(out))
		return out, err
	}
	env := &AppEnv{Run: run, RunLarge: SystemExecLarge, StateDir: t.TempDir()}
	acts := SecurityPatchActions(env)
	show := func(label string, out any, err error) {
		b, _ := json.MarshalIndent(out, "", "  ")
		t.Logf("RESULT %s (err=%v):\n%s", label, err, b)
	}
	out, err := acts["php.security.status"](context.Background(), phpOp("php.security.status", `{}`))
	show("status before", out, err)
	if b := os.Getenv("SN_PHP_BRANCH"); b != "" {
		out, err = acts["php.security.update"](context.Background(), phpOp("php.security.update", `{"branch":"`+b+`"}`))
		show("update "+b, out, err)
		out, err = acts["php.security.status"](context.Background(), phpOp("php.security.status", `{}`))
		show("status after", out, err)
	}
}

func tail(s string) string {
	if len(s) > 1500 {
		return "..." + s[len(s)-1500:]
	}
	return s
}

func TestLabOtherSites(t *testing.T) {
	if os.Getenv("SN_LAB_PATCH") != "1" {
		t.Skip("lab only")
	}
	ctx := context.Background()
	env := &AppEnv{Run: SystemExecLarge, RunLarge: SystemExecLarge, StateDir: t.TempDir(), Page: HomePage}
	want := strings.Split(os.Getenv("SN_SITES_WANT"), ",")
	found := env.otherSites(ctx)
	t.Logf("other websites found: %v", found)
	for _, w := range want {
		if !slices.Contains(found, w) {
			t.Fatalf("%s not found in %v", w, found)
		}
	}
	before := env.checkOthers(ctx, found, 0)
	for _, w := range want {
		if c := before[otherSiteKey+w]; !c.OK {
			t.Fatalf("%s does not work before: %+v", w, c)
		}
	}
	step := func(name string) {
		f := strings.Fields(os.Getenv(name))
		if len(f) == 0 {
			t.Fatalf("%s is not set", name)
		}
		if out, err := exec.CommandContext(ctx, f[0], f[1:]...).CombinedOutput(); err != nil { // #nosec G204 -- lab-only test, the operator's own command
			t.Fatalf("%s: %v %s", name, err, out)
		}
	}
	step("SN_SITES_BREAK")
	if n, broken := env.otherAfter(ctx, before, 0); n != len(found) || broken != len(want) {
		t.Errorf("after breaking: %d checked, %d broken; want %d checked, %d broken", n, broken, len(found), len(want))
	}
	step("SN_SITES_FIX")
	if n, broken := env.otherAfter(ctx, before, 0); n != len(found) || broken != 0 {
		t.Errorf("after fixing: %d checked, %d broken; want %d checked, 0 broken", n, broken, len(found))
	}
}
