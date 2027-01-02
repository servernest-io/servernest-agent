// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build labdistro

package helper

// Lab-only test for servernest.io#568, #569 and #570, on a throwaway Ubuntu container set up the way
// Laravel Forge sets up a server (infrastructure/testlab/run-panels.sh). With the agent's own code it
// turns on what a customer would: automatic updates, root login off and ServerNest's firewall. The
// script then runs "servernest-agent restore-settings" and compares the server with how it was
// before. It changes the system it runs on, so it only builds with -tags labdistro and only runs with
// SN_LAB_PANELS=1. Never on a customer server.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

func TestLabPanels(t *testing.T) {
	if os.Getenv("SN_LAB_PANELS") != "1" {
		t.Skip("lab only: set SN_LAB_PANELS=1 in a throwaway container")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	e := &AppEnv{Run: SystemExec, RunInput: SystemExecInput, RunEnv: SystemExecEnv, RunLarge: SystemExecLarge, Stream: SystemStream,
		StateDir: "/var/lib/servernest-helper", Self: "/usr/bin/servernest-agent", Lookup: LookupUser,
		Dial: (&net.Dialer{}).DialContext}
	if err := os.MkdirAll(e.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	step := func(name string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("FAIL %s: %v", name, err)
		}
		t.Logf("ok   %s", name)
	}
	op := func(typ, payload string) *ops.Operation {
		return &ops.Operation{ID: "op_lab_" + strings.ReplaceAll(typ, ".", "_"), Type: typ, Payload: json.RawMessage(payload)}
	}

	// #569: every status names Forge.
	for name, st := range map[string]map[string]any{"updates": e.auStatus(ctx), "ssh": e.sshStatus(ctx), "firewall": e.fwStatus(ctx)} {
		if st["panel"] != panelForge {
			step(name+" status names Forge", fmt.Errorf("panel %v", st["panel"]))
		}
	}
	step("statuses name Forge", nil)

	// #568: updates on keep Forge's weekly runs, Ubuntu Pro, and leave PHP out.
	if _, err := e.auSet(ctx, op("autoupdates.set", `{"enabled":true,"reboot":false,"reboot_hour":4}`)); err != nil {
		step("automatic updates on", err)
	}
	dump, err := e.runLarge(ctx, "apt-config", "dump")
	step("apt-config dump", err)
	eff := auParseDump(dump)
	switch {
	case eff.Periodic != "7":
		step("Forge's weekly schedule kept", fmt.Errorf("periodic %q", eff.Periodic))
	case !strings.Contains(dump, auOriginESMApps):
		step("Ubuntu Pro kept", errors.New("no ESM pattern"))
	case strings.Contains(dump, auOriginOndrej) || strings.Contains(dump, auOriginSury):
		step("PHP left to Forge", errors.New("PHP source in the rules"))
	}
	step("automatic updates on: weekly, Ubuntu Pro in, PHP out", nil)

	// Root login off, confirmed the way the agent confirms it.
	out, err := e.sshSet(ctx, op("ssh.set", `{"disable_password":false,"disable_root":true,"key_tested":true}`))
	step("root login off", err)
	_, err = e.SSHConfirm(ctx, "op_lab_ssh_set", out.(map[string]any)["confirm_token"].(string))
	step("root login off confirmed", err)
	if t2, _ := e.runLarge(ctx, "sshd", "-T"); !strings.Contains(t2, "permitrootlogin no") {
		step("sshd says root login is off", errors.New("sshd -T has no 'permitrootlogin no'"))
	}

	// ServerNest's firewall replaces ufw, confirmed.
	out, err = e.fwApply(ctx, op("firewall.apply", `{"enabled":true,"replace_other":true,"rules":[{"from":80,"to":80,"protocol":"tcp","sources":[],"label":"Web"},{"from":443,"to":443,"protocol":"tcp","sources":[],"label":"Web (HTTPS)"}]}`))
	step("firewall on", err)
	_, err = e.FirewallConfirm(ctx, "op_lab_firewall_apply", out.(map[string]any)["confirm_token"].(string))
	step("firewall on confirmed", err)
	if u, _ := e.Run(ctx, "ufw", "status"); !strings.Contains(u, "inactive") {
		step("ufw off", fmt.Errorf("%s", u))
	}
	step("ServerNest manages updates, SSH and the firewall", nil)
}
