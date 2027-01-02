// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"os"
	"strings"

	"servernest.io/agent/internal/ops"
)

// security.status is one read-only request for the overview page: everything it shows, in one trip.
const (
	aaEnabledFile  = "/sys/module/apparmor/parameters/enabled"
	aaProfilesFile = "/sys/kernel/security/apparmor/profiles"
	// Present only when SELinux is running: "1" enforcing, "0" permissive.
	seEnforceFile = "/sys/fs/selinux/enforce"
)

// aaStatus reports AppArmor. Only reading: ServerNest has no off switch for it.
func (e *AppEnv) aaStatus() map[string]any {
	res := map[string]any{"available": false, "enabled": false, "enforce": 0, "complain": 0}
	b, err := os.ReadFile(e.path(aaEnabledFile))
	if err != nil {
		return res
	}
	res["available"] = true
	res["enabled"] = strings.TrimSpace(string(b)) == "Y"
	enforce, complain := 0, 0
	if p, err := os.ReadFile(e.path(aaProfilesFile)); err == nil {
		for _, l := range strings.Split(string(p), "\n") {
			switch {
			case strings.HasSuffix(l, " (enforce)"):
				enforce++
			case strings.HasSuffix(l, " (complain)"):
				complain++
			}
		}
	}
	res["enforce"], res["complain"] = enforce, complain
	return res
}

// seStatus reports SELinux, used instead of AppArmor on the Red Hat family and openSUSE.
// Only reading: ServerNest has no switch for it.
func (e *AppEnv) seStatus() map[string]any {
	res := map[string]any{"available": false, "mode": "disabled"}
	b, err := os.ReadFile(e.path(seEnforceFile))
	if err != nil {
		return res
	}
	res["available"] = true
	switch strings.TrimSpace(string(b)) {
	case "1":
		res["mode"] = "enforcing"
	case "0":
		res["mode"] = "permissive"
	default:
		res["mode"] = "unknown"
	}
	return res
}

// SecurityActions returns the overview handler.
func SecurityActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"security.status": func(ctx context.Context, op *ops.Operation) (any, error) {
			if err := emptyPayload(op); err != nil {
				return nil, err
			}
			return map[string]any{
				"firewall":     e.fwStatus(ctx),
				"fail2ban":     e.f2bStatus(ctx),
				"auto_updates": e.auStatus(ctx),
				"ssh":          e.sshStatus(ctx),
				"clamav":       e.clamStatus(ctx),
				"apparmor":     e.aaStatus(),
				"selinux":      e.seStatus(),
				"file_alerts":  e.fileAlertStatus(ctx),
			}, nil
		},
	}
}
