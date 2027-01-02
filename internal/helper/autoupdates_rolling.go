// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// Read-only update checks, security advisories, and on-demand patching for rolling distros
// (servernest.io#638): Arch Linux (pacman/checkupdates/arch-audit) and Gentoo (emerge/glsa-check).

const (
	pacmanBin       = "/usr/bin/pacman"
	checkupdatesBin = "/usr/bin/checkupdates"
	archAuditBin    = "/usr/bin/arch-audit"
	emergeBin       = "/usr/bin/emerge"
	glsaCheckBin    = "/usr/bin/glsa-check"

	rollingMaxPackages = 50
)

// pacmanUpdateLine matches "pkg oldver -> newver" from checkupdates or pacman -Qu.
var pacmanUpdateLine = regexp.MustCompile(`^([A-Za-z0-9@._+-]+)\s+\S+\s+->\s+\S+$`)

// archAuditLine matches "pkg" (from arch-audit -q -u) or "Package pkg is affected by CVE-...".
var archAuditPkgRe = regexp.MustCompile(`^Package\s+([A-Za-z0-9@._+-]+)\s+is affected\b`)

// emergePretendLine matches "[ebuild     U  ] cat/pkg-1.2.3 [1.2.2]" or "[binary     U  ] ...".
var emergePretendLine = regexp.MustCompile(`^\[(?:ebuild|binary)[^\]]*\]\s+([A-Za-z0-9_+.-]+/[A-Za-z0-9_+.-]+)`)

// glsaLine matches "202612-01 [N] ..." from glsa-check --list affected.
var glsaLineRe = regexp.MustCompile(`^(\d{6}-\d{2})\s+\[N\]`)

type rollingUpdate struct {
	Name string `json:"name"`
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
}

func parsePacmanUpdates(out string) []rollingUpdate {
	var updates []rollingUpdate
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if !pacmanUpdateLine.MatchString(line) {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) == 4 && parts[2] == "->" {
			updates = append(updates, rollingUpdate{Name: parts[0], From: parts[1], To: parts[3]})
		}
	}
	return updates
}

func parseArchAudit(out string) []string {
	seen := map[string]bool{}
	var pkgs []string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		var pkg string
		if m := archAuditPkgRe.FindStringSubmatch(line); m != nil {
			pkg = m[1]
		} else if !strings.ContainsAny(line, " \t") && len(line) <= 128 {
			pkg = line
		}
		if pkg != "" && !seen[pkg] {
			seen[pkg] = true
			pkgs = append(pkgs, pkg)
		}
	}
	return pkgs
}

func parseEmergePretend(out string) []string {
	seen := map[string]bool{}
	var pkgs []string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if m := emergePretendLine.FindStringSubmatch(line); m != nil {
			atom := m[1]
			if !seen[atom] {
				seen[atom] = true
				pkgs = append(pkgs, atom)
			}
		}
	}
	return pkgs
}

func parseGlsaCheck(out string) []string {
	seen := map[string]bool{}
	var ids []string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if m := glsaLineRe.FindStringSubmatch(line); m != nil {
			id := m[1]
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	return ids
}

func (e *AppEnv) hasSystemd() bool {
	fi, err := os.Stat(e.path("/run/systemd/system"))
	return err == nil && fi.IsDir()
}

func (e *AppEnv) pacmanAutoStatus(ctx context.Context) map[string]any {
	res := map[string]any{
		"installed":       true,
		"enabled":         false,
		"active":          false,
		"security_only":   false,
		"reboot_required": false,
		"manager":         "pacman",
		"pending_count":   0,
		"security_count":  0,
		"last_run":        "",
		"last_result":     "",
		"last_packages":   0,
	}
	var out string
	var err error
	if _, serr := os.Stat(e.path(checkupdatesBin)); serr == nil {
		// checkupdates exits 2 when there are no updates; only non-empty output carries updates.
		out, err = e.runLarge(ctx, checkupdatesBin, "--nocolor")
	} else {
		// pacman -Qu exits 1 when there are no updates; read-only against local sync db.
		out, err = e.runLarge(ctx, pacmanBin, "-Qu", "--color", "never")
	}
	_ = err
	updates := parsePacmanUpdates(out)
	res["pending_count"] = len(updates)
	if len(updates) > 0 {
		capN := min(len(updates), rollingMaxPackages)
		names := make([]string, 0, capN)
		for _, u := range updates[:capN] {
			names = append(names, u.Name)
		}
		res["pending_packages"] = names
	}
	if _, serr := os.Stat(e.path(archAuditBin)); serr == nil {
		if aout, aerr := e.runLarge(ctx, archAuditBin, "-q", "-u"); aerr == nil || aout != "" {
			sec := parseArchAudit(aout)
			res["security_count"] = len(sec)
			if len(sec) > 0 {
				res["security_packages"] = sec[:min(len(sec), rollingMaxPackages)]
			}
		}
	}
	return res
}

func (e *AppEnv) pacmanAutoInstall(ctx context.Context) (any, error) {
	var out string
	var err error
	if e.hasSystemd() {
		out, err = e.Run(ctx, "systemd-run", "--wait", "--collect", "--quiet", "--", pacmanBin, "-Syu", "--noconfirm", "--noprogressbar", "--color", "never")
	} else {
		out, err = e.Run(ctx, pacmanBin, "-Syu", "--noconfirm", "--noprogressbar", "--color", "never")
	}
	if err != nil {
		return nil, fmt.Errorf("pacman updates could not be installed: %s", lastLine(out, err))
	}
	return map[string]any{"status": e.pacmanAutoStatus(ctx)}, nil
}

func (e *AppEnv) emergeAutoStatus(ctx context.Context) map[string]any {
	res := map[string]any{
		"installed":       true,
		"enabled":         false,
		"active":          false,
		"security_only":   false,
		"reboot_required": false,
		"manager":         "portage",
		"pending_count":   0,
		"security_count":  0,
		"last_run":        "",
		"last_result":     "",
		"last_packages":   0,
	}
	if out, err := e.runLarge(ctx, emergeBin, "--pretend", "--update", "--deep", "--newuse", "--quiet", "--nospinner", "--color=n", "@world"); err == nil {
		pkgs := parseEmergePretend(out)
		res["pending_count"] = len(pkgs)
		if len(pkgs) > 0 {
			res["pending_packages"] = pkgs[:min(len(pkgs), rollingMaxPackages)]
		}
	}
	if _, serr := os.Stat(e.path(glsaCheckBin)); serr == nil {
		if gout, gerr := e.runLarge(ctx, glsaCheckBin, "--list", "affected"); gerr == nil || gout != "" {
			glsas := parseGlsaCheck(gout)
			res["security_count"] = len(glsas)
			if len(glsas) > 0 {
				res["security_advisories"] = glsas[:min(len(glsas), rollingMaxPackages)]
			}
		}
	}
	return res
}

func (e *AppEnv) emergeAutoInstall(ctx context.Context) (any, error) {
	var out string
	var err error
	if e.hasSystemd() {
		out, err = e.Run(ctx, "systemd-run", "--wait", "--collect", "--quiet", "--", emergeBin, "--update", "--deep", "--newuse", "--quiet", "--nospinner", "--color=n", "@world")
	} else {
		out, err = e.Run(ctx, emergeBin, "--update", "--deep", "--newuse", "--quiet", "--nospinner", "--color=n", "@world")
	}
	if err != nil {
		return nil, fmt.Errorf("portage updates could not be installed: %s", lastLine(out, err))
	}
	return map[string]any{"status": e.emergeAutoStatus(ctx)}, nil
}
