// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"

	"servernest.io/agent/internal/ops"
)

// Server tools: a short, fixed list of common command-line tools an owner can
// add from the dashboard. Installing runs as root, so only names on this list
// are accepted, never free text. Each name maps to fixed package names per
// system family; nothing from the request reaches a command line.

type serverTool struct {
	ID     string
	Binary string // present when the tool is installed
	Deb    string // Debian and Ubuntu
	RHEL   string // Alma, Rocky, RHEL, CentOS Stream, Fedora
	SUSE   string // openSUSE
}

// serverTools is the allowlist. Order is the order shown. It must match
// 'server_tools' in apps/api/config/servernest.php.
var serverTools = []serverTool{
	{ID: "git", Binary: "/usr/bin/git", Deb: "git", RHEL: "git-core", SUSE: "git-core"},
	{ID: "zip", Binary: "/usr/bin/zip", Deb: "zip", RHEL: "zip", SUSE: "zip"},
	{ID: "unzip", Binary: "/usr/bin/unzip", Deb: "unzip", RHEL: "unzip", SUSE: "unzip"},
	{ID: "curl", Binary: "/usr/bin/curl", Deb: "curl", RHEL: "curl", SUSE: "curl"},
	{ID: "wget", Binary: "/usr/bin/wget", Deb: "wget", RHEL: "wget", SUSE: "wget"},
	{ID: "rsync", Binary: "/usr/bin/rsync", Deb: "rsync", RHEL: "rsync", SUSE: "rsync"},
	{ID: "htop", Binary: "/usr/bin/htop", Deb: "htop", RHEL: "htop", SUSE: "htop"},
	{ID: "jq", Binary: "/usr/bin/jq", Deb: "jq", RHEL: "jq", SUSE: "jq"},
	{ID: "sqlite3", Binary: "/usr/bin/sqlite3", Deb: "sqlite3", RHEL: "sqlite", SUSE: "sqlite3"},
	// Disk health (#195): the helper reads it with smartctl once this is installed.
	{ID: "smartmontools", Binary: smartctlPath, Deb: "smartmontools", RHEL: "smartmontools", SUSE: "smartmontools"},
}

func serverToolByID(id string) (serverTool, bool) {
	for _, t := range serverTools {
		if t.ID == id {
			return t, true
		}
	}
	return serverTool{}, false
}

func (t serverTool) pkg() string {
	switch {
	case suseLayout:
		return t.SUSE
	case rhelLayout:
		return t.RHEL
	}
	return t.Deb
}

// ToolActions returns the server tool handlers.
func ToolActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"tools.status": func(_ context.Context, op *ops.Operation) (any, error) {
			if err := emptyPayload(op); err != nil {
				return nil, err
			}
			return map[string]any{"installed": e.installedTools()}, nil
		},
		"tools.install": e.toolsInstall,
	}
}

func (e *AppEnv) installedTools() []string {
	out := []string{}
	for _, t := range serverTools {
		if fi, err := os.Stat(e.path(t.Binary)); err == nil && fi.Mode().IsRegular() {
			out = append(out, t.ID)
		}
	}
	return out
}

func (e *AppEnv) toolsInstall(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Tools []string `json:"tools"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if len(p.Tools) == 0 || len(p.Tools) > len(serverTools) {
		return nil, errors.New("choose at least one tool")
	}
	have := e.installedTools()
	var want, pkgs []string
	for _, id := range p.Tools {
		t, ok := serverToolByID(id)
		if !ok {
			return nil, errors.New("that tool is not on the list")
		}
		if slices.Contains(want, id) {
			continue
		}
		want = append(want, id)
		if !slices.Contains(have, id) {
			pkgs = append(pkgs, t.pkg())
		}
	}
	if len(pkgs) > 0 {
		if err := aptInstall(ctx, e.Run, pkgs...); err != nil {
			return nil, err
		}
	}
	now := e.installedTools()
	for _, id := range want {
		if !slices.Contains(now, id) {
			return nil, fmt.Errorf("%s was not found after installing", id)
		}
	}
	return map[string]any{"installed": now, "requested": want, "added": len(pkgs)}, nil
}
