// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package debugmode

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"servernest.io/agent/internal/diagnose"
	"servernest.io/agent/internal/version"
)

const (
	maxLogBytes = 2 << 20 // 2 MiB per unit log
	redacted    = "[REDACTED]"
)

// Patterns redacted before any text is written into a support bundle.
var scrubPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
	regexp.MustCompile(`(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{16,}`),
	regexp.MustCompile(`(?i)((?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key|enrollment[_-]?token|sealed[_-]?secret)\s*["']?\s*[:=]\s*["']?)([^\s"',;}{]+)`),
	regexp.MustCompile(`\b(?:ghp|gho|ghu|github_pat|sk_live|sk_test|rk_live|rk_test|pdl_live|pdl_sdbx|re|whsec)_[A-Za-z0-9_]{12,}\b`),
}

// Scrub removes key material, tokens, bearer headers, and password-like fields.
func Scrub(text string) string {
	out := text
	out = scrubPatterns[0].ReplaceAllString(out, "-----PRIVATE KEY "+redacted+"-----")
	out = scrubPatterns[1].ReplaceAllString(out, "${1}"+redacted)
	out = scrubPatterns[2].ReplaceAllString(out, "${1}"+redacted)
	out = scrubPatterns[3].ReplaceAllString(out, "${1}"+redacted)
	out = scrubPatterns[4].ReplaceAllString(out, redacted)
	return out
}

// CmdRunner executes a fixed command with no shell.
type CmdRunner func(ctx context.Context, name string, args ...string) (string, error)

// SupportOptions controls what WriteSupportBundle collects.
type SupportOptions struct {
	OutPath    string
	ConfigPath string
	DebugPath  string
	ServerID   string
	GatewayURL string
	Root       string // "/" when empty
	Now        time.Time
	Run        CmdRunner
}

// BundleResult describes the created archive.
type BundleResult struct {
	Path  string
	Files []string
}

// WriteSupportBundle creates a mode-0600 tar.gz support archive with scrubbed logs and diagnostics.
func WriteSupportBundle(ctx context.Context, opts SupportOptions) (BundleResult, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	root := opts.Root
	if root == "" {
		root = "/"
	}
	debugPath := opts.DebugPath
	if debugPath == "" {
		debugPath = DefaultPath
	}

	diag := diagnose.Run(ctx, root, opts.GatewayURL)
	meta := map[string]any{
		"generated_at":  now.UTC().Format(time.RFC3339),
		"agent_version": version.Version,
		"server_id":     opts.ServerID,
		"gateway_url":   opts.GatewayURL,
		"diagnose":      diag,
	}
	if until, active := Until(debugPath, now); active {
		meta["debug_until"] = until.Format(time.RFC3339)
	}
	metaJSON, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return BundleResult{}, err
	}

	entries := []struct {
		name string
		body string
	}{
		{name: "meta.json", body: Scrub(string(metaJSON)) + "\n"},
	}

	if opts.Run != nil {
		if out, _ := opts.Run(ctx, "journalctl", "-u", "servernest-agent", "--since", "24 hours ago", "--no-pager"); out != "" {
			entries = append(entries, struct{ name, body string }{"agent.log", Scrub(capTail(out, maxLogBytes))})
		}
		if out, _ := opts.Run(ctx, "journalctl", "-u", "servernest-helper", "--since", "24 hours ago", "--no-pager"); out != "" {
			entries = append(entries, struct{ name, body string }{"helper.log", Scrub(capTail(out, maxLogBytes))})
		}
		if out, _ := opts.Run(ctx, "systemctl", "is-active", "servernest-agent", "servernest-helper"); out != "" {
			entries = append(entries, struct{ name, body string }{"services.txt", Scrub(out)})
		}
		if out, _ := opts.Run(ctx, "df", "-h"); out != "" {
			entries = append(entries, struct{ name, body string }{"disk.txt", Scrub(out)})
		}
	}

	if mem, err := os.ReadFile(filepath.Join(root, "proc/meminfo")); err == nil {
		var keep []string
		for _, line := range strings.Split(string(mem), "\n") {
			if strings.HasPrefix(line, "MemTotal:") || strings.HasPrefix(line, "MemAvailable:") || strings.HasPrefix(line, "SwapTotal:") || strings.HasPrefix(line, "SwapFree:") {
				keep = append(keep, line)
			}
		}
		if len(keep) > 0 {
			entries = append(entries, struct{ name, body string }{"memory.txt", strings.Join(keep, "\n") + "\n"})
		}
	}

	if err := os.MkdirAll(filepath.Dir(opts.OutPath), 0o755); err != nil {
		return BundleResult{}, err
	}
	f, err := os.OpenFile(opts.OutPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return BundleResult{}, err
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	var names []string
	for _, e := range entries {
		data := []byte(e.body)
		hdr := &tar.Header{
			Name:    e.name,
			Mode:    0o600,
			Size:    int64(len(data)),
			ModTime: now.UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			_ = f.Close()
			return BundleResult{}, err
		}
		if _, err := tw.Write(data); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			_ = f.Close()
			return BundleResult{}, err
		}
		names = append(names, e.name)
	}
	if err := tw.Close(); err != nil {
		_ = gw.Close()
		_ = f.Close()
		return BundleResult{}, err
	}
	if err := gw.Close(); err != nil {
		_ = f.Close()
		return BundleResult{}, err
	}
	if err := f.Close(); err != nil {
		return BundleResult{}, err
	}
	return BundleResult{Path: opts.OutPath, Files: names}, nil
}

func capTail(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return fmt.Sprintf("[trimmed to last %d bytes]\n%s", max, s[len(s)-max:])
}
