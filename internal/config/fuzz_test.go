// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package config

import (
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzParse: an accepted config file has safe URLs, an absolute state folder without "..", and known values.
func FuzzParse(f *testing.F) {
	f.Add(`{}`)
	f.Add(`{"gateway_url":"wss://agent.example.com/v1/connect","api_url":"https://api.example.com","state_dir":"/var/lib/x","heartbeat_seconds":30,"log_level":"debug","server_id":"srv_01jc0000000000000000000001"}`)
	f.Add(`{"state_dir":"/var/../etc"}`)
	f.Add(`{"gateway_url":"ws://x"}`)
	f.Add(`{"gateway_url":"wss://"}`)
	f.Add(`{"STATE_DIR":"/tmp"}`)
	f.Add(`{"heartbeat_seconds":1e3}`)
	f.Add(`{} {"log_level":"loud"}`)
	f.Add("\x00")
	f.Fuzz(func(t *testing.T, raw string) {
		c, err := Parse(strings.NewReader(raw))
		if err != nil {
			return
		}
		if u, err := url.Parse(c.GatewayURL); err != nil || u.Scheme != "wss" || u.Host == "" {
			t.Fatalf("gateway_url %q accepted", c.GatewayURL)
		}
		if u, err := url.Parse(c.APIURL); err != nil || u.Scheme != "https" || u.Host == "" {
			t.Fatalf("api_url %q accepted", c.APIURL)
		}
		if !filepath.IsAbs(c.StateDir) || strings.Contains(c.StateDir, "..") || !strings.HasPrefix(filepath.Clean(c.StateDir), "/") {
			t.Fatalf("state_dir %q accepted", c.StateDir)
		}
		if c.HeartbeatSeconds < 5 || c.HeartbeatSeconds > 300 {
			t.Fatalf("heartbeat %d accepted", c.HeartbeatSeconds)
		}
		switch c.LogLevel {
		case "debug", "info", "warn", "error":
		default:
			t.Fatalf("log level %q accepted", c.LogLevel)
		}
	})
}
