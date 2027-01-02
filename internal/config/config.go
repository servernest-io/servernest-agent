// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

// Package config loads and validates the agent configuration file.
//
// The file is JSON (stdlib only: no third-party parser in the agent's trust
// base). It must not be world-readable because it will later reference key
// material paths. Secrets are never stored in this file.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"
)

const DefaultPath = "/etc/servernest/agent.json"

type Config struct {
	// GatewayURL is the outbound WebSocket endpoint, e.g. wss://agent.servernest.io/v1/connect.
	GatewayURL string `json:"gateway_url"`
	// APIURL is the HTTPS base for enrollment and fallback polling.
	APIURL string `json:"api_url"`
	// TransferURL is the HTTPS host database dumps travel through (servernest.io#265), e.g.
	// https://transfer.servernest.io: not behind Cloudflare, so a dump can be larger than its
	// 100 MB limit. The helper sends and fetches dumps on this host only. Empty: api_url's host.
	TransferURL string `json:"transfer_url,omitempty"`
	// ServerID is set after enrollment (srv_…); empty before.
	ServerID string `json:"server_id,omitempty"`
	// StateDir holds identity, certificate and the local operation journal.
	StateDir string `json:"state_dir"`
	// HeartbeatSeconds is the heartbeat interval (server may override later).
	HeartbeatSeconds int `json:"heartbeat_seconds"`
	// LogLevel: debug, info, warn, error.
	LogLevel string `json:"log_level"`
}

// Defaults returns a config with safe defaults applied.
func Defaults() Config {
	return Config{
		GatewayURL:       "wss://agent.servernest.io/v1/connect",
		APIURL:           "https://api.servernest.io",
		StateDir:         "/var/lib/servernest-agent",
		HeartbeatSeconds: 30,
		LogLevel:         "info",
	}
}

// Load reads path, applies defaults for missing fields and validates.
func Load(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()

	if st, err := f.Stat(); err == nil && st.Mode().Perm()&0o007 != 0 {
		return Config{}, fmt.Errorf("config %s is accessible by other users (mode %o); run: chmod 640 %s", path, st.Mode().Perm(), path)
	}
	return Parse(io.LimitReader(f, 64<<10))
}

// Parse decodes JSON (unknown fields rejected), applies defaults and validates.
func Parse(r io.Reader) (Config, error) {
	cfg := Defaults()
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate returns all problems joined, so users can fix them in one pass.
func (c Config) Validate() error {
	var errs []error

	if u, err := url.Parse(c.GatewayURL); err != nil || u.Scheme != "wss" || u.Host == "" {
		errs = append(errs, errors.New("gateway_url must be a wss:// URL"))
	}
	if u, err := url.Parse(c.APIURL); err != nil || u.Scheme != "https" || u.Host == "" {
		errs = append(errs, errors.New("api_url must be an https:// URL"))
	}
	if c.TransferURL != "" {
		if u, err := url.Parse(c.TransferURL); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			errs = append(errs, errors.New("transfer_url must be an https:// address with no path"))
		}
	}
	if c.ServerID != "" && !strings.HasPrefix(c.ServerID, "srv_") {
		errs = append(errs, errors.New("server_id must start with srv_"))
	}
	if !strings.HasPrefix(c.StateDir, "/") || strings.Contains(c.StateDir, "..") {
		errs = append(errs, errors.New("state_dir must be an absolute path without '..'"))
	}
	if c.HeartbeatSeconds < 5 || c.HeartbeatSeconds > 300 {
		errs = append(errs, errors.New("heartbeat_seconds must be between 5 and 300"))
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, errors.New("log_level must be one of debug, info, warn, error"))
	}
	return errors.Join(errs...)
}

func (c Config) Heartbeat() time.Duration { return time.Duration(c.HeartbeatSeconds) * time.Second }

// HelperSocket is where the root helper listens (fixed path; not configurable,
// so a changed config cannot point the agent at another socket).
func (c Config) HelperSocket() string { return DefaultHelperSocket }

// DefaultHelperSocket is the helper's Unix socket.
const DefaultHelperSocket = "/run/servernest-helper/helper.sock"
