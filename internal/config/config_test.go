// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseAppliesDefaults(t *testing.T) {
	cfg, err := Parse(strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.HeartbeatSeconds != 30 || cfg.LogLevel != "info" {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	if _, err := Parse(strings.NewReader(`{"command":"rm -rf /"}`)); err == nil {
		t.Fatal("expected unknown field to be rejected")
	}
}

func TestValidateReportsAllProblems(t *testing.T) {
	_, err := Parse(strings.NewReader(`{"gateway_url":"http://x","api_url":"ftp://y","state_dir":"rel/../x","heartbeat_seconds":1,"log_level":"loud","server_id":"abc"}`))
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{"gateway_url", "api_url", "state_dir", "heartbeat_seconds", "log_level", "server_id"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing error for %s in %q", want, err)
		}
	}
}

func TestLoadRejectsWorldReadableFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(p, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "chmod") {
		t.Fatalf("expected permission error, got %v", err)
	}
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err != nil {
		t.Fatalf("expected 0640 file to load: %v", err)
	}
}

func TestTransferURLIsOptionalAndMustBeABareHTTPSAddress(t *testing.T) {
	base := `"gateway_url":"wss://agent.example/v1/connect","api_url":"https://app.example"`
	for raw, ok := range map[string]bool{
		``: true,
		`,"transfer_url":"https://transfer.example"`:     true,
		`,"transfer_url":"https://transfer.example/"`:    true,
		`,"transfer_url":"http://transfer.example"`:      false,
		`,"transfer_url":"https://transfer.example/x"`:   false,
		`,"transfer_url":"https://u:p@transfer.example"`: false,
		`,"transfer_url":"https://transfer.example?a=b"`: false,
		`,"transfer_url":"transfer.example"`:             false,
	} {
		_, err := Parse(strings.NewReader("{" + base + raw + "}"))
		if (err == nil) != ok {
			t.Errorf("%s: ok=%v, got %v", raw, ok, err)
		}
	}
}
