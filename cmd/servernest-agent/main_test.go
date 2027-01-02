// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"servernest.io/agent/internal/helper"
)

func TestVersion(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(out.String(), "protocol 1") {
		t.Fatalf("unexpected: %q", out.String())
	}
}

func TestUnknownCommand(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"exec"}, &out, &errb); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}

func TestConfigValidate(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(good, []byte(`{"heartbeat_seconds":30}`), 0o600)
	os.WriteFile(bad, []byte(`{"heartbeat_seconds":1}`), 0o600)

	var out, errb bytes.Buffer
	if code := run([]string{"config", "validate", "-config", good}, &out, &errb); code != 0 {
		t.Fatalf("good config: exit %d: %s", code, errb.String())
	}
	if code := run([]string{"config", "validate", "-config", bad}, &out, &errb); code != 1 {
		t.Fatalf("bad config: exit %d", code)
	}
}

func TestKeyFingerprintCommand(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"key"}, &out, &errb); code != 2 {
		t.Fatalf("key without a sub-command: exit %d, want 2", code)
	}
	if code := run([]string{"key", "rotate"}, &out, &errb); code != 2 {
		t.Fatalf("unknown key sub-command: exit %d, want 2", code)
	}
	if os.Geteuid() != 0 {
		errb.Reset()
		if code := run([]string{"key", "fingerprint", "-state-dir", t.TempDir()}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "root") {
			t.Fatalf("non-root: exit %d, %q", code, errb.String())
		}
	}

	dir := t.TempDir()
	env := &helper.AppEnv{StateDir: dir}
	out.Reset()
	errb.Reset()
	if code := printKeyFingerprint(env, &out, &errb); code != 1 || !strings.Contains(errb.String(), "no sealing key") {
		t.Fatalf("no key: exit %d, %q", code, errb.String())
	}
	pub := make([]byte, 32)
	for i := range pub {
		pub[i] = byte(i + 1)
	}
	if err := os.MkdirAll(filepath.Join(dir, "backup"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "backup", "box.key"), append(pub, make([]byte, 32)...), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := printKeyFingerprint(env, &out, &errb); code != 0 || out.String() != "ae216c2ef5247a37\n" {
		t.Fatalf("exit %d, %q", code, out.String())
	}
}

// TestHelperAppEnvWiring: the helper's outbound checks look names up and refuse this server's own
// addresses only when these are set (servernest.io#520).
func TestHelperAppEnvWiring(t *testing.T) {
	env := helperAppEnv(t.TempDir(), "")
	if env.Resolve == nil || env.OwnAddrs == nil || env.Dial == nil {
		t.Fatal("the helper must set Resolve, OwnAddrs and Dial")
	}
	own, err := env.OwnAddrs()
	if err != nil || len(own) == 0 {
		t.Fatalf("own addresses: %v %v", own, err)
	}
}
