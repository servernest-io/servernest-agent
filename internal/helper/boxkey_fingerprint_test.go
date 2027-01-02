// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The same vector is checked on the API side (ServerBoxKeyTest), so both show the same label.
func TestBoxKeyFingerprintOfMatchesTheDashboard(t *testing.T) {
	pub := make([]byte, 32)
	for i := range pub {
		pub[i] = byte(i + 1)
	}
	if got := BoxKeyFingerprintOf(pub); got != "ae216c2ef5247a37" {
		t.Fatalf("fingerprint = %q", got)
	}
}

func TestBoxKeyFingerprint(t *testing.T) {
	e := &AppEnv{StateDir: t.TempDir()}
	if _, err := e.BoxKeyFingerprint(); !errors.Is(err, ErrNoBoxKey) {
		t.Fatalf("no key yet: err = %v", err)
	}
	if _, err := os.Stat(e.backupFile("box.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("reading the fingerprint must not make a key")
	}

	pub, _, err := e.boxKey()
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.BoxKeyFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if want := BoxKeyFingerprintOf(pub[:]); got != want || len(got) != 16 {
		t.Fatalf("fingerprint = %q, want %q", got, want)
	}

	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, path string)
	}{
		{"wrong size", func(t *testing.T, path string) {
			if err := os.WriteFile(path, make([]byte, 63), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"symlink", func(t *testing.T, path string) {
			other := filepath.Join(t.TempDir(), "other")
			if err := os.WriteFile(other, make([]byte, 64), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, path); err != nil {
				t.Fatal(err)
			}
		}},
		{"fifo", func(t *testing.T, path string) {
			// Without O_NONBLOCK, opening a FIFO with no writer would hang here.
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"directory", func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &AppEnv{StateDir: t.TempDir()}
			if err := os.MkdirAll(e.backupDir(), 0o700); err != nil {
				t.Fatal(err)
			}
			tc.setup(t, e.backupFile("box.key"))
			if _, err := e.BoxKeyFingerprint(); err == nil || errors.Is(err, ErrNoBoxKey) {
				t.Fatalf("err = %v, want a refusal", err)
			}
		})
	}
}
