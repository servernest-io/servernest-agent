// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"os"
	"path/filepath"
	"testing"
)

// writeAtomic (and writeAtomicOwned) must never follow a symlink, or a process that can write the
// target folder could get root to write through, or chown, a file outside it (servernest.io#501).
func TestWriteAtomicDoesNotFollowSymlink(t *testing.T) {
	dir := t.TempDir()

	// A "root" file outside the folder we write to.
	outside := filepath.Join(dir, "secret")
	if err := os.WriteFile(outside, []byte("root-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	// The target path is itself a symlink to that outside file (the attacker planted it).
	target := filepath.Join(dir, "target")
	if err := os.Symlink(outside, target); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(target, "new-content", 0o640); err != nil {
		t.Fatalf("writeAtomic: %v", err)
	}
	// The outside file must be untouched; the symlink must be replaced by a real file.
	if b, _ := os.ReadFile(outside); string(b) != "root-secret" {
		t.Fatalf("symlink was followed: outside file became %q", b)
	}
	fi, err := os.Lstat(target)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		t.Fatalf("target is not a plain regular file: %v", fi.Mode())
	}
	if b, _ := os.ReadFile(target); string(b) != "new-content" {
		t.Fatalf("target content = %q", b)
	}

	// A symlink planted at a guessable old-style temp name must not be written through either: the
	// random CreateTemp name means our write never lands on it.
	plantedTmp := filepath.Join(dir, ".other.tmp")
	if err := os.Symlink(outside, plantedTmp); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(filepath.Join(dir, "other"), "x", 0o600); err != nil {
		t.Fatalf("writeAtomic: %v", err)
	}
	if b, _ := os.ReadFile(outside); string(b) != "root-secret" {
		t.Fatalf("temp-name symlink was followed: outside file became %q", b)
	}
}

// wazuhExtraPathOK must refuse paths that would ship local secrets to the Wazuh server
// (servernest.io#507), while still allowing ordinary app and log paths.
func TestWazuhExtraSecretPaths(t *testing.T) {
	for _, tc := range []struct {
		path string
		log  bool
		want bool
	}{
		// Secret paths: refused.
		{"/etc/shadow", true, false},
		{"/etc/shadow-", true, false},
		{"/etc/gshadow", true, false},
		{"/root", false, false},
		{"/root/.ssh/id_rsa", true, false},
		{"/home/bob/.ssh/authorized_keys", true, false},
		{"/home/bob/.ssh", false, false},
		{"/etc/ssh/ssh_host_ed25519_key", true, false},
		{"/etc/servernest/agent.conf", true, false},
		{"/var/lib/servernest-agent/outbox", false, false},
		// Still allowed.
		{"/var/log/myapp/app.log", true, true},
		{"/srv/myapp", false, true},
		{"/etc/ssh/sshd_config", false, true}, // not a key file: fine to watch
		{"/home/bob/logs", false, true},
		// As log paths these are now outside the allowlist (servernest.io#518).
		{"/etc/ssh/sshd_config", true, false},
		{"/home/bob/logs/app.log", true, false},
	} {
		if got := wazuhExtraPathOK(tc.path, tc.log); got != tc.want {
			t.Errorf("wazuhExtraPathOK(%q, log=%v) = %v, want %v", tc.path, tc.log, got, tc.want)
		}
	}
}

// Filtering or sorting on a secret column that isn't revealed must be refused, so its value can't be
// extracted by binary search without reading it (servernest.io#510).
func TestDataSecretColumnFilterSort(t *testing.T) {
	rec := dbRecord{Name: "shop"} // MySQL (empty engine)
	cols := []dataColumn{{Name: "id", Type: "int", PK: true}, {Name: "api_key", Type: "text", Secret: true}}
	v := "x"

	rows := func(p *dataRowsPayload) error {
		_, _, _, err := buildRowsSQL(rec, p, cols)
		return err
	}
	// Filter on a secret column, not revealed → refused.
	if err := rows(&dataRowsPayload{Table: "t", Size: 25, Filter: &dataFilter{Column: "api_key", Op: "eq"}, Value: &v}); err != errDataPayload {
		t.Errorf("secret filter: err = %v, want errDataPayload", err)
	}
	// Sort on a secret column, not revealed → refused.
	if err := rows(&dataRowsPayload{Table: "t", Size: 25, Sort: &dataSort{Column: "api_key", Dir: "asc"}}); err != errDataPayload {
		t.Errorf("secret sort: err = %v, want errDataPayload", err)
	}
	// Revealing it first makes filtering and sorting allowed again.
	if err := rows(&dataRowsPayload{Table: "t", Size: 25, Sort: &dataSort{Column: "api_key", Dir: "asc"}, Reveal: []string{"api_key"}}); err != nil {
		t.Errorf("revealed sort: err = %v, want nil", err)
	}
	// A non-secret column is fine.
	if err := rows(&dataRowsPayload{Table: "t", Size: 25, Sort: &dataSort{Column: "id", Dir: "asc"}}); err != nil {
		t.Errorf("non-secret sort: err = %v, want nil", err)
	}
	// Counting with a secret filter is refused too.
	if _, _, err := buildCountSQL(rec, &dataCountPayload{Table: "t", Filter: &dataFilter{Column: "api_key", Op: "eq"}, Value: &v}, cols); err != errDataPayload {
		t.Errorf("secret count filter: err = %v, want errDataPayload", err)
	}
}
