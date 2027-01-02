// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRebootRequired(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, map[string]string{"/proc/sys/kernel/osrelease": "6.12.0-1-amd64\n"})
	s := &sampler{root: root, newestKernel: func() string { return "6.12.0-1-amd64" }}
	if s.rebootRequired() {
		t.Fatal("same kernel and no flag file: no restart needed")
	}
	s.newestKernel = func() string { return "6.12.0-2-amd64" }
	if !s.rebootRequired() {
		t.Fatal("newer kernel installed: restart needed")
	}
	s.newestKernel = func() string { return "" }
	if s.rebootRequired() {
		t.Fatal("unknown newest kernel must not report a restart")
	}
	if err := os.MkdirAll(filepath.Join(root, "var/run"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "var/run/reboot-required"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !s.rebootRequired() {
		t.Fatal("flag file present: restart needed")
	}
}
