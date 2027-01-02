// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package diagnose

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func fakeRoot(t *testing.T, osRelease string) string {
	t.Helper()
	root := t.TempDir() + "/"
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.MkdirAll(filepath.Join(root, "proc/sys/kernel"), 0o755)
	os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/os-release"), []byte(osRelease), 0o644)
	os.WriteFile(filepath.Join(root, "proc/sys/kernel/osrelease"), []byte("6.12.0\n"), 0o644)
	return root
}

func TestDebian13IsSupported(t *testing.T) {
	r := Run(context.Background(), fakeRoot(t, "ID=debian\nVERSION_ID=\"13\"\n"), "wss://localhost/v1/connect")
	if r.OSID != "debian" || r.OSVersion != "13" || r.Kernel != "6.12.0" {
		t.Fatalf("bad parse: %+v", r)
	}
	if r.Supported != (runtime.GOARCH == "amd64") {
		t.Fatalf("supported = %v on %s", r.Supported, runtime.GOARCH)
	}
}

func TestUnsupportedOSIsFlagged(t *testing.T) {
	r := Run(context.Background(), fakeRoot(t, "ID=centos\nVERSION_ID=7\n"), "wss://localhost/v1/connect")
	if r.Supported {
		t.Fatal("centos 7 must not be supported")
	}
	if r.Checks[0].Status != "fail" {
		t.Fatalf("os check should fail: %+v", r.Checks[0])
	}
}

func TestRockyMajorVersionIsWhatCounts(t *testing.T) {
	for version, want := range map[string]bool{"10.2": true, "10": true, "9.8": true, "8.10": false, "7.9": false} {
		root := t.TempDir() + "/"
		if err := os.MkdirAll(root+"etc", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(root+"etc/os-release", []byte("ID=\"rocky\"\nVERSION_ID=\""+version+"\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := Run(context.Background(), root, "wss://127.0.0.1:1/").Supported; got != (want && runtime.GOARCH == "amd64") {
			t.Fatalf("rocky %s: got %v", version, got)
		}
	}
}

func TestRedHatAndOpenSUSEAreKnown(t *testing.T) {
	for osr, want := range map[string]bool{"ID=rhel\nVERSION_ID=10.2\n": true, "ID=\"opensuse-leap\"\nVERSION_ID=\"16.0\"\n": true, "ID=\"opensuse-leap\"\nVERSION_ID=\"15.6\"\n": false} {
		root := t.TempDir() + "/"
		if err := os.MkdirAll(root+"etc", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(root+"etc/os-release", []byte(osr), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := Run(context.Background(), root, "wss://127.0.0.1:1/").Supported; got != (want && runtime.GOARCH == "amd64") {
			t.Fatalf("%q: got %v", osr, got)
		}
	}
}

// #77: Red Hat family 9 and 10 count; 8 (its RPM cannot check our Ed25519 signatures) and end-of-life ones do not.
func TestNonEOLRedHatFamilyVersions(t *testing.T) {
	for osr, want := range map[string]bool{
		"ID=\"almalinux\"\nVERSION_ID=\"8.10\"\n": false, // EL 8 can't check our Ed25519 package signatures
		"ID=\"almalinux\"\nVERSION_ID=\"9.6\"\n":  true,
		"ID=\"rhel\"\nVERSION_ID=\"8.10\"\n":      false,
		"ID=\"rhel\"\nVERSION_ID=\"9.6\"\n":       true,
		"ID=\"centos\"\nVERSION_ID=\"9\"\n":       true,
		"ID=\"centos\"\nVERSION_ID=\"8\"\n":       false, // CentOS Stream 8: end of life
		"ID=\"rhel\"\nVERSION_ID=\"7.9\"\n":       false,
		"ID=debian\nVERSION_ID=\"11\"\n":          true, // end of life, but accepted in preview with a warning
		"ID=ubuntu\nVERSION_ID=\"20.04\"\n":       true, // end of standard support, same
		"ID=debian\nVERSION_ID=\"10\"\n":          false,
		"ID=ubuntu\nVERSION_ID=\"18.04\"\n":       false,
	} {
		r := Run(context.Background(), fakeRoot(t, osr), "wss://127.0.0.1:1/")
		if r.Supported != (want && runtime.GOARCH == "amd64") {
			t.Fatalf("%q: got %v", osr, r.Supported)
		}
	}
}

func TestRollingDistrosAreKnown(t *testing.T) {
	for _, osr := range []string{
		"ID=\"opensuse-tumbleweed\"\nVERSION_ID=\"20261213\"\n",
		"ID=arch\n",
		"ID=arch\nVERSION_ID=rolling\n",
		"ID=gentoo\n",
		"ID=gentoo\nVERSION_ID=\"2.17\"\n",
	} {
		r := Run(context.Background(), fakeRoot(t, osr), "wss://127.0.0.1:1/")
		if r.Supported != (runtime.GOARCH == "amd64") {
			t.Fatalf("%q: got supported=%v on %s", osr, r.Supported, runtime.GOARCH)
		}
	}
}
