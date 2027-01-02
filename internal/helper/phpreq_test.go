// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPHPSatisfies(t *testing.T) {
	cases := []struct {
		c, v      string
		ok, known bool
	}{
		{"^8.1", "8.3.27", true, true},
		{"^8.1", "9.0.0", false, true},
		{"^8.2", "8.1.30", false, true},
		{">=8.2", "8.5.1", true, true},
		{">=8.2 <8.4", "8.4.0", false, true},
		{">=8.2,<8.4", "8.3.9", true, true},
		{"~8.2.0", "8.3.0", false, true},
		{"~8.2", "8.4.1", true, true},
		{"8.2.*", "8.2.35", true, true},
		{"8.2.*", "8.3.1", false, true},
		{"^7.4|^8.0", "8.4.2", true, true},
		{"^7.4 || ^8.0", "7.3.0", false, true},
		{">= 8.1", "8.2.0", true, true},
		{"^8.3.4", "8.3.2", false, true},
		{"8.2", "8.2.35", true, true},
		{"*", "8.4.0", true, true},
		{">=8.1@dev", "8.2.0", true, true},
		{"!=8.3.0", "8.3.0", false, true},
		{"8.1 - 8.3", "8.4.0", true, false},
		{"dev-main", "8.4.0", true, false},
		{"^8.1", "garbage", true, false},
	}
	for _, c := range cases {
		ok, known := phpSatisfies(c.c, c.v)
		if ok != c.ok || known != c.known {
			t.Errorf("%q vs %s: got %v/%v, want %v/%v", c.c, c.v, ok, known, c.ok, c.known)
		}
	}
}

func TestSwitchRespectsComposerJSON(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	inner := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if strings.HasPrefix(name, "php") && len(args) == 2 && args[0] == "-r" {
			return map[string]string{"php8.2": "8.2.35", "php8.4": "8.4.27"}[name], nil
		}
		return inner(ctx, name, args...)
	}
	cj := filepath.Join(f.root, appsDir, "shop", "composer.json")
	_ = os.WriteFile(cj, []byte(`{"require":{"php":">=8.3","laravel/framework":"^11"}}`), 0o640)
	_, err := PHPActions(env)["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2"}`))
	if err == nil || !strings.Contains(err.Error(), "asks for PHP >=8.3") {
		t.Fatalf("switch to 8.2 not refused: %v", err)
	}
	rec, _ := env.readApp("shop")
	if rec.PHPVersion != "8.4" {
		t.Fatal("version changed")
	}
	// A broken composer.json never blocks a switch.
	_ = os.WriteFile(cj, []byte(`{not json`), 0o640)
	if _, err := PHPActions(env)["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2"}`)); err != nil {
		t.Fatal(err)
	}
}

// The app's user can swap composer.json for a link or a FIFO; the root helper must not follow
// the link (reading a root-only file) or hang on the FIFO.
func TestComposerRequirementRefusesLinksAndFIFOs(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	cj := filepath.Join(f.root, appsDir, "shop", "composer.json")
	secret := filepath.Join(t.TempDir(), "secret.json")
	_ = os.WriteFile(secret, []byte(`{"require":{"php":"root-only"}}`), 0o600)
	if err := os.Symlink(secret, cj); err != nil {
		t.Fatal(err)
	}
	if got, err := env.composerPHPRequirement("shop"); err == nil || got != "" {
		t.Fatalf("followed a link: %q %v", got, err)
	}
	_ = os.Remove(cj)
	if err := syscall.Mkfifo(cj, 0o640); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := env.composerPHPRequirement("shop"); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO was accepted")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("hung on a FIFO")
	}
	_ = os.Remove(cj)
	_ = os.WriteFile(cj, []byte(`{"require":{"php":">=8.3"}}`), 0o640)
	if got, err := env.composerPHPRequirement("shop"); err != nil || got != ">=8.3" {
		t.Fatalf("plain file: %q %v", got, err)
	}
}

// Swapping the file for a link while the helper checks it must never reveal the link's target.
func TestComposerRequirementSwapRace(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	dir := filepath.Join(f.root, appsDir, "shop")
	cj := filepath.Join(dir, "composer.json")
	secret := filepath.Join(t.TempDir(), "secret.json")
	_ = os.WriteFile(secret, []byte(`{"require":{"php":"root-only"}}`), 0o600)
	plain := filepath.Join(dir, "plain.json")
	link := filepath.Join(dir, "link.json")
	stop, done := make(chan struct{}), make(chan struct{})
	// Wait for the swapping loop to stop before the temp folders are removed; otherwise it can
	// write a file during cleanup and fail the test with "directory not empty".
	defer func() { close(stop); <-done }()
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = os.WriteFile(plain, []byte(`{"require":{"php":">=8.3"}}`), 0o640)
			_ = os.Rename(plain, cj)
			_ = os.Symlink(secret, link)
			_ = os.Rename(link, cj)
		}
	}()
	for i := 0; i < 20000; i++ {
		if got, _ := env.composerPHPRequirement("shop"); got == "root-only" {
			t.Fatalf("read the link's target after %d tries", i)
		}
	}
}
