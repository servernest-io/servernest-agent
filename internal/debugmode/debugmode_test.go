// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package debugmode

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestEnableDisableAndExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "debug")
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	if _, ok := Until(path, now); ok {
		t.Fatal("debug should start off")
	}
	if _, err := Enable(path, now, 30*time.Second); err == nil {
		t.Fatal("duration below MinDuration should fail")
	}
	if _, err := Enable(path, now, 25*time.Hour); err == nil {
		t.Fatal("duration above MaxDuration should fail")
	}

	until, err := Enable(path, now, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := Until(path, now.Add(10*time.Minute))
	if !ok || !got.Equal(until) {
		t.Fatalf("Until active = (%v, %v), want (%v, true)", got, ok, until)
	}
	if _, ok := Until(path, now.Add(31*time.Minute)); ok {
		t.Fatal("debug should auto-expire after 30m")
	}
	if err := Disable(path); err != nil {
		t.Fatal(err)
	}
	if err := Disable(path); err != nil {
		t.Fatalf("second Disable should be idempotent: %v", err)
	}
}

func TestWatchLevelSwitchesLiveAndExpires(t *testing.T) {
	path := filepath.Join(t.TempDir(), "debug")
	var mu sync.Mutex
	clock := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}

	lv := new(slog.LevelVar)
	lv.Set(slog.LevelInfo)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go WatchLevel(ctx, path, slog.LevelInfo, lv, 10*time.Millisecond, now)

	if _, err := Enable(path, now(), 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for lv.Level() != slog.LevelDebug && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if lv.Level() != slog.LevelDebug {
		t.Fatalf("level = %v, want Debug", lv.Level())
	}

	mu.Lock()
	clock = clock.Add(10 * time.Minute)
	mu.Unlock()
	deadline = time.Now().Add(time.Second)
	for lv.Level() != slog.LevelInfo && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if lv.Level() != slog.LevelInfo {
		t.Fatalf("level after expiry = %v, want Info", lv.Level())
	}
}

func TestSupportBundleScrubsAllCanarySecrets(t *testing.T) {
	// Split prefix literals so static secret scanners (gitleaks) do not flag synthetic test canaries.
	canaries := []string{
		"CANARY_DB_PASSWORD_9911",
		"ghp_" + "CanaryGitHubToken1234567890",
		"sk_" + "live_CanaryStripeSecret987654321",
		"SUPER_SECRET_BEARER_TOKEN_XYZ123456",
		"MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgw",
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "proc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "proc/meminfo"), []byte("MemTotal: 4096000 kB\nMemAvailable: 2048000 kB\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(t.TempDir(), "support.tar.gz")
	res, err := WriteSupportBundle(context.Background(), SupportOptions{
		OutPath:    outPath,
		DebugPath:  filepath.Join(root, "debug"),
		ServerID:   "srv_01jc0000000000000000000001",
		GatewayURL: "wss://agent.servernest.io:8443",
		Root:       root,
		Now:        time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
		Run: func(_ context.Context, name string, args ...string) (string, error) {
			if name == "journalctl" {
				return strings.Join([]string{
					`{"msg":"op","password":"` + canaries[0] + `"}`,
					"token=" + canaries[1],
					"api_key=" + canaries[2],
					"Authorization: Bearer " + canaries[3],
					"-----BEGIN PRIVATE KEY-----\n" + canaries[4] + "\n-----END PRIVATE KEY-----",
				}, "\n"), nil
			}
			return "active\nactive\n", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) < 4 {
		t.Fatalf("expected bundle files, got %v", res.Files)
	}

	// Read every file inside the tar.gz and assert ZERO canary secrets survived.
	f, err := os.Open(outPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	var allContent strings.Builder
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		allContent.WriteString(hdr.Name + ":\n")
		allContent.Write(b)
	}
	text := allContent.String()
	for _, c := range canaries {
		if strings.Contains(text, c) {
			t.Fatalf("canary secret %q leaked into support bundle!", c)
		}
	}
	if !strings.Contains(text, "srv_01jc0000000000000000000001") {
		t.Fatal("expected server_id to be preserved in meta.json")
	}
}
