// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package ops

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	srv  = "srv_01jc0000000000000000000001"
	opID = "op_01jc0000000000000000000001"
)

var now = time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)

func claim(over map[string]any) string {
	c := map[string]any{"v": 1, "id": opID, "type": "system.health.check", "server_id": srv,
		"issued_at": now.Add(-time.Second), "expires_at": now.Add(5 * time.Minute), "timeout_seconds": 30, "payload": map[string]any{}}
	for k, v := range over {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	b, _ := json.Marshal(c)
	return string(b)
}

func signed(t *testing.T, priv ed25519.PrivateKey, cl string) []byte {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"operation": cl, "signature": base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(cl))), "key_id": "k"})
	return b
}

func verifier(t *testing.T) (*Verifier, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	j, err := OpenJournal(t.TempDir(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	return &Verifier{Key: pub, ServerID: srv, Journal: j, Now: func() time.Time { return now },
		Known: func(typ string) bool { return typ == "system.health.check" }}, priv
}

func wantReject(t *testing.T, err error, reason string) {
	t.Helper()
	var rj *Rejected
	if !errors.As(err, &rj) || !strings.Contains(rj.Reason, reason) {
		t.Fatalf("want rejection %q, got %v", reason, err)
	}
}

func TestValidOperationIsAcceptedOnce(t *testing.T) {
	v, priv := verifier(t)
	msg := signed(t, priv, claim(nil))
	op, err := v.Verify(msg)
	if err != nil || op.ID != opID || op.Type != "system.health.check" {
		t.Fatalf("%+v %v", op, err)
	}
	_, err = v.Verify(msg)
	wantReject(t, err, "already received")
}

// TestLongestRealLifetimeAccepted: the signer's own cap (15 minutes) and a held operation's
// lifetime (300 s plus hold) still pass the helper's cap (servernest.io#520).
func TestLongestRealLifetimeAccepted(t *testing.T) {
	for i, life := range []time.Duration{300 * time.Second, 450 * time.Second, 15 * time.Minute, MaxLifetime} {
		v, priv := verifier(t)
		cl := claim(map[string]any{"id": fmt.Sprintf("op_01jc00000000000000000000%02d", 50+i),
			"issued_at": now.Add(-time.Second), "expires_at": now.Add(-time.Second + life)})
		if _, err := v.Verify(signed(t, priv, cl)); err != nil {
			t.Fatalf("lifetime %v: %v", life, err)
		}
	}
}

func TestReplayIsRefusedAfterRestart(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	clock := func() time.Time { return now }
	mk := func() *Verifier {
		j, err := OpenJournal(dir, clock)
		if err != nil {
			t.Fatal(err)
		}
		return &Verifier{Key: pub, ServerID: srv, Journal: j, Now: clock, Known: func(string) bool { return true }}
	}
	msg := signed(t, priv, claim(nil))
	if _, err := mk().Verify(msg); err != nil {
		t.Fatal(err)
	}
	_, err := mk().Verify(msg)
	wantReject(t, err, "already received")
}

func TestRejections(t *testing.T) {
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	cases := []struct {
		name, reason string
		msg          func(priv ed25519.PrivateKey) []byte
	}{
		{"signed by another key", "bad signature", func(ed25519.PrivateKey) []byte { return signed(t, other, claim(nil)) }},
		{"changed after signing", "bad signature", func(p ed25519.PrivateKey) []byte {
			b := signed(t, p, claim(nil))
			return []byte(strings.Replace(string(b), "system.health.check", "system.reboot", 1))
		}},
		{"another server", "another server", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"server_id": "srv_01jc0000000000000000000002"}))
		}},
		{"expired", "expired", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"expires_at": now.Add(-time.Second)}))
		}},
		{"from the future", "future", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"issued_at": now.Add(time.Hour)}))
		}},
		{"unknown type", "unknown operation type", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"type": "shell.exec"}))
		}},
		{"extra field", "malformed operation", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"command": "rm -rf /"}))
		}},
		{"bad timeout", "bad timeout", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"timeout_seconds": 0}))
		}},
		// servernest.io#520: the lifetime is capped here too, not only in the signer.
		{"lifetime above the cap", "lifetime too long", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"issued_at": now.Add(-time.Minute), "expires_at": now.Add(MaxLifetime)}))
		}},
		{"issued_at missing", "lifetime too long", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"issued_at": nil}))
		}},
		{"expires before issued", "lifetime too long", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"issued_at": now.Add(2 * time.Minute), "expires_at": now.Add(time.Minute)}))
		}},
		{"not json", "malformed dispatch", func(ed25519.PrivateKey) []byte { return []byte("nope") }},
		// servernest.io#467: each branch of the claim checks.
		{"version 0", "unsupported operation version", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"v": 0}))
		}},
		{"version 2", "unsupported operation version", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"v": 2}))
		}},
		{"bad op id", "bad operation id", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"id": "op_../../etc/passwd"}))
		}},
		{"op id with upper case", "bad operation id", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"id": "op_01JC0000000000000000000001"}))
		}},
		{"op id missing", "bad operation id", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"id": nil}))
		}},
		{"timeout above max", "bad timeout", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"timeout_seconds": MaxTimeoutSeconds + 1}))
		}},
		{"negative timeout", "bad timeout", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"timeout_seconds": -1}))
		}},
		{"expires exactly now", "expired", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"expires_at": now}))
		}},
		{"payload is a list", "payload must be an object", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"payload": []any{}}))
		}},
		{"payload is a string", "payload must be an object", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"payload": "x"}))
		}},
		{"payload is a number", "payload must be an object", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"payload": 1}))
		}},
		{"payload missing", "payload must be an object", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, claim(map[string]any{"payload": nil}))
		}},
		{"payload null", "payload must be an object", func(p ed25519.PrivateKey) []byte {
			return signed(t, p, strings.Replace(claim(nil), `"payload":{}`, `"payload":null`, 1))
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, priv := verifier(t)
			_, err := v.Verify(c.msg(priv))
			wantReject(t, err, c.reason)
		})
	}
}

// TestJournalWriteFailureRefuses: when the replay journal can't be written,
// the operation is refused (fail closed), and it is not remembered as seen,
// so it can run once the journal works again (servernest.io#467).
func TestJournalWriteFailureRefuses(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return now }
	j, err := OpenJournal(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	v := &Verifier{Key: pub, ServerID: srv, Journal: j, Now: clock, Known: func(string) bool { return true }}
	// The state directory is gone, so the journal's temp file can't be written (also as root).
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	msg := signed(t, priv, claim(nil))
	op, err := v.Verify(msg)
	if op != nil {
		t.Fatalf("operation accepted without a journal entry: %+v", op)
	}
	wantReject(t, err, "could not write the operation journal")
	var rj *Rejected
	if errors.As(err, &rj) && rj.ID != opID {
		t.Fatalf("rejection should name the op, got %q", rj.ID)
	}

	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(msg); err != nil {
		t.Fatalf("after the journal works again the op should run once: %v", err)
	}
	_, err = v.Verify(msg)
	wantReject(t, err, "already received")
}

func TestNoKeyMeansNoOperations(t *testing.T) {
	v, priv := verifier(t)
	v.Key = nil
	_, err := v.Verify(signed(t, priv, claim(nil)))
	wantReject(t, err, "no operation key")
}

func TestHealthCheckReport(t *testing.T) {
	files := map[string]string{
		"/proc/uptime":                  "3600.5 100.0\n",
		"/proc/loadavg":                 "0.50 0.40 0.30 1/100 1234\n",
		"/proc/meminfo":                 "MemTotal:  4096000 kB\nMemFree: 100 kB\nMemAvailable:  2048000 kB\n",
		"/proc/sys/kernel/osrelease":    "6.12.0-1-amd64\n",
		"/var/run/reboot-required":      "*** System restart required ***\n",
		"/var/run/reboot-required.pkgs": "linux-image-6.12.0-2-amd64\nlibc6\nlibc6\n$(bad)\n",
	}
	d := HealthDeps{
		ReadFile: func(p string) ([]byte, error) {
			if v, ok := files[p]; ok {
				return []byte(v), nil
			}
			return nil, errors.New("missing")
		},
		Statfs: func(string) (int64, int64, error) { return 10000, 1000, nil }, // 90% used
		Run: func(_ context.Context, name string, args ...string) (string, error) {
			if name == "systemctl" && args[0] == "is-active" {
				return "active\ninactive\ninactive\n", nil
			}
			if name == "systemctl" {
				return "nginx.service loaded failed failed A web server\n$(evil) x\n", nil
			}
			if len(args) > 0 && args[0] == "is-active" {
				return "active\ninactive\ninactive\n", nil
			}
			return "Timezone=Europe/Tirane\nNTP=yes\nNTPSynchronized=yes\n", nil
		},
		NewestKernel: func() string { return "6.12.0-1-amd64" }, // same as running
		CertExpiry:   now.Add(20 * 24 * time.Hour),
		Now:          func() time.Time { return now },
	}
	h := HealthCheck(context.Background(), d)
	if h.UptimeSeconds != 3600 || h.Load[0] != 0.5 || h.MemoryTotalMB != 4000 || h.MemoryAvailMB != 2000 {
		t.Fatalf("%+v", h)
	}
	if len(h.FailedUnits) != 1 || h.FailedUnits[0] != "nginx.service" {
		t.Fatalf("failed units %v", h.FailedUnits)
	}
	if h.Status != "warn" || h.ClockSynced == nil || !*h.ClockSynced {
		t.Fatalf("status %s, clock %v", h.Status, h.ClockSynced)
	}
	if h.Timezone != "Europe/Tirane" || h.UTCOffset != "+01:00" || h.TimeService != "systemd-timesyncd" {
		t.Fatalf("time: %q %q %q", h.Timezone, h.UTCOffset, h.TimeService)
	}
	if !h.RebootNeeded || len(h.RebootPkgs) != 2 || h.RebootPkgs[1] != "libc6" || h.Kernel != "6.12.0-1-amd64" {
		t.Fatalf("reboot: %v %v %q", h.RebootNeeded, h.RebootPkgs, h.Kernel)
	}
}

func TestNewerKernelMeansRestart(t *testing.T) {
	d := HealthDeps{
		ReadFile: func(p string) ([]byte, error) {
			if p == "/proc/sys/kernel/osrelease" {
				return []byte("6.12.0-1-amd64\n"), nil
			}
			return nil, errors.New("missing")
		},
		Statfs:       func(string) (int64, int64, error) { return 0, 0, errors.New("x") },
		Run:          func(context.Context, string, ...string) (string, error) { return "", errors.New("x") },
		NewestKernel: func() string { return "6.12.0-2-amd64" },
		Now:          func() time.Time { return now },
	}
	h := HealthCheck(context.Background(), d)
	if !h.RebootNeeded || len(h.RebootPkgs) != 1 || h.RebootPkgs[0] != "kernel 6.12.0-2-amd64" {
		t.Fatalf("%v %v", h.RebootNeeded, h.RebootPkgs)
	}
}
