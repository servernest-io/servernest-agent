// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package ops

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// S10 (servernest.io#385): signed operation tamper, replay, cross-server, and allowlist refusal checks.
// Every single-byte mutation of the Ed25519 signature or of the signed operation claim must be refused.

func TestS10SingleByteSignatureTamperRefused(t *testing.T) {
	v, priv := verifier(t)
	cl := claim(nil)
	sig := ed25519.Sign(priv, []byte(cl))

	for i := range sig {
		mut := append([]byte(nil), sig...)
		mut[i] ^= 0x01
		msg, err := json.Marshal(map[string]string{
			"operation": cl,
			"signature": base64.StdEncoding.EncodeToString(mut),
			"key_id":    "k",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.Verify(msg); err == nil {
			t.Fatalf("signature byte %d flip was accepted", i)
		} else {
			wantReject(t, err, "bad signature")
		}
	}
}

func TestS10SingleByteClaimTamperRefused(t *testing.T) {
	v, priv := verifier(t)
	cl := claim(map[string]any{"payload": map[string]any{"target": "web-1", "count": 1}})
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(cl)))

	for i := 0; i < len(cl); i++ {
		mut := []byte(cl)
		// Flip to a different printable ASCII byte so JSON encoding preserves the exact mutation.
		if mut[i] == 'x' {
			mut[i] = 'y'
		} else {
			mut[i] = 'x'
		}
		msg, err := json.Marshal(map[string]string{
			"operation": string(mut),
			"signature": sig,
			"key_id":    "k",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.Verify(msg); err == nil {
			t.Fatalf("claim byte %d mutation (%q -> %q) was accepted", i, cl[i], mut[i])
		} else {
			wantReject(t, err, "bad signature")
		}
	}
}

func TestS10ReplayWithDifferentPayloadSameIDRefused(t *testing.T) {
	v, priv := verifier(t)
	first := signed(t, priv, claim(map[string]any{"payload": map[string]any{"step": 1}}))
	second := signed(t, priv, claim(map[string]any{"payload": map[string]any{"step": 2}}))

	if _, err := v.Verify(first); err != nil {
		t.Fatalf("first valid operation refused: %v", err)
	}
	if _, err := v.Verify(second); err == nil {
		t.Fatal("replayed operation id with altered signed payload was accepted")
	} else {
		wantReject(t, err, "already received")
	}
}

func TestS10CrossServerAndDisallowedOpRefused(t *testing.T) {
	v, priv := verifier(t)
	cases := []struct {
		name   string
		over   map[string]any
		reason string
	}{
		{"empty server_id", map[string]any{"server_id": ""}, "another server"},
		{"different server_id", map[string]any{"server_id": "srv_01jc0000000000000000000099"}, "another server"},
		{"uppercase server_id", map[string]any{"server_id": strings.ToUpper(srv)}, "another server"},
		{"disallowed op type", map[string]any{"type": "app.delete"}, "unknown operation type"},
		{"uppercase allowed op type", map[string]any{"type": "SYSTEM.HEALTH.CHECK"}, "unknown operation type"},
		{"expired one millisecond ago", map[string]any{"expires_at": now.Add(-time.Millisecond)}, "expired"},
		{"future issued_at past skew", map[string]any{"issued_at": now.Add(maxClockSkew + time.Second)}, "future"},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			over := map[string]any{"id": opID[:len(opID)-2] + string([]byte{'a' + byte(i), '0'})}
			for k, val := range tc.over {
				over[k] = val
			}
			_, err := v.Verify(signed(t, priv, claim(over)))
			wantReject(t, err, tc.reason)
		})
	}
}
