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

// FuzzVerify signs whatever claim the fuzzer makes with the real key, so the
// checks after the signature are exercised too. Accepted operations must meet
// every documented rule. A second, unsigned dispatch must never be accepted.
func FuzzVerify(f *testing.F) {
	seedKey := make([]byte, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seedKey)
	const server = "srv_01jc0000000000000000000001"
	now := time.Date(2026, 11, 8, 12, 1, 0, 0, time.UTC)
	good := `{"v":1,"id":"op_01jc0000000000000000000001","type":"system.reboot","server_id":"` + server + `","issued_at":"2026-11-08T12:00:00Z","expires_at":"2026-11-08T12:05:00Z","timeout_seconds":30,"payload":{}}`
	f.Add(good, `{"operation":"x","signature":"","key_id":""}`)
	f.Add(strings.Replace(good, `"id"`, `"ID"`, 1), `{}`)
	f.Add(strings.Replace(good, `"payload":{}`, `"payload":[]`, 1), `{"operation":"","signature":"AAAA"}`)
	f.Add(strings.Replace(good, `"timeout_seconds":30`, `"timeout_seconds":99999`, 1), "\x00")
	f.Add(strings.Replace(good, `}`, `,"extra":1}`, 1), `{"operation":"{}","signature":"`+strings.Repeat("A", 88)+`"}`)
	f.Add(good+`{}`, `[]`)
	f.Fuzz(func(t *testing.T, claim, unsigned string) {
		v := &Verifier{Key: priv.Public().(ed25519.PublicKey), ServerID: server, Now: func() time.Time { return now },
			Known: func(typ string) bool { return typ == "system.reboot" || typ == "app.create" }}
		d, _ := json.Marshal(dispatch{Operation: claim, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(claim)))})
		op, err := v.Verify(d)
		if err == nil {
			switch {
			case op.V != 1 || !opIDRe.MatchString(op.ID) || op.ServerID != server:
				t.Fatalf("accepted %+v", op)
			case !now.Before(op.ExpiresAt) || op.IssuedAt.After(now.Add(maxClockSkew)) || op.ExpiresAt.Sub(op.IssuedAt) > MaxLifetime:
				t.Fatalf("accepted times %v %v", op.IssuedAt, op.ExpiresAt)
			case op.TimeoutSeconds < 1 || op.TimeoutSeconds > MaxTimeoutSeconds:
				t.Fatalf("accepted timeout %d", op.TimeoutSeconds)
			case op.Type != "system.reboot" && op.Type != "app.create":
				t.Fatalf("accepted type %q", op.Type)
			case len(op.Payload) == 0 || op.Payload[0] != '{' || !json.Valid(op.Payload):
				t.Fatalf("accepted payload %q", op.Payload)
			case string(op.Raw) != string(d):
				t.Fatal("raw dispatch changed")
			}
		} else if r, ok := err.(*Rejected); !ok || (r.ID != "" && !opIDRe.MatchString(r.ID)) {
			t.Fatalf("bad rejection %v", err)
		}
		// Anything not signed by the key is refused.
		if op, err := v.Verify([]byte(unsigned)); err == nil {
			t.Fatalf("unsigned dispatch accepted: %+v", op)
		}
	})
}

// FuzzParsePublicKey: only 32-byte keys pass.
func FuzzParsePublicKey(f *testing.F) {
	f.Add(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	f.Add("AAAA")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		if k, err := ParsePublicKey(s); err == nil && len(k) != ed25519.PublicKeySize {
			t.Fatalf("key of %d bytes accepted", len(k))
		}
	})
}

// FuzzDispatchID: whatever comes in, the answer is "" or a well-formed operation ID (servernest.io#490).
func FuzzDispatchID(f *testing.F) {
	f.Add([]byte(`{"operation":"{\"id\":\"op_01jc0000000000000000000001\"}","signature":"","key_id":""}`))
	f.Add([]byte(`{"operation":"{\"id\":\"op_x\"}"}`))
	f.Add([]byte(`{"operation":"{}","extra":1}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if id := DispatchID(b); id != "" && !opIDRe.MatchString(id) {
			t.Fatalf("DispatchID returned %q", id)
		}
	})
}

func TestDispatchID(t *testing.T) {
	for _, tc := range []struct {
		name, in, want string
	}{
		{"signed or not, the id is read", `{"operation":"{\"id\":\"op_01jc0000000000000000000001\",\"type\":\"x\"}","signature":"bad","key_id":"k"}`, "op_01jc0000000000000000000001"},
		{"malformed id", `{"operation":"{\"id\":\"op_../../x\"}"}`, ""},
		{"upper-case id", `{"operation":"{\"id\":\"OP_01JC0000000000000000000001\"}"}`, ""},
		{"unknown dispatch field", `{"operation":"{\"id\":\"op_01jc0000000000000000000001\"}","x":1}`, ""},
		{"operation not a string", `{"operation":{"id":"op_01jc0000000000000000000001"}}`, ""},
		{"not json", `op_01jc0000000000000000000001`, ""},
		{"empty", ``, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := DispatchID([]byte(tc.in)); got != tc.want {
				t.Fatalf("DispatchID = %q, want %q", got, tc.want)
			}
		})
	}
}
