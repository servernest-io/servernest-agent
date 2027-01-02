// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

// Package ops checks and runs operations sent by the control plane.
//
// Every operation is signed by the API with Ed25519. The gateway only passes
// it along, so a compromised gateway still cannot make the agent do anything.
// Before running, the agent checks: signature, server ID, expiry, a known
// type, and that the same operation ID never runs twice (local journal).
package ops

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// PublicKeyFile holds the control plane's operation key (base64, 32 bytes).
const PublicKeyFile = "ops-signing.pub"

var opIDRe = regexp.MustCompile(`^op_[0-9a-hjkmnp-tv-z]{26}$`)

// ValidID says whether id has the form of an operation ID.
func ValidID(id string) bool { return opIDRe.MatchString(id) }

// MaxLifetime caps ExpiresAt - IssuedAt. The API issues operations for 300 seconds (plus a short
// hold for visual checks, re-issued when sent) and the signer refuses more than 15 minutes, so an
// hour never refuses a real operation. It also bounds how long the replay journal keeps an entry
// (servernest.io#520).
const MaxLifetime = time.Hour

// maxClockSkew tolerates small clock differences between API and server.
const maxClockSkew = 5 * time.Minute

// Operation is the signed claim created by the API.
type Operation struct {
	V              int             `json:"v"`
	ID             string          `json:"id"`
	Type           string          `json:"type"`
	ServerID       string          `json:"server_id"`
	IssuedAt       time.Time       `json:"issued_at"`
	ExpiresAt      time.Time       `json:"expires_at"`
	TimeoutSeconds int             `json:"timeout_seconds"`
	Payload        json.RawMessage `json:"payload"`

	// Raw is the full signed dispatch, kept so it can be passed to the helper unchanged.
	Raw json.RawMessage `json:"-"`
}

type dispatch struct {
	Operation string `json:"operation"`
	Signature string `json:"signature"`
	KeyID     string `json:"key_id"`
}

// Rejected explains why an operation was not run. ID is set when the claim
// could be read (so the API can be told), even if it was not trusted.
type Rejected struct {
	ID     string
	Reason string
}

func (r *Rejected) Error() string { return "operation rejected: " + r.Reason }

// Verifier checks dispatched operations for one server.
type Verifier struct {
	Key      ed25519.PublicKey
	ServerID string
	Known    func(typ string) bool
	Journal  *Journal
	Now      func() time.Time
}

// LoadPublicKey reads the key saved at enrollment.
func LoadPublicKey(stateDir string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, PublicKeyFile))
	if err != nil {
		return nil, err
	}
	return ParsePublicKey(strings.TrimSpace(string(b)))
}

// MaxTimeoutSeconds is the longest an operation may run (backups of large servers need hours).
const MaxTimeoutSeconds = 4 * 3600

// LoadPublicKeyFile reads a key from an explicit path (used by the helper).
func LoadPublicKeyFile(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePublicKey(strings.TrimSpace(string(b)))
}

// ParsePublicKey decodes a base64 Ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("invalid operation public key")
	}
	return ed25519.PublicKey(raw), nil
}

// Verify returns the operation if it may run, or a *Rejected error.
func (v *Verifier) Verify(payload []byte) (*Operation, error) {
	var d dispatch
	if err := strictDecode(payload, &d); err != nil || d.Operation == "" {
		return nil, &Rejected{Reason: "malformed dispatch"}
	}
	id := peekID(d.Operation)
	reject := func(format string, a ...any) error { return &Rejected{ID: id, Reason: fmt.Sprintf(format, a...)} }

	if len(v.Key) != ed25519.PublicKeySize {
		return nil, reject("this agent has no operation key; enroll it again")
	}
	sig, err := base64.StdEncoding.DecodeString(d.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(v.Key, []byte(d.Operation), sig) {
		return nil, reject("bad signature")
	}

	var op Operation
	if err := strictDecode([]byte(d.Operation), &op); err != nil {
		return nil, reject("malformed operation")
	}
	now := v.Now()
	switch {
	case op.V != 1:
		return nil, reject("unsupported operation version")
	case !opIDRe.MatchString(op.ID):
		return nil, reject("bad operation id")
	case op.ServerID != v.ServerID:
		return nil, reject("operation is for another server")
	case !now.Before(op.ExpiresAt):
		return nil, reject("operation expired")
	case op.IssuedAt.After(now.Add(maxClockSkew)):
		return nil, reject("operation issued in the future (check the server clock)")
	case !op.ExpiresAt.After(op.IssuedAt) || op.ExpiresAt.Sub(op.IssuedAt) > MaxLifetime:
		return nil, reject("operation lifetime too long")
	case op.TimeoutSeconds < 1 || op.TimeoutSeconds > MaxTimeoutSeconds:
		return nil, reject("bad timeout")
	case v.Known == nil || !v.Known(op.Type):
		return nil, reject("unknown operation type %q", op.Type)
	}
	if len(op.Payload) == 0 || op.Payload[0] != '{' {
		return nil, reject("payload must be an object")
	}
	if v.Journal != nil {
		fresh, err := v.Journal.Record(op.ID, op.ExpiresAt)
		if err != nil {
			return nil, reject("could not write the operation journal")
		}
		if !fresh {
			return nil, reject("operation already received")
		}
	}
	op.Raw = append(json.RawMessage(nil), payload...)
	return &op, nil
}

// DispatchID returns the operation ID in a dispatch without checking its signature, or "" when
// it can't be read. It is only for telling the API about an operation that was refused before it
// was checked (the agent was busy), so the API marks it failed instead of waiting for its expiry.
// The gateway accepts such a report only for an operation it sent on this connection (servernest.io#490).
func DispatchID(payload []byte) string {
	var d dispatch
	if strictDecode(payload, &d) != nil {
		return ""
	}
	return peekID(d.Operation)
}

// strictDecode decodes exactly one JSON value from b and refuses unknown fields and anything but
// whitespace after the value. dec.More() alone is not enough: it reports false for a stray "]" or
// "}", so `{...}]` used to pass (servernest.io#524).
func strictDecode(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// peekID reads the claimed id without trusting it, for error reports.
func peekID(claim string) string {
	var c struct {
		ID string `json:"id"`
	}
	if json.Unmarshal([]byte(claim), &c) != nil || !opIDRe.MatchString(c.ID) {
		return ""
	}
	return c.ID
}
