// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

// connServer starts a helper with a short read timeout and a small connection cap (servernest.io#520).
func connServer(t *testing.T, readTimeout time.Duration, maxConns int, handlers map[string]ops.Handler) (*Server, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	j, err := ops.OpenJournal(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		Socket:   filepath.Join(dir, "h.sock"),
		AgentUID: os.Getuid(), AgentGID: os.Getgid(),
		Verifier: &ops.Verifier{Key: pub, ServerID: srvID, Journal: j, Now: time.Now,
			Known: func(t string) bool { _, ok := handlers[t]; return ok }},
		Handlers: handlers, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		listening: make(chan struct{}), readTimeout: readTimeout, maxConns: maxConns,
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = s.Serve(ctx) }()
	<-s.listening
	return s, priv
}

func dialIdle(t *testing.T, socket string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// closedWithin reports whether the helper closes c (EOF) before wait runs out.
func closedWithin(c net.Conn, wait time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(wait))
	_, err := c.Read(make([]byte, 1))
	return errors.Is(err, io.EOF)
}

func TestIdleConnectionClosedAfterReadTimeout(t *testing.T) {
	s, _ := connServer(t, 200*time.Millisecond, 0, map[string]ops.Handler{})
	c := dialIdle(t, s.Socket)
	started := time.Now()
	// The helper answers "malformed request" when the read times out, then closes.
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadAll(c); err != nil {
		t.Fatalf("an idle connection must be closed by the helper, got %v after %v", err, time.Since(started))
	}
	if d := time.Since(started); d > 2*time.Second {
		t.Fatalf("closed after %v, want about 200ms", d)
	}
}

func TestConnectionCap(t *testing.T) {
	s, _ := connServer(t, 0, 3, map[string]ops.Handler{})
	held := []net.Conn{dialIdle(t, s.Socket), dialIdle(t, s.Socket), dialIdle(t, s.Socket)}
	extra := dialIdle(t, s.Socket)
	if !closedWithin(extra, 2*time.Second) {
		t.Fatal("a connection above the cap must be closed at once")
	}
	for _, c := range held {
		if closedWithin(c, 50*time.Millisecond) {
			t.Fatal("connections within the cap must stay open")
		}
	}
	// A ping on a held slot still works.
	_ = held[0].SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := held[0].Write([]byte(`{"ping":true}`)); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(held[0]).ReadBytes('\n')
	var r Response
	if err != nil || json.Unmarshal(line, &r) != nil || r.Status != "succeeded" {
		t.Fatalf("ping on a held slot: %q %v", line, err)
	}
	// Its slot is free again once the helper closes that connection.
	held[0].Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := Ping(context.Background(), s.Socket); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("a freed slot must take a new connection: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestAcceptedDispatchOutlivesReadTimeout(t *testing.T) {
	handlers := map[string]ops.Handler{"test.slow": func(ctx context.Context, _ *ops.Operation) (any, error) {
		select {
		case <-time.After(600 * time.Millisecond):
			return map[string]any{"done": true}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	s, priv := connServer(t, 100*time.Millisecond, 0, handlers)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, err := Call(ctx, s.Socket, signed(priv, "op_01jc0000000000000000000090", "test.slow", map[string]any{}))
	if err != nil || r.Status != "succeeded" {
		t.Fatalf("a signed operation must get its own time limit, not the read timeout: %+v %v", r, err)
	}
}
