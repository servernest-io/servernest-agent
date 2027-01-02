// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

// TestRequestMustBeTheOnlyThingSent: the helper answers a connection only when it carries exactly one
// JSON request and nothing but whitespace after it (servernest.io#524). Before, it decoded the first
// value and ignored the rest, so `{"ping":true}garbage` got an answer.
func TestRequestMustBeTheOnlyThingSent(t *testing.T) {
	s, _ := connServer(t, 2*time.Second, 0, map[string]ops.Handler{})
	for _, tc := range []struct {
		name, tail string
		ok         bool
	}{
		{"nothing after", "", true},
		{"whitespace only", " \t\r\n ", true},
		{"newline", "\n", true},
		{"trailing ]", "]", false},
		{"trailing }", "}", false},
		{"trailing garbage", "garbage", false},
		{"garbage after a newline", "\n\x00\xff garbage", false},
		{"second request", `{"ping":true}`, false},
		{"second request after a newline", "\n{\"ping\":true}", false},
		// The decoder reads the first 512 bytes; the rest is still in the socket and must be checked too.
		{"garbage beyond the decoder's first read", strings.Repeat(" ", 600) + "x", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			r, err := rawCall(ctx, s.Socket, `{"ping":true}`+tc.tail)
			if err != nil {
				t.Fatal(err)
			}
			if tc.ok {
				if r.Status != "succeeded" {
					t.Fatalf("want the ping answered, got %+v", r)
				}
				return
			}
			if r.Status != "rejected" || r.Error == nil || r.Error.Code != "BAD_REQUEST" {
				t.Fatalf("want BAD_REQUEST, got %+v", r)
			}
		})
	}
}

// TestSignedDispatchWithTrailingDataDoesNotRun: a valid signed dispatch followed by more data is
// refused before it is checked or run.
func TestSignedDispatchWithTrailingDataDoesNotRun(t *testing.T) {
	var runs atomic.Int32
	handlers := map[string]ops.Handler{"test.count": func(context.Context, *ops.Operation) (any, error) {
		runs.Add(1)
		return map[string]any{}, nil
	}}
	s, priv := connServer(t, 2*time.Second, 0, handlers)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i, tail := range []string{"]", "}", "garbage", "\n" + `{"ping":true}`} {
		d := signed(priv, "op_01jc00000000000000000001"+string(rune('a'+i))+"0", "test.count", map[string]any{})
		r, err := rawCall(ctx, s.Socket, `{"dispatch":`+string(d)+`}`+tail)
		if err != nil || r.Status != "rejected" || r.Error == nil || r.Error.Code != "BAD_REQUEST" {
			t.Fatalf("tail %q: want BAD_REQUEST, got %+v %v", tail, r, err)
		}
	}
	if n := runs.Load(); n != 0 {
		t.Fatalf("nothing may run, ran %d times", n)
	}
}

// TestRealClientsAreNotHeld: the agent's own client functions write the request and then wait for the
// answer without closing their side. The trailing-data check must not wait for more input, or every
// call would hang until the read timeout.
func TestRealClientsAreNotHeld(t *testing.T) {
	var runs atomic.Int32
	handlers := map[string]ops.Handler{"test.count": func(context.Context, *ops.Operation) (any, error) {
		runs.Add(1)
		return map[string]any{}, nil
	}}
	s, priv := connServer(t, 10*time.Second, 0, handlers)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	if err := Ping(ctx, s.Socket); err != nil {
		t.Fatalf("ping: %v", err)
	}
	r, err := Call(ctx, s.Socket, signed(priv, "op_01jc0000000000000000000a10", "test.count", map[string]any{}))
	if err != nil || r.Status != "succeeded" || runs.Load() != 1 {
		t.Fatalf("call: %+v %v", r, err)
	}
	// ConfirmCall for an unknown change fails in the helper, but must still be answered at once.
	if err := ConfirmCall(ctx, s.Socket, "op_01jc0000000000000000000a11", strings.Repeat("0", 64)); err == nil {
		t.Fatal("confirm of an unknown change must fail")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("the clients took %v; the helper must not wait for more input", d)
	}
}
