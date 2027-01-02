// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

// junkRecorder fails and records every way a handler can reach the system:
// commands (all Exec kinds), downloads, dials and the Wazuh API.
type junkRecorder struct {
	mu    sync.Mutex
	calls []string
}

func (r *junkRecorder) note(format string, a ...any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, fmt.Sprintf(format, a...))
	return errors.New("junk test: nothing may run")
}

func (r *junkRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	return nil, r.note("http %s %s", req.Method, req.URL)
}

func junkEnv(t *testing.T) (*AppEnv, *junkRecorder) {
	t.Helper()
	_, env := newFakeSys(t, true, true)
	r := &junkRecorder{}
	env.Run = func(_ context.Context, name string, args ...string) (string, error) {
		return "", r.note("run %s %v", name, args)
	}
	env.RunLarge = env.Run
	env.RunInput = func(_ context.Context, _, name string, args ...string) (string, error) {
		return "", r.note("run-input %s %v", name, args)
	}
	env.RunEnv = func(_ context.Context, _ []string, name string, args ...string) (string, error) {
		return "", r.note("run-env %s %v", name, args)
	}
	env.RunStdin = func(_ context.Context, _ []string, _ io.Reader, name string, args ...string) (string, error) {
		return "", r.note("run-stdin %s %v", name, args)
	}
	env.Stream = func(_ context.Context, _ io.Reader, _ io.Writer, _ []string, name string, args ...string) (string, error) {
		return "", r.note("stream %s %v", name, args)
	}
	env.Fetch = func(_ context.Context, url string, _ io.Writer, _ int64) error { return r.note("fetch %s", url) }
	env.Dial = func(_ context.Context, network, addr string) (net.Conn, error) {
		return nil, r.note("dial %s %s", network, addr)
	}
	env.Probe = func(_ context.Context, d string) (int, error) { return 0, r.note("probe %s", d) }
	env.Page = func(_ context.Context, d string) (int, []byte, error) { return 0, nil, r.note("page %s", d) }
	env.Health = func(_ context.Context, d, p string) (int, error) { return 0, r.note("health %s%s", d, p) }
	env.TLSProbe = func(_ context.Context, d string) error { return r.note("tls %s", d) }
	env.Resolve = func(_ context.Context, h string) ([]string, error) { return nil, r.note("resolve %s", h) }
	env.PingHelper = func(_ context.Context, s string) error { return r.note("ping %s", s) }
	env.WazuhAPI = &http.Client{Transport: r, Timeout: time.Second}
	env.WazuhAPIURL = "https://127.0.0.1:55000"
	env.Now = func() time.Time { return time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC) }
	env.UpdateWait = 0
	env.Self = "/usr/bin/servernest-helper-test"
	return env, r
}

// fileList lists everything under root, so a handler that writes before it checks shows up.
func fileList(t *testing.T, root string) string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil {
			out = append(out, p)
		}
		return nil
	})
	sort.Strings(out)
	return strings.Join(out, "\n")
}

// TestEveryHelperTypeRefusesJunkPayloads: the helper runs as root and checks each payload again,
// whatever the API sent. Every type, including the ones that take no options, must refuse an
// unknown field, a list and null, before it runs anything or writes anything (servernest.io#467).
func TestEveryHelperTypeRefusesJunkPayloads(t *testing.T) {
	_, probe := newFakeSys(t, true, true)
	types := make([]string, 0, len(Types))
	types = append(types, Types...)
	sort.Strings(types)
	if len(types) != len(allHelperHandlers(probe)) {
		t.Fatalf("%d types, %d handlers (see TestEveryHelperTypeHasAHandler)", len(types), len(allHelperHandlers(probe)))
	}
	for _, typ := range types {
		for _, payload := range []string{`{"zz":1}`, `[]`, `null`} {
			t.Run(typ+"/"+payload, func(t *testing.T) {
				env, rec := junkEnv(t)
				h := allHelperHandlers(env)[typ]
				if h == nil {
					t.Fatalf("no handler for %s", typ)
				}
				before := fileList(t, env.Root)
				op := &ops.Operation{V: 1, ID: "op_01jc0000000000000000000001", Type: typ, TimeoutSeconds: 30,
					Payload: json.RawMessage(payload)}
				var (
					out any
					err error
				)
				func() {
					defer func() {
						if p := recover(); p != nil {
							err = fmt.Errorf("panic: %v", p)
							t.Errorf("%s panicked on %s: %v", typ, payload, p)
						}
					}()
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					out, err = h(ctx, op)
				}()
				if err == nil {
					t.Errorf("%s accepted %s: %v", typ, payload, out)
				}
				if len(rec.calls) != 0 {
					t.Errorf("%s ran something for %s: %v", typ, payload, rec.calls)
				}
				if after := fileList(t, env.Root); after != before {
					t.Errorf("%s wrote files for %s:\nbefore:\n%s\nafter:\n%s", typ, payload, before, after)
				}
			})
		}
	}
}
