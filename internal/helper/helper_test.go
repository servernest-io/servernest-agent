// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

const srvID = "srv_01jc0000000000000000000001"

var now = time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)

type call struct {
	name string
	args []string
}

// fakeExec records calls; fail lists "name arg0" prefixes that should fail.
func fakeExec(calls *[]call, outputs map[string]string, fail map[string]bool) Exec {
	return func(_ context.Context, name string, args ...string) (string, error) {
		*calls = append(*calls, call{name, args})
		key := name + " " + strings.Join(args, " ")
		for k := range fail {
			if strings.HasPrefix(key, k) {
				return "E: boom", errors.New("exit 1")
			}
		}
		for k, v := range outputs {
			if strings.HasPrefix(key, k) {
				return v, nil
			}
		}
		return "", nil
	}
}

func op(typ, payload string) *ops.Operation {
	return &ops.Operation{ID: "op_1", Type: typ, Payload: json.RawMessage(payload)}
}

func TestReboot(t *testing.T) {
	var calls []call
	h := Actions(fakeExec(&calls, nil, nil), t.TempDir(), func() time.Time { return now })
	if _, err := h["system.reboot"](context.Background(), op("system.reboot", `{}`)); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0].name != "shutdown" || calls[0].args[0] != "-r" || calls[0].args[1] != "+1" {
		t.Fatalf("calls %v", calls)
	}
	if _, err := h["system.reboot"](context.Background(), op("system.reboot", `{"now":true}`)); err == nil {
		t.Fatal("options must be refused")
	}
}

func TestTimesyncInstallsWhenMissing(t *testing.T) {
	var calls []call
	run := fakeExec(&calls, map[string]string{"systemctl is-active chrony": "inactive"},
		map[string]bool{"systemctl cat": true})
	out, err := Actions(run, t.TempDir(), time.Now)["system.timesync.enable"](context.Background(), op("x", `{}`))
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["installed"] != true {
		t.Fatalf("out %v", out)
	}
	last := calls[len(calls)-1]
	if last.name != "timedatectl" || strings.Join(last.args, " ") != "set-ntp true" {
		t.Fatalf("last call %v", last)
	}
}

func TestTimesyncKeepsChrony(t *testing.T) {
	var calls []call
	run := fakeExec(&calls, map[string]string{"systemctl is-active chrony": "active\n"}, nil)
	out, err := Actions(run, t.TempDir(), time.Now)["system.timesync.enable"](context.Background(), op("x", `{}`))
	if err != nil || out.(map[string]any)["changed"] != false || len(calls) != 1 {
		t.Fatalf("out %v err %v calls %v", out, err, calls)
	}
}

func TestTimezone(t *testing.T) {
	zi := t.TempDir()
	_ = os.MkdirAll(filepath.Join(zi, "Europe"), 0o755)
	_ = os.WriteFile(filepath.Join(zi, "Europe", "Tirane"), []byte("TZif"), 0o644)
	var calls []call
	h := Actions(fakeExec(&calls, nil, nil), zi, time.Now)["system.timezone.set"]
	if _, err := h(context.Background(), op("x", `{"timezone":"Europe/Tirane"}`)); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls[0].args, " ") != "set-timezone Europe/Tirane" {
		t.Fatalf("calls %v", calls)
	}
	for _, bad := range []string{
		`{"timezone":"../../etc/passwd"}`, `{"timezone":"Europe/Nowhere"}`, `{"timezone":"Europe"}`,
		`{"timezone":"Europe/Tirane; reboot"}`, `{"timezone":"-h"}`, `{}`, `{"timezone":"UTC","x":1}`,
	} {
		calls = nil
		if _, err := h(context.Background(), op("x", bad)); err == nil || len(calls) != 0 {
			t.Fatalf("%s: err %v calls %v", bad, err, calls)
		}
	}
}

func signed(priv ed25519.PrivateKey, id, typ string, payload any) json.RawMessage {
	c, _ := json.Marshal(map[string]any{"v": 1, "id": id, "type": typ, "server_id": srvID,
		"issued_at": time.Now().Add(-time.Second), "expires_at": time.Now().Add(5 * time.Minute),
		"timeout_seconds": 30, "payload": payload})
	b, _ := json.Marshal(map[string]string{"operation": string(c),
		"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(priv, c)), "key_id": "k"})
	return b
}

func TestServerEndToEnd(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	j, err := ops.OpenJournal(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	var calls []call
	handlers := Actions(fakeExec(&calls, nil, nil), dir, time.Now)
	s := &Server{
		Socket:   filepath.Join(dir, "run", "helper.sock"),
		AgentUID: os.Getuid(), AgentGID: os.Getgid(),
		Verifier: &ops.Verifier{Key: pub, ServerID: srvID, Journal: j, Now: time.Now,
			Known: func(t string) bool { _, ok := handlers[t]; return ok }},
		Handlers:  handlers,
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		listening: make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx) }()
	<-s.listening

	fi, _ := os.Stat(s.Socket)
	if fi.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode %v", fi.Mode().Perm())
	}

	if err := Ping(ctx, s.Socket); err != nil {
		t.Fatalf("ping: %v", err)
	}
	if err := Ping(ctx, filepath.Join(dir, "missing.sock")); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("ping missing socket: %v", err)
	}
	good := signed(priv, "op_01jc0000000000000000000010", "system.reboot", map[string]any{})
	r, err := Call(ctx, s.Socket, good)
	if err != nil || r.Status != "succeeded" || len(calls) != 1 {
		t.Fatalf("good: %+v %v %v", r, err, calls)
	}
	// Replay of the same operation is refused.
	if r, _ := Call(ctx, s.Socket, good); r.Status != "rejected" {
		t.Fatalf("replay: %+v", r)
	}
	// Wrong key, unknown type and junk are refused without running anything.
	for name, d := range map[string]json.RawMessage{
		"wrong key": signed(other, "op_01jc0000000000000000000011", "system.reboot", map[string]any{}),
		"unknown":   signed(priv, "op_01jc0000000000000000000012", "system.shell", map[string]any{}),
		"junk":      json.RawMessage(`"hello"`),
	} {
		if r, err := Call(ctx, s.Socket, d); err != nil || r.Status != "rejected" {
			t.Fatalf("%s: %+v %v", name, r, err)
		}
	}
	// A ping runs nothing, and a ping mixed with a dispatch is refused.
	if r, err := rawCall(ctx, s.Socket, `{"ping":true,"dispatch":"x"}`); err != nil || r.Status != "rejected" {
		t.Fatalf("ping with dispatch: %+v %v", r, err)
	}
	if len(calls) != 1 {
		t.Fatalf("nothing else may run: %v", calls)
	}
}

func TestOtherUserRefused(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root is always allowed")
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	j, _ := ops.OpenJournal(dir, time.Now)
	var calls []call
	handlers := Actions(fakeExec(&calls, nil, nil), dir, time.Now)
	s := &Server{Socket: filepath.Join(dir, "h.sock"), AgentUID: os.Getuid() + 12345, AgentGID: os.Getgid(),
		Verifier: &ops.Verifier{Key: pub, ServerID: srvID, Journal: j, Now: time.Now,
			Known: func(t string) bool { _, ok := handlers[t]; return ok }},
		Handlers: handlers, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), listening: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx) }()
	<-s.listening
	if _, err := Call(ctx, s.Socket, signed(priv, "op_01jc0000000000000000000020", "system.reboot", map[string]any{})); err == nil {
		t.Fatal("a different user must get no answer")
	}
	if len(calls) != 0 {
		t.Fatal("nothing may run")
	}
}

func TestCheckRootOwned(t *testing.T) {
	f := filepath.Join(t.TempDir(), "k")
	_ = os.WriteFile(f, []byte("x"), 0o644)
	if os.Getuid() != 0 && CheckRootOwned(f) == nil {
		t.Fatal("non-root file must be refused")
	}
	if CheckRootOwned("/etc/passwd") != nil {
		t.Fatal("/etc/passwd is root-owned 0644")
	}
}

func TestRunningChangeFinishesAfterStopRequest(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	j, err := ops.OpenJournal(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	handlers := map[string]ops.Handler{"system.reboot": func(ctx context.Context, _ *ops.Operation) (any, error) {
		close(started)
		select {
		case <-release:
			return map[string]any{"done": true}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	s := &Server{Socket: filepath.Join(dir, "run", "helper.sock"), AgentUID: os.Getuid(), AgentGID: os.Getgid(),
		Verifier: &ops.Verifier{Key: pub, ServerID: srvID, Journal: j, Now: time.Now, Known: func(string) bool { return true }},
		Handlers: handlers, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), listening: make(chan struct{}), DrainTime: 5 * time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan struct{})
	go func() { _ = s.Serve(ctx); close(stopped) }()
	<-s.listening
	result := make(chan *Response, 1)
	go func() {
		r, _ := Call(context.Background(), s.Socket, signed(priv, "op_01jc0000000000000000000020", "system.reboot", map[string]any{}))
		result <- r
	}()
	<-started
	cancel() // the stop request
	select {
	case <-stopped:
		t.Fatal("stopped before the change finished")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if r := <-result; r == nil || r.Status != "succeeded" {
		t.Fatalf("result: %+v", r)
	}
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("did not stop after the change finished")
	}
}

func rawCall(ctx context.Context, socket, body string) (*Response, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if _, err := c.Write([]byte(body)); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var r Response
	return &r, json.Unmarshal(line, &r)
}

func TestPingOtherUserRefused(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root is always allowed")
	}
	dir := t.TempDir()
	s := &Server{Socket: filepath.Join(dir, "h.sock"), AgentUID: os.Getuid() + 12345, AgentGID: os.Getgid(),
		Handlers: map[string]ops.Handler{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), listening: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx) }()
	<-s.listening
	pctx, pc := context.WithTimeout(ctx, 2*time.Second)
	defer pc()
	if err := Ping(pctx, s.Socket); err == nil {
		t.Fatal("a helper that refuses the agent must not count as running")
	}
}
