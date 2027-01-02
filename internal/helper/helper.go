// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

// Package helper is the small root service that makes approved changes on
// the server. The agent stays unprivileged and forwards signed operations
// here over a local Unix socket.
//
// Defence in depth: the helper only accepts connections from the agent's
// user (peer credentials), verifies the API signature again with its own
// root-owned copy of the key and server ID, keeps its own replay journal,
// and runs a fixed list of typed actions with fixed arguments (no shell).
package helper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"servernest.io/agent/internal/ops"
)

const maxRequest = 64 << 10

// Request is what the agent sends: the exact dispatch payload from the gateway.
type Request struct {
	Dispatch json.RawMessage `json:"dispatch,omitempty"`
	// Confirm keeps a firewall change that waits for its check (see firewall.go). It needs the
	// one-time token the helper returned for that change, so only the caller that ran it can confirm.
	Confirm *ConfirmRequest `json:"confirm,omitempty"`
	// Ping only asks "are you there?". It runs nothing and needs no signature.
	Ping bool `json:"ping,omitempty"`
}

// ConfirmRequest names the pending change and its token.
type ConfirmRequest struct {
	Operation string `json:"operation"`
	Token     string `json:"token"`
}

// Response is what the helper answers.
type Response struct {
	Status string          `json:"status"` // succeeded | failed | rejected
	Output any             `json:"output,omitempty"`
	Error  *ResponseError  `json:"error,omitempty"`
	Raw    json.RawMessage `json:"-"`
}

type ResponseError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Server accepts requests from one Unix user.
type Server struct {
	Socket    string
	AgentUID  int
	AgentGID  int
	Verifier  *ops.Verifier
	Handlers  map[string]ops.Handler
	Confirm   func(ctx context.Context, opID, token string) (any, error) // nil refuses confirmations
	Log       *slog.Logger
	DrainTime time.Duration // 0: DefaultDrainTime
	sem       chan struct{}
	// readTimeout and maxConns are 0 in production (DefaultReadTimeout, DefaultMaxConns); tests set them.
	readTimeout time.Duration
	maxConns    int
	conns       chan struct{}
	lastRefusal time.Time // when a refused connection was last logged (Serve's loop only)
	listening   chan struct{}
	running     atomic.Bool // a change holds the one-at-a-time lock
	// Changes, when set, remembers when ServerNest's own changes ran, so website file alerts
	// (filewatch.go) don't report the files a deploy, restore or install wrote.
	Changes *ChangeWindows
}

// Busy reports whether a change is running now (used to keep checks for new commits apart from it).
func (s *Server) Busy() bool { return s.running.Load() }

// DefaultReadTimeout is how long a new connection has to send its request. A signed operation's
// own time limit applies only once it is accepted, so idle connections can't pile up for hours
// (servernest.io#520).
const DefaultReadTimeout = 10 * time.Second

// DefaultMaxConns caps open connections. The agent runs one operation at a time and adds at most a
// heartbeat ping and a firewall confirmation, so it never needs more than a few (servernest.io#520).
const DefaultMaxConns = 32

// DefaultDrainTime is how long a running change may finish after a stop request. TimeoutStopSec in the unit must be longer.
const DefaultDrainTime = 10 * time.Minute

// Serve listens until ctx ends.
func (s *Server) Serve(ctx context.Context) error {
	s.sem = make(chan struct{}, 1) // one change at a time
	if s.readTimeout <= 0 {
		s.readTimeout = DefaultReadTimeout
	}
	if s.maxConns <= 0 {
		s.maxConns = DefaultMaxConns
	}
	s.conns = make(chan struct{}, s.maxConns)
	dir := filepath.Dir(s.Socket)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	// Stays root:root. With another group, systemd resets owners inside this folder on the
	// next start, SELinux refuses that, and the helper can't start. Files keep the agent's group.
	if err := os.Chown(dir, 0, 0); err != nil && os.Geteuid() == 0 {
		return err
	}
	_ = os.Chmod(dir, 0o711) // the agent can pass through but not list it
	s.restoreResultAccess()
	_ = os.Remove(s.Socket)
	ln, err := net.Listen("unix", s.Socket)
	if err != nil {
		return err
	}
	defer ln.Close()
	if err := os.Chmod(s.Socket, 0o660); err != nil { // #nosec G302 -- the socket must be writable by the agent group; other users get nothing
		return err
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(s.Socket, 0, s.AgentGID); err != nil {
			return err
		}
	}
	if s.listening != nil {
		close(s.listening)
	}
	// When asked to stop, take no new work but let a running change finish, so a restart
	// can't leave an app or a package half done.
	grace := s.DrainTime
	if grace <= 0 {
		grace = DefaultDrainTime
	}
	workCtx, stopWork := context.WithCancel(context.WithoutCancel(ctx))
	defer stopWork()
	go func() {
		<-ctx.Done()
		ln.Close()
		t := time.NewTimer(grace)
		defer t.Stop()
		select {
		case <-t.C:
			stopWork()
		case <-workCtx.Done():
		}
	}()
	s.Log.Info("helper listening", "socket", s.Socket)
	var running sync.WaitGroup
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil {
				continue
			}
			drained := make(chan struct{})
			go func() { running.Wait(); close(drained) }()
			select {
			case <-drained:
			case <-time.After(grace + 5*time.Second):
			}
			return nil
		}
		select {
		case s.conns <- struct{}{}:
		default:
			// Over the cap: close at once. Log at most once a minute, so a flood can't fill the journal.
			c.Close()
			if time.Since(s.lastRefusal) > time.Minute {
				s.lastRefusal = time.Now()
				s.Log.Warn("helper: too many open connections, refusing new ones", "limit", s.maxConns)
			}
			continue
		}
		running.Add(1)
		go func() {
			defer running.Done()
			defer func() { <-s.conns }()
			s.handle(ctx, workCtx, c.(*net.UnixConn))
		}()
	}
}

func peerUID(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return -1, err
	}
	var cred *syscall.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return -1, err
	}
	if serr != nil {
		return -1, serr
	}
	return int(cred.Uid), nil
}

// handle answers one request. ctx ends when the helper is asked to stop; work ends only after the grace time.
func (s *Server) handle(ctx, work context.Context, c *net.UnixConn) {
	defer c.Close()
	uid, err := peerUID(c)
	if err != nil || (uid != s.AgentUID && uid != 0) {
		s.Log.Warn("helper: connection refused", "uid", uid)
		return
	}
	// Only a short time to send the request; the work's own limit is set once it is accepted.
	_ = c.SetDeadline(time.Now().Add(s.readTimeout))
	var req Request
	dec := json.NewDecoder(io.LimitReader(c, maxRequest))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || extraAfterRequest(dec, c) {
		writeResp(c, Response{Status: "rejected", Error: &ResponseError{"BAD_REQUEST", "malformed request"}})
		return
	}
	if req.Ping {
		if len(req.Dispatch) != 0 || req.Confirm != nil {
			writeResp(c, Response{Status: "rejected", Error: &ResponseError{"BAD_REQUEST", "malformed request"}})
			return
		}
		writeResp(c, Response{Status: "succeeded"})
		return
	}
	if req.Confirm != nil {
		s.confirm(work, c, req)
		return
	}
	op, err := s.Verifier.Verify(req.Dispatch)
	if err != nil {
		var rj *ops.Rejected
		msg := err.Error()
		if errors.As(err, &rj) {
			msg = rj.Reason
		}
		s.Log.Warn("helper: operation refused", "reason", msg)
		writeResp(c, Response{Status: "rejected", Error: &ResponseError{"REJECTED", msg}})
		return
	}
	select {
	case s.sem <- struct{}{}:
		s.running.Store(true)
		defer func() { s.running.Store(false); <-s.sem }()
	case <-ctx.Done():
		return
	}
	log := s.Log.With("operation_id", op.ID, "type", op.Type)
	log.Info("helper: running privileged operation")
	// Finish a little before the agent stops waiting, so the answer is always delivered.
	limit := time.Duration(op.TimeoutSeconds)*time.Second - 5*time.Second
	if limit < time.Second {
		limit = time.Second
	}
	// Accepted: the connection now lives as long as the operation may run, plus time to answer.
	_ = c.SetDeadline(time.Now().Add(limit + 2*time.Minute))
	rctx, cancel := context.WithTimeout(work, limit)
	rctx, notes := withSiteNotes(rctx)
	started := time.Now()
	out, err := s.Handlers[op.Type](rctx, op)
	cancel()
	// Default-site warnings (servernest.io#292): into the log, and with the result to the server page.
	if list, set := notes.result(); set {
		for _, w := range list {
			log.Warn("helper: default site for unknown names", "warning", w)
		}
		if err == nil {
			out = withDefaultSite(out, list)
		}
	}
	if s.Changes != nil && !strings.HasSuffix(op.Type, ".status") {
		s.Changes.Add(started, time.Now())
	}
	// The agent may have restarted while this ran. Keep the result so it can still be reported.
	answer := func(r Response) {
		if werr := writeResp(c, r); werr != nil {
			if serr := s.saveResult(op.ID, started, r); serr != nil {
				log.Warn("helper: could not save the result", "error", serr.Error())
			}
		}
	}
	if err != nil && rctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("this took too long and was stopped (%v)", err)
	}
	if err != nil {
		log.Warn("helper: operation failed", "error", err.Error())
		answer(Response{Status: "failed", Error: &ResponseError{"FAILED", err.Error()}})
		return
	}
	log.Info("helper: operation succeeded")
	answer(Response{Status: "succeeded", Output: out})
}

// confirm handles a firewall confirmation. It changes nothing new: it only keeps a change that a signed operation made.
func (s *Server) confirm(ctx context.Context, c io.Writer, req Request) {
	if s.Confirm == nil || len(req.Dispatch) != 0 || len(req.Confirm.Token) != 64 || len(req.Confirm.Operation) > 40 {
		writeResp(c, Response{Status: "rejected", Error: &ResponseError{"BAD_REQUEST", "malformed confirmation"}})
		return
	}
	select {
	case s.sem <- struct{}{}:
		s.running.Store(true)
		defer func() { s.running.Store(false); <-s.sem }()
	case <-ctx.Done():
		return
	}
	if dc, ok := c.(interface{ SetDeadline(time.Time) error }); ok {
		_ = dc.SetDeadline(time.Now().Add(3 * time.Minute)) // the minute below, plus time to answer
	}
	rctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, err := s.Confirm(rctx, req.Confirm.Operation, req.Confirm.Token)
	if err != nil {
		s.Log.Warn("helper: firewall confirmation failed", "operation_id", req.Confirm.Operation, "error", err.Error())
		writeResp(c, Response{Status: "failed", Error: &ResponseError{"FAILED", err.Error()}})
		return
	}
	s.Log.Info("helper: firewall change confirmed", "operation_id", req.Confirm.Operation)
	writeResp(c, Response{Status: "succeeded", Output: out})
}

// ConfirmCall asks the helper to keep a pending firewall change.
func ConfirmCall(ctx context.Context, socket, opID, token string) error {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return fmt.Errorf("the ServerNest helper is not running (%w)", err)
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	b, _ := json.Marshal(Request{Confirm: &ConfirmRequest{Operation: opID, Token: token}})
	if _, err := c.Write(b); err != nil {
		return err
	}
	line, err := bufio.NewReader(io.LimitReader(c, maxRequest)).ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("no answer from the helper: %w", err)
	}
	var r Response
	if err := json.Unmarshal(line, &r); err != nil {
		return err
	}
	if r.Status != "succeeded" {
		if r.Error != nil {
			return errors.New(r.Error.Message)
		}
		return errors.New("the helper refused the confirmation")
	}
	return nil
}

// extraAfterRequest reports whether the connection carries anything but whitespace after the one
// request (servernest.io#524). It looks at what the decoder already read and then drains what the
// client has already sent, without waiting: the agent writes its request in one Write and then only
// reads, never closing its write side, so a blocking read here would hang every real call until the
// read deadline. Bytes a client sends only after this check can't change the request, which was
// complete and is the only one this connection ever answers.
func extraAfterRequest(dec *json.Decoder, c *net.UnixConn) bool {
	if b, _ := io.ReadAll(dec.Buffered()); !onlySpace(b) {
		return true
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return true
	}
	buf := make([]byte, 4096)
	extra := false
	total := 0
	rerr := raw.Read(func(fd uintptr) bool {
		for total <= maxRequest {
			n, _, err := syscall.Recvfrom(int(fd), buf, syscall.MSG_DONTWAIT)
			if err == syscall.EINTR {
				continue
			}
			if n <= 0 || err != nil {
				return true // EAGAIN: nothing more sent yet; 0: the client closed its side
			}
			total += n
			if !onlySpace(buf[:n]) {
				extra = true
				return true
			}
		}
		extra = true // more than a request's worth of padding
		return true
	})
	return extra || rerr != nil
}

// onlySpace reports whether b holds JSON whitespace only.
func onlySpace(b []byte) bool {
	return len(bytes.Trim(b, " \t\r\n")) == 0
}

func writeResp(w io.Writer, r Response) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// Ping checks that the helper is running and answering. Any well-formed answer counts,
// so an older helper that does not know "ping" (and refuses it) still counts as running.
func Ping(ctx context.Context, socket string) error {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return fmt.Errorf("the ServerNest helper is not running (%w)", err)
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if _, err := c.Write([]byte(`{"ping":true}`)); err != nil {
		return fmt.Errorf("the ServerNest helper is not answering (%w)", err)
	}
	line, err := bufio.NewReader(io.LimitReader(c, 4096)).ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("the ServerNest helper is not answering (%w)", err)
	}
	var r Response
	if err := json.Unmarshal(line, &r); err != nil || r.Status == "" {
		return errors.New("the ServerNest helper sent an invalid answer")
	}
	return nil
}

// Call sends one dispatch to the helper and waits for the answer.
func Call(ctx context.Context, socket string, dispatch json.RawMessage) (*Response, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, fmt.Errorf("the ServerNest helper is not running (%w)", err)
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	b, _ := json.Marshal(Request{Dispatch: dispatch})
	if _, err := c.Write(b); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(io.LimitReader(c, maxRequest)).ReadBytes('\n')
	if err != nil {
		return nil, fmt.Errorf("the ServerNest service on this server stopped during this change, so it may not have finished. Please try again (%w)", err)
	}
	var r Response
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, err
	}
	r.Raw = line
	return &r, nil
}

// CheckRootOwned refuses files that a non-root user could have changed.
func CheckRootOwned(path string) error {
	fi, err := os.Lstat(path) // #nosec G703 -- this is the guard: metadata only, no link followed; callers pass fixed paths
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s must be a regular file owned by root and not writable by others", path)
	}
	return nil
}
