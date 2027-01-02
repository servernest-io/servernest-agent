// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

// Package agent contains the long-running service loop.
//
// Keeps one outbound mTLS WebSocket session to the gateway, sends hello,
// inventory and heartbeats, reconnects with backoff, and runs signed
// operations from the control plane (see package ops).
package agent

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coder/websocket"

	"servernest.io/agent/internal/config"
	"servernest.io/agent/internal/diagnose"
	"servernest.io/agent/internal/helper"
	"servernest.io/agent/internal/identity"
	"servernest.io/agent/internal/ops"
	"servernest.io/agent/internal/version"
)

const (
	subprotocol     = "servernest.v1"
	maxMessageBytes = 64 << 10
)

type envelope struct {
	V             string          `json:"v"`
	ID            string          `json:"id"`
	Type          string          `json:"type"`
	ServerID      string          `json:"server_id"`
	TS            time.Time       `json:"ts"`
	Seq           uint64          `json:"seq"`
	CorrelationID string          `json:"correlation_id,omitempty"`
	Payload       json.RawMessage `json:"payload"`
}

type Agent struct {
	cfg        config.Config
	log        *slog.Logger
	backoffMin time.Duration
	backoffMax time.Duration
	started    time.Time
	// inventory and metrics are overridable in tests.
	inventory    func(ctx context.Context) any
	metrics      func(ctx context.Context) any // ctx ends when the agent stops
	metricsEvery time.Duration
	// handlers run operations; overridable in tests.
	handlers func(id *identity.Identity) map[string]ops.Handler
	now      func() time.Time

	verifier *ops.Verifier
	runners  map[string]ops.Handler
	// savedResults is where the helper leaves results it could not hand over.
	savedResults string
	// dl holds the operation queue and the results waiting for the gateway (servernest.io#493).
	dl *delivery
	// helperPing checks the root helper on every heartbeat; overridable in tests.
	helperPing func(ctx context.Context) error
	// helperDownSince is when the helper stopped answering; zero while it answers.
	helperDownSince time.Time
}

// helperPingTimeout keeps the check cheap: a running helper answers at once.
const helperPingTimeout = 3 * time.Second

func New(cfg config.Config, log *slog.Logger) *Agent {
	smp := newSampler() // kept across reconnects, so CPU use is measured between samples
	return &Agent{cfg: cfg, log: log, backoffMin: time.Second, backoffMax: time.Minute, started: time.Now(),
		inventory: func(ctx context.Context) any { return collectInventory(ctx, cfg.GatewayURL) },
		metrics:   func(ctx context.Context) any { return smp.sample(ctx) }, metricsEvery: time.Minute,
		handlers: func(id *identity.Identity) map[string]ops.Handler {
			h := withHelper(ops.Handlers(id.Leaf.NotAfter), cfg.HelperSocket())
			return withFirewallCheck(h, firewallCheck{
				reach: func(ctx context.Context) error { return reachGateway(ctx, cfg.GatewayURL, id) },
				confirm: func(ctx context.Context, opID, token string) error {
					return helper.ConfirmCall(ctx, cfg.HelperSocket(), opID, token)
				},
				wait: 60 * time.Second, retry: 5 * time.Second,
			})
		},
		helperPing: func(ctx context.Context) error { return helper.Ping(ctx, cfg.HelperSocket()) },
		now:        time.Now, savedResults: filepath.Join(filepath.Dir(cfg.HelperSocket()), helper.ResultsDirName)}
}

// heartbeat builds the heartbeat payload. It says whether the root helper answers, so the
// dashboard does not show a server as fine when nothing privileged can run.
func (a *Agent) heartbeat(ctx context.Context) map[string]any {
	hb := map[string]any{"uptime_seconds": int64(time.Since(a.started) / time.Second)}
	if a.helperPing == nil {
		return hb
	}
	pctx, cancel := context.WithTimeout(ctx, helperPingTimeout)
	err := a.helperPing(pctx)
	cancel()
	if ctx.Err() != nil {
		return hb // stopping: say nothing rather than report a false "down"
	}
	if err == nil {
		if !a.helperDownSince.IsZero() {
			a.log.Info("the ServerNest helper is answering again")
			a.helperDownSince = time.Time{}
		}
		hb["helper_ok"] = true
		return hb
	}
	if a.helperDownSince.IsZero() {
		a.helperDownSince = a.now().UTC()
		a.log.Warn("the ServerNest helper is not answering", "error", err.Error())
	}
	hb["helper_ok"] = false
	hb["helper_down_since"] = a.helperDownSince.Format(time.RFC3339)
	return hb
}

// Run blocks until ctx is cancelled, then returns nil after a clean shutdown.
// It returns an error only when the agent is not enrolled (no usable identity).
func (a *Agent) Run(ctx context.Context) error {
	id, err := identity.Load(a.cfg.StateDir)
	if err != nil {
		return fmt.Errorf("agent is not enrolled: %w", err)
	}
	a.log.Info("agent starting", "gateway", a.cfg.GatewayURL, "server_id", id.ServerID,
		"cert_expires", id.Leaf.NotAfter.Format(time.RFC3339))

	handlers := a.handlers(id)
	key, kerr := ops.LoadPublicKey(a.cfg.StateDir)
	if kerr != nil {
		a.log.Warn("no operation key: operations will be refused until the server is enrolled again", "error", kerr.Error())
	}
	journal, err := ops.OpenJournal(a.cfg.StateDir, a.now)
	if err != nil {
		return fmt.Errorf("open operation journal: %w", err)
	}
	a.verifier = &ops.Verifier{Key: key, ServerID: id.ServerID, Journal: journal, Now: a.now,
		Known: func(t string) bool { _, ok := handlers[t]; return ok }}
	a.runners = handlers
	a.dl = newDelivery(filepath.Join(a.cfg.StateDir, outboxDirName), a.now, a.log)
	a.dl.load()

	// The queue and the sender belong to the agent, not to one connection (servernest.io#493).
	var wg sync.WaitGroup
	wctx, wcancel := context.WithCancel(ctx)
	defer func() { wcancel(); wg.Wait() }()
	wg.Add(2)
	go func() { defer wg.Done(); a.runQueue(wctx) }()
	go func() { defer wg.Done(); a.dl.sendLoop(wctx) }()

	backoff := a.backoffMin
	for {
		began := time.Now()
		err := a.session(ctx, id)
		if ctx.Err() != nil {
			a.log.Info("agent stopping")
			return nil
		}
		if time.Since(began) > time.Minute {
			backoff = a.backoffMin // the session was healthy; start over
		}
		wait := jitter(backoff)
		a.log.Warn("gateway session ended; reconnecting", "error", errString(err), "retry_in", wait.String())
		select {
		case <-ctx.Done():
			a.log.Info("agent stopping")
			return nil
		case <-time.After(wait):
		}
		backoff = min(backoff*2, a.backoffMax)
	}
}

// jitter returns a random duration in [d/2, d].
func jitter(d time.Duration) time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(d/2)+1))
	if err != nil {
		return d
	}
	return d/2 + time.Duration(n.Int64())
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "msg_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
}

type session struct {
	c        *websocket.Conn
	serverID string
	mu       sync.Mutex // guards seq and keeps writes in order
	seq      uint64
	// Set before the session is shared, then read-only.
	recovers bool // the gateway takes operation.recovered
	acks     bool // the gateway confirms results with operation.result.ok
}

func (s *session) send(ctx context.Context, typ string, payload any) (string, error) {
	p, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	id := newID()
	b, err := json.Marshal(envelope{V: version.ProtocolVersion, ID: id, Type: typ, ServerID: s.serverID,
		TS: time.Now().UTC(), Seq: s.seq, Payload: p})
	if err != nil {
		return "", err
	}
	// The write has its own time limit and ignores ctx being cancelled: the websocket library closes the
	// whole connection when a write's context is cancelled, so an agent told to stop during a heartbeat
	// could then no longer say goodbye (seen as a flaky TestSessionHelloInventoryHeartbeatGoodbye, 2026-11-17).
	// A message already started is finished instead; the caller checks ctx afterwards.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return id, s.c.Write(wctx, websocket.MessageText, b)
}

func read(ctx context.Context, c *websocket.Conn) (*envelope, error) {
	typ, data, err := c.Read(ctx)
	if err != nil {
		return nil, err
	}
	if typ != websocket.MessageText {
		return nil, errors.New("unexpected binary message")
	}
	var e envelope
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, fmt.Errorf("bad message from gateway: %w", err)
	}
	return &e, nil
}

func (a *Agent) session(ctx context.Context, id *identity.Identity) error {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{id.Cert}, RootCAs: id.RootCAs}
	dctx, dcancel := context.WithTimeout(ctx, 15*time.Second)
	c, _, err := websocket.Dial(dctx, a.cfg.GatewayURL, &websocket.DialOptions{
		HTTPClient:   &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: http.ProxyFromEnvironment}},
		Subprotocols: []string{subprotocol},
	})
	dcancel()
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer c.CloseNow()
	c.SetReadLimit(maxMessageBytes)
	s := &session{c: c, serverID: id.ServerID}

	helloID, err := s.send(ctx, "agent.hello", map[string]string{
		"agent_version": version.Version, "protocol_version": version.ProtocolVersion,
		"os": runtime.GOOS, "arch": runtime.GOARCH,
	})
	if err != nil {
		return err
	}
	hctx, hcancel := context.WithTimeout(ctx, 10*time.Second)
	reply, err := read(hctx, c)
	hcancel()
	if err != nil {
		return fmt.Errorf("waiting for gateway.hello: %w", err)
	}
	if reply.Type != "gateway.hello" || reply.CorrelationID != helloID {
		return fmt.Errorf("unexpected handshake reply %q", reply.Type)
	}
	var gh struct {
		SessionID        string   `json:"session_id"`
		HeartbeatSeconds int      `json:"heartbeat_seconds"`
		Features         []string `json:"features"`
	}
	_ = json.Unmarshal(reply.Payload, &gh)
	every := a.cfg.Heartbeat()
	if gh.HeartbeatSeconds >= 1 && gh.HeartbeatSeconds <= 300 {
		every = time.Duration(gh.HeartbeatSeconds) * time.Second
	}
	a.log.Info("connected to gateway", "session_id", gh.SessionID, "heartbeat", every.String())

	if _, err := s.send(ctx, "agent.inventory", a.inventory(ctx)); err != nil {
		return err
	}

	// Older gateways close the connection on unknown messages.
	s.recovers = slices.Contains(gh.Features, "recovered_results")
	// Only a gateway that lists result_ack confirms results; the agent says it understands them
	// (agent.capabilities, which every gateway accepts) and then keeps each result until confirmed.
	if slices.Contains(gh.Features, "result_ack") {
		if _, err := s.send(ctx, "agent.capabilities", map[string][]string{"features": {"result_ack"}}); err != nil {
			return err
		}
		s.acks = true
	}
	if s.recovers {
		a.dl.takeHelperResults(a.savedResults)
	}
	a.dl.setCurrent(s) // also sends the results waiting from earlier connections
	defer a.dl.clearCurrent(s)

	readErr := make(chan error, 1)
	go func() { // #nosec G118 -- the loop ends when the connection closes, and session() closes it on return (CloseNow)
		for {
			e, err := read(context.Background(), c)
			if err != nil {
				readErr <- err
				return
			}
			switch e.Type {
			case "operation.dispatch":
				a.accept(s, e.Payload)
			case "operation.result.ok":
				id, err := parseResultOK(e.Payload)
				if err != nil {
					a.log.Warn("ignoring a bad result confirmation", "error", err.Error())
					continue
				}
				a.dl.confirm(id)
			default:
				a.log.Warn("ignoring unknown gateway message", "type", e.Type)
			}
		}
	}()

	t := time.NewTicker(every)
	defer t.Stop()
	// Older gateways close the connection on unknown messages, so metrics go only to gateways that list them.
	var metricsC <-chan time.Time
	if slices.Contains(gh.Features, "metrics") && a.metrics != nil && a.metricsEvery > 0 {
		a.metrics(ctx) // first sample only sets the CPU baseline
		mt := time.NewTicker(a.metricsEvery)
		defer mt.Stop()
		metricsC = mt.C
	}
	stop := func() error {
		_, _ = s.send(context.Background(), "agent.goodbye", map[string]string{"reason": "agent stopping"})
		c.Close(websocket.StatusNormalClosure, "agent stopping")
		return nil
	}
	for {
		// select picks at random when several cases are ready, so a timer that fires just as the
		// agent is told to stop could win; stopping always comes first, and always says goodbye.
		if ctx.Err() != nil {
			return stop()
		}
		select {
		case <-ctx.Done():
			return stop()
		case err := <-readErr:
			return err
		case <-metricsC:
			if _, err := s.send(ctx, "agent.metrics", a.metrics(ctx)); err != nil {
				if ctx.Err() != nil {
					return stop()
				}
				return err
			}
		case <-t.C:
			if s.recovers {
				a.dl.takeHelperResults(a.savedResults)
			}
			a.dl.kick() // results not confirmed within a minute are sent again
			if _, err := s.send(ctx, "agent.heartbeat", a.heartbeat(ctx)); err != nil {
				if ctx.Err() != nil {
					return stop()
				}
				return err
			}
			// A silent network drop can leave TCP "open" for minutes; a ping
			// with a short deadline detects it quickly.
			// Like send(): not tied to ctx. The websocket library closes the whole connection when a
			// write's context is cancelled, so a stop during the ping's write lost the goodbye (flaky
			// TestSessionHelloInventoryHeartbeatGoodbye on main 9cb2a59, 2026-11-17). A stop is
			// noticed right after the ping; at worst it waits for the 10-second limit.
			pctx, pcancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			err := c.Ping(pctx)
			pcancel()
			if err != nil && ctx.Err() == nil {
				return fmt.Errorf("gateway not responding: %w", err)
			}
		}
	}
}

// withHelper adds the privileged operation types; they are forwarded to the root helper.
func withHelper(h map[string]ops.Handler, socket string) map[string]ops.Handler {
	for _, t := range helper.Types {
		h[t] = func(ctx context.Context, op *ops.Operation) (any, error) {
			res, err := helper.Call(ctx, socket, op.Raw)
			if err != nil {
				return nil, err
			}
			if res.Status != "succeeded" {
				msg := "the helper refused this action"
				if res.Error != nil {
					msg = res.Error.Message
				}
				return nil, errors.New(msg)
			}
			return res.Output, nil
		}
	}
	return h
}

type firewallCheck struct {
	reach   func(ctx context.Context) error
	confirm func(ctx context.Context, opID, token string) error
	wait    time.Duration // how long to keep trying to reach the gateway; must stay below the helper's undo timer
	retry   time.Duration
}

// withFirewallCheck wraps the changes that can cut a server off: the firewall and SSH logins. Each one is
// kept only when this server can still open a new connection to the gateway (the SSH change also checks
// sshd, in the helper). Otherwise it does nothing, and the helper's timer puts the previous state back.
func withFirewallCheck(h map[string]ops.Handler, fc firewallCheck) map[string]ops.Handler {
	for _, t := range []struct{ typ, name string }{{"firewall.apply", "firewall"}, {"ssh.set", "SSH settings"}} {
		inner := h[t.typ]
		if inner == nil {
			continue
		}
		name := t.name
		h[t.typ] = func(ctx context.Context, op *ops.Operation) (any, error) {
			out, err := inner(ctx, op)
			if err != nil {
				return nil, err
			}
			m, ok := out.(map[string]any)
			if !ok {
				return out, nil
			}
			token, _ := m["confirm_token"].(string)
			delete(m, "confirm_token") // never leaves this server
			if token == "" {
				return m, nil
			}
			deadline := time.Now().Add(fc.wait)
			for {
				cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				err := fc.reach(cctx)
				cancel()
				if err == nil {
					break
				}
				if ctx.Err() != nil || time.Now().Add(fc.retry).After(deadline) {
					return nil, fmt.Errorf("after the change this server could not reach ServerNest (%v), so the previous %s comes back automatically within a minute", err, name)
				}
				select {
				case <-ctx.Done():
				case <-time.After(fc.retry):
				}
			}
			if err := fc.confirm(ctx, op.ID, token); err != nil {
				return nil, fmt.Errorf("the %s change could not be kept, so the previous one comes back automatically: %v", name, err)
			}
			m["confirmed"] = true
			return m, nil
		}
	}
	return h
}

// reachGateway opens a new connection to the gateway (TLS with this server's certificate, through the
// same proxy settings as the session) and makes one request. Any HTTP answer means the network path works.
func reachGateway(ctx context.Context, gatewayURL string, id *identity.Identity) error {
	u, err := url.Parse(gatewayURL)
	if err != nil {
		return err
	}
	u.Scheme, u.Path, u.RawQuery = "https", "/", ""
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{id.Cert}, RootCAs: id.RootCAs},
		Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	res, err := (&http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	return nil
}

// accept queues a dispatched operation. A repeat of one the agent already has is ignored: the
// gateway sends again what a dropped connection may have lost (servernest.io#493).
func (a *Agent) accept(s *session, payload json.RawMessage) {
	q := &queuedOp{id: ops.DispatchID(payload), payload: payload, origin: s}
	var journaled func(string) bool
	if a.verifier != nil && a.verifier.Journal != nil {
		journaled = a.verifier.Journal.Has
	}
	switch a.dl.admit(q, journaled) {
	case repeatActive:
		a.log.Info("operation received again; it runs only once", "operation_id", q.id)
	case repeatFinished:
		a.log.Info("operation received again after it ran; not run again", "operation_id", q.id)
		// The gateway forgets it on the ack; the API ignores an ack for a finished operation.
		if _, err := s.send(context.Background(), "operation.ack", map[string]string{"operation_id": q.id}); err != nil {
			a.log.Info("could not acknowledge a repeat", "operation_id", q.id, "error", err.Error())
		}
	case queueFull:
		// With the ID, so the API marks it failed now instead of waiting for it to expire (servernest.io#490).
		a.reject(q, &ops.Rejected{ID: q.id, Reason: "agent busy"})
	}
}

// runQueue runs queued operations one at a time, in order, until ctx ends.
func (a *Agent) runQueue(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case q := <-a.dl.queue:
			a.runOperation(ctx, q)
		}
	}
}

// runOperation verifies one dispatched operation, then runs it and keeps its result for the gateway.
func (a *Agent) runOperation(ctx context.Context, q *queuedOp) {
	a.dl.start(q)
	defer a.dl.stop(q)
	op, err := a.verifier.Verify(q.payload)
	if err != nil {
		a.reject(q, err)
		return
	}
	log := a.log.With("operation_id", op.ID, "type", op.Type)
	log.Info("operation started")
	if s := a.dl.originIfCurrent(q); s != nil {
		// A failed ack no longer stops the operation: its result is kept and sent later (servernest.io#493).
		if _, err := s.send(ctx, "operation.ack", map[string]string{"operation_id": op.ID}); err != nil {
			log.Info("could not report the start; the operation runs anyway", "error", err.Error())
		}
	}
	started := a.now().UTC()
	rctx, cancel := context.WithTimeout(ctx, time.Duration(op.TimeoutSeconds)*time.Second)
	out, runErr := a.runners[op.Type](rctx, op)
	cancel()
	if ctx.Err() != nil {
		// The agent is stopping. No result is kept: "cancelled" would hide the real outcome, which the
		// helper saves for its own operations and reports after the restart.
		log.Warn("operation interrupted because the agent is stopping")
		return
	}
	finished := a.now().UTC()
	// Database-browser rows carry customer data and secret-column values; they are re-runnable and
	// read once, so they never go to the on-disk outbox (servernest.io#503).
	res := opResult{OperationID: op.ID, StartedAt: &started, FinishedAt: &finished, skipDisk: strings.HasPrefix(op.Type, "db.data.")}
	if runErr == nil {
		b, err := json.Marshal(out)
		if err != nil {
			runErr = errors.New("the result could not be encoded")
		} else {
			res.Status, res.Output = "succeeded", b
			log.Info("operation succeeded")
		}
	}
	if runErr != nil {
		res.Status = "failed"
		res.Error = &resultError{Code: "FAILED", Message: runErr.Error()}
		log.Warn("operation failed", "error", runErr.Error())
	}
	a.dl.add(fitResult(res), q, false)
	a.dl.kick()
}

// reject reports a refused operation when its ID is known, and always logs it.
func (a *Agent) reject(q *queuedOp, err error) {
	var rj *ops.Rejected
	if !errors.As(err, &rj) {
		rj = &ops.Rejected{Reason: err.Error()}
	}
	a.log.Warn("operation refused", "reason", rj.Reason, "operation_id", rj.ID, "bytes", len(q.payload))
	if rj.ID == "" {
		return
	}
	a.dl.add(fitResult(opResult{OperationID: rj.ID, Status: "failed",
		Error: &resultError{Code: "REJECTED", Message: rj.Reason}}), q, false)
	a.dl.kick()
}

func collectInventory(ctx context.Context, gatewayURL string) any {
	r := diagnose.Run(ctx, "", gatewayURL)
	diskTotal, diskFree := rootDisk()
	return map[string]any{
		"hostname":      r.Hostname,
		"os_id":         r.OSID,
		"os_version":    r.OSVersion,
		"kernel":        r.Kernel,
		"architecture":  r.Architecture,
		"supported":     r.Supported,
		"cpus":          runtime.NumCPU(),
		"memory_mb":     memoryMB(),
		"disk_total_mb": diskTotal,
		"disk_free_mb":  diskFree,
		// The machine's own addresses (servernest.io#290); older agents leave this out.
		"addresses": collectAddresses(ctx, gatewayURL),
	}
}

// memoryMB returns total RAM from /proc/meminfo (0 if unknown).
func memoryMB() int64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
			kb, _ := strconv.ParseInt(f[1], 10, 64)
			return kb / 1024
		}
	}
	return 0
}

// rootDisk returns total and available MB on "/".
func rootDisk() (total, free int64) {
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) != nil {
		return 0, 0
	}
	bs := int64(st.Bsize)
	return int64(st.Blocks) * bs >> 20, int64(st.Bavail) * bs >> 20 // #nosec G115 -- disk and file sizes, never negative and far below the type limit
}
