// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"servernest.io/agent/internal/config"
	"servernest.io/agent/internal/identity"
)

const sid = "srv_01jc0000000000000000000001"

func quietLog() *slog.Logger { return slog.New(slog.NewJSONHandler(io.Discard, nil)) }

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(t *testing.T) *testCA {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCA{c, key}
}

func (ca *testCA) issue(t *testing.T, tpl *x509.Certificate, pub any) []byte {
	tpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tpl.NotBefore, tpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// enroll runs identity.Init in a temp state dir and signs the CSR like dev-pki does.
func enroll(t *testing.T, ca *testCA) string {
	dir := t.TempDir()
	csrPath, err := identity.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(csrPath)
	blk, _ := pem.Decode(b)
	csr, _ := x509.ParseCertificateRequest(blk.Bytes)
	u, _ := url.Parse(identity.URIPrefix + sid)
	der := ca.issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: sid}, URIs: []*url.URL{u},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}, csr.PublicKey)
	os.WriteFile(filepath.Join(dir, identity.CrtFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(filepath.Join(dir, identity.CAFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}), 0o644)
	return dir
}

// fakeGateway records message types per connection; dropFirst closes the first session after hello.
type fakeGateway struct {
	mu        sync.Mutex
	sessions  [][]string
	dropFirst bool
	features  []string
}

func (g *fakeGateway) types() [][]string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([][]string, len(g.sessions))
	for i, s := range g.sessions {
		out[i] = append([]string(nil), s...)
	}
	return out
}

func (g *fakeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].URIs[0].String() != identity.URIPrefix+sid {
		http.Error(w, "forbidden", 403)
		return
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{subprotocol}})
	if err != nil {
		return
	}
	defer c.CloseNow()
	g.mu.Lock()
	idx := len(g.sessions)
	g.sessions = append(g.sessions, nil)
	g.mu.Unlock()
	for {
		e, err := read(r.Context(), c)
		if err != nil {
			return
		}
		g.mu.Lock()
		g.sessions[idx] = append(g.sessions[idx], e.Type)
		g.mu.Unlock()
		if e.ServerID != sid {
			c.Close(4000, "bad server id")
			return
		}
		if e.Type == "agent.hello" {
			hello := map[string]any{"session_id": "ses_test", "heartbeat_seconds": 1}
			if len(g.features) > 0 {
				hello["features"] = g.features
			}
			p, _ := json.Marshal(hello)
			b, _ := json.Marshal(envelope{V: "1", ID: "msg_gateway1", Type: "gateway.hello", ServerID: sid,
				TS: time.Now(), Seq: 1, CorrelationID: e.ID, Payload: p})
			c.Write(r.Context(), websocket.MessageText, b)
			if idx == 0 && g.dropFirst {
				c.Close(websocket.StatusGoingAway, "test drop")
				return
			}
		}
	}
}

func startGateway(t *testing.T, ca *testCA, g http.Handler) string {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der := ca.issue(t, &x509.Certificate{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}, &key.PublicKey)
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	srv := httptest.NewUnstartedServer(g)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return "wss://" + strings.TrimPrefix(srv.URL, "https://") + "/v1/connect"
}

func newAgent(dir, gw string) *Agent {
	cfg := config.Defaults()
	cfg.StateDir, cfg.GatewayURL = dir, gw
	a := New(cfg, quietLog())
	a.backoffMin, a.backoffMax = 10*time.Millisecond, 50*time.Millisecond
	a.inventory = func(context.Context) any { return map[string]string{"hostname": "test"} }
	return a
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRunFailsWhenNotEnrolled(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	if err := New(cfg, quietLog()).Run(context.Background()); err == nil || !strings.Contains(err.Error(), "not enrolled") {
		t.Fatalf("got %v", err)
	}
}

func TestSessionHelloInventoryHeartbeatGoodbye(t *testing.T) {
	ca := newCA(t)
	g := &fakeGateway{}
	a := newAgent(enroll(t, ca), startGateway(t, ca, g))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()

	waitFor(t, func() bool { s := g.types(); return len(s) == 1 && len(s[0]) >= 3 }) // hello, inventory, heartbeat
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
	waitFor(t, func() bool { s := g.types()[0]; return s[len(s)-1] == "agent.goodbye" })
	s := g.types()[0]
	if s[0] != "agent.hello" || s[1] != "agent.inventory" || s[2] != "agent.heartbeat" {
		t.Fatalf("message order: %v", s)
	}
}

func TestMetricsOnlyWhenGatewayListsThem(t *testing.T) {
	for _, feats := range [][]string{nil, {"metrics"}} {
		ca := newCA(t)
		g := &fakeGateway{features: feats}
		a := newAgent(enroll(t, ca), startGateway(t, ca, g))
		a.metrics, a.metricsEvery = func(context.Context) any { return map[string]int{"cpu_pct": 1} }, 20*time.Millisecond
		ctx, cancel := context.WithCancel(context.Background())
		go a.Run(ctx)
		waitFor(t, func() bool { s := g.types(); return len(s) == 1 && len(s[0]) >= 4 })
		time.Sleep(100 * time.Millisecond)
		cancel()
		got := slices.Contains(g.types()[0], "agent.metrics")
		if got != (feats != nil) {
			t.Fatalf("features %v: metrics sent = %v (%v)", feats, got, g.types()[0])
		}
	}
}

func TestReconnectsAfterDrop(t *testing.T) {
	ca := newCA(t)
	g := &fakeGateway{dropFirst: true}
	a := newAgent(enroll(t, ca), startGateway(t, ca, g))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	waitFor(t, func() bool { s := g.types(); return len(s) >= 2 && len(s[1]) >= 2 })
}

func TestIdentityInitKeepsKey(t *testing.T) {
	dir := t.TempDir()
	if _, err := identity.Init(dir); err != nil {
		t.Fatal(err)
	}
	k1, _ := os.ReadFile(filepath.Join(dir, identity.KeyFile))
	if _, err := identity.Init(dir); err != nil {
		t.Fatal(err)
	}
	k2, _ := os.ReadFile(filepath.Join(dir, identity.KeyFile))
	if string(k1) != string(k2) {
		t.Fatal("Init replaced the private key")
	}
	st, _ := os.Stat(filepath.Join(dir, identity.KeyFile))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %o", st.Mode().Perm())
	}
}

func TestHeartbeatReportsHelper(t *testing.T) {
	a := newAgent(t.TempDir(), "wss://127.0.0.1:1/v1/connect")
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	a.now = func() time.Time { return now }
	var down error
	a.helperPing = func(context.Context) error { return down }

	hb := a.heartbeat(context.Background())
	if hb["helper_ok"] != true || hb["helper_down_since"] != nil {
		t.Fatalf("helper up: %v", hb)
	}
	down = errors.New("the ServerNest helper is not running")
	hb = a.heartbeat(context.Background())
	if hb["helper_ok"] != false || hb["helper_down_since"] != "2026-11-10T12:00:00Z" {
		t.Fatalf("helper down: %v", hb)
	}
	now = now.Add(time.Minute) // the start time is kept while it stays down
	if hb = a.heartbeat(context.Background()); hb["helper_down_since"] != "2026-11-10T12:00:00Z" {
		t.Fatalf("still down: %v", hb)
	}
	down = nil
	if hb = a.heartbeat(context.Background()); hb["helper_ok"] != true || hb["helper_down_since"] != nil || !a.helperDownSince.IsZero() {
		t.Fatalf("back: %v", hb)
	}
	if _, ok := hb["uptime_seconds"]; !ok {
		t.Fatalf("uptime missing: %v", hb)
	}
}

func TestHeartbeatSaysNothingWhileStopping(t *testing.T) {
	a := newAgent(t.TempDir(), "wss://127.0.0.1:1/v1/connect")
	a.helperPing = func(context.Context) error { return errors.New("stopped") }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if hb := a.heartbeat(ctx); hb["helper_ok"] != nil {
		t.Fatalf("got %v", hb)
	}
}

// A message sent as the agent is told to stop must not close the connection: the websocket library closes it
// when a write's context is cancelled, and then the goodbye after it was lost (flaky
// TestSessionHelloInventoryHeartbeatGoodbye, 2026-11-17). Deterministic: the context is cancelled before the send.
func TestSendWhileStoppingKeepsConnectionForGoodbye(t *testing.T) {
	got := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		for {
			e, err := read(r.Context(), c)
			if err != nil {
				return
			}
			got <- e.Type
		}
	}))
	t.Cleanup(srv.Close)
	c, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	s := &session{c: c, serverID: sid}

	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.send(stopped, "agent.heartbeat", map[string]int{}); err != nil {
		t.Fatalf("a send while stopping failed (and closed the connection): %v", err)
	}
	if _, err := s.send(context.Background(), "agent.goodbye", map[string]string{"reason": "agent stopping"}); err != nil {
		t.Fatalf("goodbye after it failed: %v", err)
	}
	for _, want := range []string{"agent.heartbeat", "agent.goodbye"} {
		select {
		case typ := <-got:
			if typ != want {
				t.Fatalf("got %s, want %s", typ, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s never arrived", want)
		}
	}
}
