// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build integration

// Wiring test: the real agent session code talks to the real gateway and signer
// binaries on 127.0.0.1, with throw-away certificates and keys made for this run.
// The API side (queueing signed operations, reading results) is played by the
// test through Redis, the same way apps/api/app/Services/Operations.php does it.
//
// Nothing privileged can run: the agent here only knows one stub operation type,
// so it never calls the root helper, and the test does not need root.
//
//	REDIS_ADDR=127.0.0.1:6379 go test -tags integration -race -run TestWiring ./internal/agent/
//
// Set GATEWAY_BIN and SIGNER_BIN to use binaries that are already built;
// otherwise the test builds them from ../agent-gateway and ../signer.
package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"servernest.io/agent/internal/config"
	"servernest.io/agent/internal/identity"
	"servernest.io/agent/internal/ops"
)

// wiringRedisDB keeps this test away from the databases other tests use (the gateway store tests use 13).
const wiringRedisDB = 12

// The only operation type the test agent knows. Its handler is a stub.
const wiringOpType = "system.health.check"

func TestWiring(t *testing.T) {
	redisAddr := os.Getenv("REDIS_ADDR")
	if redisAddr == "" {
		t.Skip("REDIS_ADDR not set")
	}
	r := newWiringRig(t, redisAddr)

	t.Run("agent connects and sends heartbeats", func(t *testing.T) {
		r.waitOnline(t, r.good.serverID)
		ev := r.waitEvent(t, func(e wiringEvent) bool { return e.Type == "connected" && e.ServerID == r.good.serverID })
		if !strings.Contains(ev.Data, `"agent_version"`) {
			t.Errorf("connected event has no agent version: %s", ev.Data)
		}
		r.waitEvent(t, func(e wiringEvent) bool {
			return e.Type == "inventory" && e.ServerID == r.good.serverID && strings.Contains(e.Data, "wiring-test")
		})
		r.waitEvent(t, func(e wiringEvent) bool {
			return e.Stream == "sn:agent-metrics" && e.Type == "metrics" && e.ServerID == r.good.serverID
		})

		// Heartbeats refresh the presence key and carry the helper state.
		first := r.presence(t, r.good.serverID)
		pollUntil(t, 10*time.Second, "presence last_seen to move forward", func() bool {
			p := r.presence(t, r.good.serverID)
			return p.LastSeen.After(first.LastSeen) && p.HelperOK != nil && *p.HelperOK
		})
	})

	t.Run("signed operation runs and the result comes back", func(t *testing.T) {
		before := r.calls.Load()
		opID := r.sendOp(t, r.signedOp(t, r.good.serverID))
		res := r.waitResult(t, opID)
		if res.Status != "succeeded" || !strings.Contains(string(res.Output), `"stub":true`) {
			t.Fatalf("result = %+v, output %s", res, res.Output)
		}
		r.waitEvent(t, func(e wiringEvent) bool { return e.Type == "operation.dispatched" && strings.Contains(e.Data, opID) })
		r.waitEvent(t, func(e wiringEvent) bool { return e.Type == "operation.ack" && strings.Contains(e.Data, opID) })
		if got := r.calls.Load() - before; got != 1 {
			t.Fatalf("handler ran %d times, want 1", got)
		}
		r.lastGood = r.lastSent
	})

	t.Run("bad operations are refused and not run", func(t *testing.T) {
		_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
		cases := []struct {
			name, reason string
			dispatch     func(t *testing.T) []byte
		}{
			{"tampered claim", "bad signature", func(t *testing.T) []byte {
				claim, sig := r.signClaim(t, r.claim(r.good.serverID))
				// Change the payload after signing, keep the old signature.
				return wiringDispatch(strings.Replace(claim, `"payload":{}`, `"payload":{"all":true}`, 1), sig, r.keyID)
			}},
			{"signed by another key", "bad signature", func(t *testing.T) []byte {
				claim := r.claim(r.good.serverID)
				return wiringDispatch(claim, base64.StdEncoding.EncodeToString(ed25519.Sign(otherKey, []byte(claim))), r.keyID)
			}},
			{"garbage signature", "bad signature", func(t *testing.T) []byte {
				return wiringDispatch(r.claim(r.good.serverID), "bm90IGEgc2lnbmF0dXJl", r.keyID)
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				before := r.calls.Load()
				opID := r.sendOp(t, tc.dispatch(t))
				res := r.waitResult(t, opID)
				if res.Status != "failed" || res.Error.Code != "REJECTED" || res.Error.Message != tc.reason {
					t.Fatalf("result = %+v, want REJECTED %q", res, tc.reason)
				}
				if got := r.calls.Load() - before; got != 0 {
					t.Fatalf("a refused operation ran %d times", got)
				}
			})
		}
	})

	// A replayed operation (the same signed dispatch again, as the gateway sends after a dropped
	// connection) never runs twice. It is not refused either: a refusal would replace the real
	// result. The agent acknowledges it, so the gateway stops sending it (servernest.io#493).
	t.Run("replayed operation is not run again and keeps its result", func(t *testing.T) {
		if r.lastGood == nil {
			t.Skip("needs the successful operation from the step before")
		}
		before := r.calls.Load()
		opID := r.sendOp(t, r.lastGood)
		since := r.since
		pollUntil(t, 15*time.Second, "the acknowledgement of the replay", func() bool {
			evs := r.events(t)
			for _, e := range evs[min(since, len(evs)):] {
				if e.Type == "operation.ack" && strings.Contains(e.Data, `"operation_id":"`+opID+`"`) {
					return true
				}
			}
			return false
		})
		// An operation sent after the replay finishes, so anything the replay caused is in the stream by then.
		marker := r.sendOp(t, r.signedOp(t, r.good.serverID))
		if res := r.waitResult(t, marker); res.Status != "succeeded" {
			t.Fatalf("marker result = %+v", res)
		}
		evs := r.events(t)
		for _, e := range evs[min(since, len(evs)):] {
			if e.Type == "operation.result" && strings.Contains(e.Data, `"operation_id":"`+opID+`"`) {
				t.Fatalf("the replay produced a new result: %s", e.Data)
			}
		}
		if got := r.calls.Load() - before; got != 1 {
			t.Fatalf("handler ran %d times for the replay and the marker, want 1 (the marker only)", got)
		}
	})

	t.Run("wrong client certificates are refused", func(t *testing.T) {
		cases := []struct {
			name, wantErr string
			id            wiringAgentID
		}{
			{"from another CA", "tls", r.otherCA},
			{"expired", "tls", r.expired},
			{"revoked", "403", r.revoked},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				a := r.newAgent(tc.id.dir)
				id, err := identity.Load(tc.id.dir)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				err = a.session(ctx, id)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("session error = %v, want one mentioning %q", err, tc.wantErr)
				}
				if r.online(t, tc.id.serverID) {
					t.Fatal("the gateway lists the refused agent as online")
				}
				if _, ok := r.findEvent(t, func(e wiringEvent) bool { return e.ServerID == tc.id.serverID }); ok {
					t.Fatal("the gateway reported an event for the refused agent")
				}
			})
		}
	})

	t.Run("agent reconnects after a gateway restart", func(t *testing.T) {
		r.waitOnline(t, r.good.serverID)
		r.stopGateway(t)
		r.waitEvent(t, func(e wiringEvent) bool { return e.Type == "disconnected" && e.ServerID == r.good.serverID })
		r.startGateway(t)
		// The test agent's backoff is at most 500 ms; allow plenty for a slow runner.
		r.waitOnline(t, r.good.serverID)

		// And the new connection carries operations.
		before := r.calls.Load()
		opID := r.sendOp(t, r.signedOp(t, r.good.serverID))
		if res := r.waitResult(t, opID); res.Status != "succeeded" {
			t.Fatalf("result after reconnect = %+v", res)
		}
		if got := r.calls.Load() - before; got != 1 {
			t.Fatalf("handler ran %d times, want 1", got)
		}
	})
}

// --- the rig -------------------------------------------------------------------

type wiringAgentID struct {
	dir      string
	serverID string
}

type wiringRig struct {
	dir                   string
	pkiDir                string
	gatewayBin            string
	listen, opsAddr       string
	redisAddr             string
	rdb                   *wiringRedis
	gw                    *exec.Cmd
	gwLog                 *os.File
	signer                *http.Client
	keyID                 string
	good                  wiringAgentID
	otherCA, expired      wiringAgentID
	revoked               wiringAgentID
	calls                 atomic.Int64
	agentLog              *wiringLog
	lastSent, lastGood    []byte
	since                 int
	agentStopped          chan struct{}
	signerLogPath, gwPath string
}

func newWiringRig(t *testing.T, redisAddr string) *wiringRig {
	// A short path: unix socket paths must stay under 108 bytes.
	dir, err := os.MkdirTemp("", "sn-wiring-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	r := &wiringRig{dir: dir, redisAddr: redisAddr, agentLog: &wiringLog{}}

	r.rdb = dialWiringRedis(t, redisAddr, wiringRedisDB)
	r.rdb.must(t, "FLUSHDB")
	t.Cleanup(func() { _, _ = r.rdb.do("FLUSHDB"); r.rdb.close() })

	r.gatewayBin = wiringBinary(t, dir, "GATEWAY_BIN", "../../../agent-gateway", "./cmd/servernest-gateway", "servernest-gateway")
	signerBin := wiringBinary(t, dir, "SIGNER_BIN", "../../../signer", "./cmd/servernest-signer", "servernest-signer")

	// The gateway's own lab CA command makes the agent CA and the gateway certificate.
	r.pkiDir = filepath.Join(dir, "pki")
	if out, err := exec.Command(r.gatewayBin, "dev-pki", "init", "-dir", r.pkiDir, "-hosts", "127.0.0.1").CombinedOutput(); err != nil {
		t.Fatalf("dev-pki init: %v\n%s", err, out)
	}

	// The signer holds the operation key and the agent CA, like in production.
	_, opsKey, _ := ed25519.GenerateKey(rand.Reader)
	opsKeyFile := filepath.Join(dir, "ops-signing.key")
	writeWiringFile(t, opsKeyFile, []byte(base64.StdEncoding.EncodeToString(opsKey)), 0o600)
	r.startSigner(t, signerBin, opsKeyFile)

	r.good = r.enroll(t, "good")
	r.revoked = r.enroll(t, "revoked")
	r.otherCA = r.selfIssued(t, "other-ca", false)
	r.expired = r.selfIssued(t, "expired", true)

	r.listen, r.opsAddr = freeWiringAddr(t), freeWiringAddr(t)
	r.startGateway(t)
	t.Cleanup(func() { r.stopGateway(t) })

	r.startAgent(t, opsKey.Public().(ed25519.PublicKey))
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("agent log:\n%s", r.agentLog.String())
			for _, p := range []string{r.gwPath, r.signerLogPath} {
				if b, err := os.ReadFile(p); err == nil {
					t.Logf("%s:\n%s", filepath.Base(p), b)
				}
			}
		}
	})
	return r
}

// wiringBinary returns $env, or builds pkg from moduleDir into dir.
func wiringBinary(t *testing.T, dir, env, moduleDir, pkg, name string) string {
	if p := os.Getenv(env); p != "" {
		return p
	}
	out := filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-trimpath", "-o", out, pkg)
	cmd.Dir = moduleDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", name, err, b)
	}
	return out
}

func (r *wiringRig) startSigner(t *testing.T, bin, opsKeyFile string) {
	g, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Fatal(err)
	}
	caKey := filepath.Join(r.pkiDir, "agent-ca.key") // written 0600 by dev-pki
	socket := filepath.Join(r.dir, "signer.sock")
	r.signerLogPath = filepath.Join(r.dir, "signer.log")
	logf, err := os.Create(r.signerLogPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "serve", "-socket", socket, "-socket-group", g.Name,
		"-ops-key", opsKeyFile, "-ca-cert", filepath.Join(r.pkiDir, "agent-ca.crt"), "-ca-key", caKey,
		"-audit-log", filepath.Join(r.dir, "signer-audit.log"))
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopWiringProcess(cmd); logf.Close() })

	r.signer = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}}
	var pk struct {
		KeyID string `json:"key_id"`
	}
	pollUntil(t, 20*time.Second, "the signer to answer", func() bool {
		return r.signerCall("GET", "/v1/public-key", nil, &pk) == nil
	})
	r.keyID = pk.KeyID
}

func (r *wiringRig) signerCall(method, path string, body, into any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://signer"+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("content-type", "application/json")
	res, err := r.signer.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("signer %s: %d %s", path, res.StatusCode, b)
	}
	return json.Unmarshal(b, into)
}

// enroll makes an agent key and CSR with the agent's own code, and has the signer issue the certificate.
func (r *wiringRig) enroll(t *testing.T, name string) wiringAgentID {
	id, csrPEM := r.newIdentityDir(t, name)
	var cert struct {
		PEM    string `json:"pem"`
		Serial string `json:"serial"`
	}
	if err := r.signerCall("POST", "/v1/certificate/sign", map[string]string{"csr": string(csrPEM), "server_id": id.serverID}, &cert); err != nil {
		t.Fatal(err)
	}
	writeWiringFile(t, filepath.Join(id.dir, identity.CrtFile), []byte(cert.PEM), 0o644)
	if name == "revoked" {
		// Read by the gateway at start, as the API writes it.
		r.rdb.must(t, "SADD", "sn:revoked", cert.Serial)
	}
	return id
}

// selfIssued makes a certificate the gateway must refuse: from a CA it does not trust, or expired.
func (r *wiringRig) selfIssued(t *testing.T, name string, expired bool) wiringAgentID {
	id, csrPEM := r.newIdentityDir(t, name)
	blk, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	var caCert *x509.Certificate
	var caKey any
	if expired {
		caCert, caKey = readWiringCA(t, r.pkiDir) // the trusted CA, but the dates are wrong
	} else {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "not the ServerNest CA"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		caCert, _ = x509.ParseCertificate(der)
		caKey = k
	}
	u, _ := url.Parse(identity.URIPrefix + id.serverID)
	nb, na := time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour)
	if expired {
		nb, na = time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: id.serverID},
		URIs: []*url.URL{u}, NotBefore: nb, NotAfter: na,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	writeWiringFile(t, filepath.Join(id.dir, identity.CrtFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	return id
}

func (r *wiringRig) newIdentityDir(t *testing.T, name string) (wiringAgentID, []byte) {
	dir := filepath.Join(r.dir, "agent-"+name)
	csrPath, err := identity.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := os.ReadFile(csrPath)
	if err != nil {
		t.Fatal(err)
	}
	// The agent trusts the gateway through the lab CA file.
	ca, err := os.ReadFile(filepath.Join(r.pkiDir, "agent-ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	writeWiringFile(t, filepath.Join(dir, identity.CAFile), ca, 0o644)
	return wiringAgentID{dir: dir, serverID: wiringID("srv_")}, csrPEM
}

func readWiringCA(t *testing.T, dir string) (*x509.Certificate, any) {
	cb, err := os.ReadFile(filepath.Join(dir, "agent-ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	kb, err := os.ReadFile(filepath.Join(dir, "agent-ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	cblk, _ := pem.Decode(cb)
	kblk, _ := pem.Decode(kb)
	c, err := x509.ParseCertificate(cblk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.ParsePKCS8PrivateKey(kblk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c, k
}

func (r *wiringRig) startGateway(t *testing.T) {
	if r.gwPath == "" {
		r.gwPath = filepath.Join(r.dir, "gateway.log")
	}
	logf, err := os.OpenFile(r.gwPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(r.gatewayBin, "serve", "-listen", r.listen, "-ops", r.opsAddr,
		"-cert", filepath.Join(r.pkiDir, "gateway.crt"), "-key", filepath.Join(r.pkiDir, "gateway.key"),
		"-client-ca", filepath.Join(r.pkiDir, "agent-ca.crt"), "-heartbeat", "1s", "-log-level", "debug",
		"-redis-addr", r.redisAddr, "-redis-db", strconv.Itoa(wiringRedisDB))
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r.gw, r.gwLog = cmd, logf
	// 60 s, not 20: on a busy CI host the race-built gateway can take longer to start (servernest.io#455).
	// On a timeout the gateway's own log says why (port taken, Redis refused, exited), not just "timed out".
	deadline := time.Now().Add(60 * time.Second)
	for !r.gatewayReady() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after 60s waiting for the gateway to be ready (listen %s, ops %s). Its log ends with:\n%s",
				r.listen, r.opsAddr, tailFile(r.gwPath, 30))
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (r *wiringRig) gatewayReady() bool {
	c := http.Client{Timeout: 2 * time.Second}
	res, err := c.Get("http://" + r.opsAddr + "/readyz")
	if err != nil {
		return false
	}
	res.Body.Close()
	return res.StatusCode == http.StatusOK
}

// tailFile returns the last n lines of a log file, or a note when it can't be read.
func tailFile(path string, n int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "(log not readable: " + err.Error() + ")"
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	if len(lines) == 1 && lines[0] == "" {
		return "(log is empty)"
	}
	return strings.Join(lines, "\n")
}

func (r *wiringRig) stopGateway(t *testing.T) {
	if r.gw == nil {
		return
	}
	stopWiringProcess(r.gw)
	r.gwLog.Close()
	r.gw = nil
}

// stopWiringProcess asks a process to stop, and kills it if it has not after 10 s.
func stopWiringProcess(cmd *exec.Cmd) {
	_ = cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
}

func (r *wiringRig) newAgent(stateDir string) *Agent {
	cfg := config.Defaults()
	cfg.GatewayURL = "wss://" + r.listen + "/v1/connect"
	cfg.StateDir = stateDir
	cfg.HeartbeatSeconds = 1
	a := New(cfg, slog.New(slog.NewTextHandler(r.agentLog, &slog.HandlerOptions{Level: slog.LevelDebug})))
	a.backoffMin, a.backoffMax = 50*time.Millisecond, 500*time.Millisecond
	a.inventory = func(context.Context) any { return map[string]any{"hostname": "wiring-test"} }
	a.metrics = func(context.Context) any { return map[string]any{"cpu_percent": 1} }
	a.metricsEvery = 200 * time.Millisecond
	a.helperPing = func(context.Context) error { return nil }
	a.savedResults = filepath.Join(stateDir, "saved-results") // never created
	// Only a stub type: nothing is ever forwarded to the root helper.
	a.handlers = func(*identity.Identity) map[string]ops.Handler {
		return map[string]ops.Handler{wiringOpType: func(context.Context, *ops.Operation) (any, error) {
			r.calls.Add(1)
			return map[string]any{"stub": true}, nil
		}}
	}
	return a
}

func (r *wiringRig) startAgent(t *testing.T, pub ed25519.PublicKey) {
	writeWiringFile(t, filepath.Join(r.good.dir, ops.PublicKeyFile), []byte(base64.StdEncoding.EncodeToString(pub)), 0o644)
	a := r.newAgent(r.good.dir)
	ctx, cancel := context.WithCancel(context.Background())
	r.agentStopped = make(chan struct{})
	go func() {
		defer close(r.agentStopped)
		if err := a.Run(ctx); err != nil {
			r.agentLog.Write([]byte("Run: " + err.Error() + "\n"))
		}
	}()
	// Registered after stopGateway's cleanup, so it runs first: the agent stops before the gateway.
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.agentStopped:
		case <-time.After(15 * time.Second):
			t.Error("the agent did not stop within 15 s")
		}
	})
}

// --- the API side, through Redis --------------------------------------------------

// claim builds an operation claim exactly as the API writes it (field order matters to the signer).
func (r *wiringRig) claim(serverID string) string {
	now := time.Now().UTC()
	return fmt.Sprintf(`{"v":1,"id":%q,"type":%q,"server_id":%q,"issued_at":%q,"expires_at":%q,"timeout_seconds":30,"payload":{}}`,
		wiringID("op_"), wiringOpType, serverID, now.Format("2006-01-02T15:04:05Z"), now.Add(5*time.Minute).Format("2006-01-02T15:04:05Z"))
}

func (r *wiringRig) signClaim(t *testing.T, claim string) (string, string) {
	var res struct {
		Signature string `json:"signature"`
		KeyID     string `json:"key_id"`
	}
	if err := r.signerCall("POST", "/v1/operation/sign", map[string]string{"claim": claim}, &res); err != nil {
		t.Fatal(err)
	}
	return claim, res.Signature
}

func (r *wiringRig) signedOp(t *testing.T, serverID string) []byte {
	claim, sig := r.signClaim(t, r.claim(serverID))
	return wiringDispatch(claim, sig, r.keyID)
}

func wiringDispatch(claim, sig, keyID string) []byte {
	b, _ := json.Marshal(struct {
		Operation string `json:"operation"`
		Signature string `json:"signature"`
		KeyID     string `json:"key_id"`
	}{claim, sig, keyID})
	return b
}

// sendOp queues a dispatch for the good agent the way the API does, and returns its operation ID.
func (r *wiringRig) sendOp(t *testing.T, dispatch []byte) string {
	var d struct{ Operation string }
	var c struct{ ID string }
	if json.Unmarshal(dispatch, &d) != nil || json.Unmarshal([]byte(d.Operation), &c) != nil || c.ID == "" {
		t.Fatalf("bad test dispatch %s", dispatch)
	}
	r.since = len(r.events(t)) // results are looked for only after this point (a replay reuses the ID)
	r.rdb.must(t, "RPUSH", "sn:ops:"+r.good.serverID, string(dispatch))
	r.rdb.must(t, "PUBLISH", "sn:ops-notify", r.good.serverID)
	r.lastSent = dispatch
	return c.ID
}

type wiringResult struct {
	OperationID string          `json:"operation_id"`
	Status      string          `json:"status"`
	Output      json.RawMessage `json:"output"`
	Error       struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (r *wiringRig) waitResult(t *testing.T, opID string) wiringResult {
	t.Helper()
	var ev wiringEvent
	pollUntil(t, 15*time.Second, "the result of "+opID, func() bool {
		evs := r.events(t)
		for _, e := range evs[min(r.since, len(evs)):] {
			if e.Type == "operation.result" && strings.Contains(e.Data, `"operation_id":"`+opID+`"`) {
				ev = e
				return true
			}
		}
		return false
	})
	var res wiringResult
	if err := json.Unmarshal([]byte(ev.Data), &res); err != nil {
		t.Fatalf("result %s: %v", ev.Data, err)
	}
	return res
}

type wiringEvent struct {
	Stream, Type, ServerID, Data string
}

func (r *wiringRig) events(t *testing.T) []wiringEvent {
	var out []wiringEvent
	for _, stream := range []string{"sn:agent-events", "sn:agent-metrics"} {
		v := r.rdb.must(t, "XRANGE", stream, "-", "+")
		entries, _ := v.([]any)
		for _, e := range entries {
			pair, _ := e.([]any)
			if len(pair) != 2 {
				continue
			}
			fields, _ := pair[1].([]any)
			m := map[string]string{}
			for i := 0; i+1 < len(fields); i += 2 {
				k, _ := fields[i].(string)
				val, _ := fields[i+1].(string)
				m[k] = val
			}
			out = append(out, wiringEvent{Stream: stream, Type: m["type"], ServerID: m["server_id"], Data: m["data"]})
		}
	}
	return out
}

func (r *wiringRig) findEvent(t *testing.T, match func(wiringEvent) bool) (wiringEvent, bool) {
	for _, e := range r.events(t) {
		if match(e) {
			return e, true
		}
	}
	return wiringEvent{}, false
}

func (r *wiringRig) waitEvent(t *testing.T, match func(wiringEvent) bool) wiringEvent {
	t.Helper()
	var ev wiringEvent
	pollUntil(t, 15*time.Second, "an event from the gateway", func() bool {
		var ok bool
		ev, ok = r.findEvent(t, match)
		return ok
	})
	return ev
}

type wiringPresence struct {
	SessionID string    `json:"session_id"`
	LastSeen  time.Time `json:"last_seen"`
	HelperOK  *bool     `json:"helper_ok"`
}

func (r *wiringRig) presence(t *testing.T, serverID string) wiringPresence {
	var p wiringPresence
	if s, ok := r.rdb.must(t, "GET", "sn:presence:"+serverID).(string); ok {
		_ = json.Unmarshal([]byte(s), &p)
	}
	return p
}

// online asks the gateway's local ops endpoint, and checks the presence key the API reads.
func (r *wiringRig) online(t *testing.T, serverID string) bool {
	res, err := http.Get("http://" + r.opsAddr + "/v1/sessions")
	if err != nil {
		return false
	}
	defer res.Body.Close()
	var body struct {
		Sessions []json.RawMessage `json:"sessions"`
	}
	if json.NewDecoder(res.Body).Decode(&body) != nil {
		return false
	}
	listed := false
	for _, s := range body.Sessions {
		if strings.Contains(string(s), `"`+serverID+`"`) {
			listed = true
		}
	}
	return listed && r.presence(t, serverID).SessionID != ""
}

func (r *wiringRig) waitOnline(t *testing.T, serverID string) {
	t.Helper()
	pollUntil(t, 15*time.Second, serverID+" to be online", func() bool { return r.online(t, serverID) })
}

// --- small helpers ------------------------------------------------------------

func pollUntil(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", timeout, what)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// wiringID returns prefix + 26 random lowercase Crockford base32 characters (a ULID-shaped ID).
func wiringID(prefix string) string {
	const alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	b := make([]byte, 26)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return prefix + string(b)
}

func freeWiringAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func writeWiringFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
}

// wiringLog collects the agent's log lines; they are printed only when the test fails.
type wiringLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *wiringLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *wiringLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// wiringRedis is a tiny RESP client, enough for this test, so the agent module needs no Redis library.
type wiringRedis struct {
	mu sync.Mutex
	c  net.Conn
	rd *bufio.Reader
}

func dialWiringRedis(t *testing.T, addr string, db int) *wiringRedis {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("redis: %v", err)
	}
	r := &wiringRedis{c: c, rd: bufio.NewReader(c)}
	r.must(t, "SELECT", strconv.Itoa(db))
	return r
}

func (r *wiringRedis) close() { r.c.Close() }

func (r *wiringRedis) must(t *testing.T, args ...string) any {
	t.Helper()
	v, err := r.do(args...)
	if err != nil {
		t.Fatalf("redis %s: %v", args[0], err)
	}
	return v
}

func (r *wiringRedis) do(args ...string) (any, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var b bytes.Buffer
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	_ = r.c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := r.c.Write(b.Bytes()); err != nil {
		return nil, err
	}
	return r.read()
}

func (r *wiringRedis) read() (any, error) {
	line, err := r.rd.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimSuffix(line, "\r\n")
	if line == "" {
		return nil, errors.New("empty reply")
	}
	switch line[0] {
	case '+':
		return line[1:], nil
	case '-':
		return nil, errors.New(line[1:])
	case ':':
		return strconv.ParseInt(line[1:], 10, 64)
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil || n < 0 {
			return nil, err
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r.rd, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	case '*':
		n, err := strconv.Atoi(line[1:])
		if err != nil || n < 0 {
			return nil, err
		}
		out := make([]any, n)
		for i := range out {
			if out[i], err = r.read(); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("unexpected reply %q", line)
}
