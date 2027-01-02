// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"servernest.io/agent/internal/identity"
	"servernest.io/agent/internal/ops"
)

// burstGateway answers the hello, then sends n signed operations at once and records the results.
type burstGateway struct {
	key     ed25519.PrivateKey
	ids     []string
	mu      sync.Mutex
	results map[string]map[string]any
}

func (g *burstGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{subprotocol}})
	if err != nil {
		return
	}
	defer c.CloseNow()
	seq := uint64(1)
	send := func(typ, corr string, payload any) {
		p, _ := json.Marshal(payload)
		b, _ := json.Marshal(envelope{V: "1", ID: fmt.Sprintf("msg_gateway%d", seq), Type: typ, ServerID: sid,
			TS: time.Now(), Seq: seq, CorrelationID: corr, Payload: p})
		seq++
		_ = c.Write(r.Context(), websocket.MessageText, b)
	}
	for {
		e, err := read(r.Context(), c)
		if err != nil {
			return
		}
		switch e.Type {
		case "agent.hello":
			send("gateway.hello", e.ID, map[string]any{"session_id": "ses_test", "heartbeat_seconds": 30})
		case "agent.inventory":
			now := time.Now().UTC()
			for _, id := range g.ids {
				claim := fmt.Sprintf(`{"v":1,"id":%q,"type":"system.health.check","server_id":%q,"issued_at":%q,"expires_at":%q,"timeout_seconds":60,"payload":{}}`,
					id, sid, now.Format(time.RFC3339), now.Add(10*time.Minute).Format(time.RFC3339))
				send("operation.dispatch", "", map[string]string{"operation": claim,
					"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(g.key, []byte(claim))), "key_id": "k"})
			}
		case "operation.result":
			var res map[string]any
			_ = json.Unmarshal(e.Payload, &res)
			id, _ := res["operation_id"].(string)
			g.mu.Lock()
			g.results[id] = res
			g.mu.Unlock()
		}
	}
}

// A burst larger than the agent's queue: every refused operation is reported with its ID, so the
// API marks it failed at once instead of leaving it "dispatched" until it expires (servernest.io#490).
func TestBusyAgentReportsRefusedOperations(t *testing.T) {
	ca := newCA(t)
	dir := enroll(t, ca)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := os.WriteFile(filepath.Join(dir, ops.PublicKeyFile), []byte(base64.StdEncoding.EncodeToString(pub)), 0o644); err != nil {
		t.Fatal(err)
	}
	const n = 14 // one running + 8 queued; the other 5 are refused
	g := &burstGateway{key: priv, results: map[string]map[string]any{}}
	for i := range n {
		g.ids = append(g.ids, fmt.Sprintf("op_01jc00000000000000000000%02d", i))
	}
	a := newAgent(dir, startGateway(t, ca, &fakeGatewayShim{g}))
	release := make(chan struct{})
	a.handlers = func(*identity.Identity) map[string]ops.Handler {
		return map[string]ops.Handler{"system.health.check": func(ctx context.Context, _ *ops.Operation) (any, error) {
			select {
			case <-release:
			case <-ctx.Done():
			}
			return map[string]bool{"ok": true}, nil
		}}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = a.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	count := func(status string) int {
		g.mu.Lock()
		defer g.mu.Unlock()
		c := 0
		for _, r := range g.results {
			if r["status"] == status {
				c++
			}
		}
		return c
	}
	waitFor(t, func() bool { return count("failed") >= 5 })
	g.mu.Lock()
	for id, r := range g.results {
		e, _ := r["error"].(map[string]any)
		if r["status"] != "failed" || e["code"] != "REJECTED" || e["message"] != "agent busy" {
			t.Errorf("result for %s = %v, want a REJECTED agent busy failure", id, r)
		}
	}
	g.mu.Unlock()
	close(release)
	waitFor(t, func() bool { return count("succeeded") == n-5 })
	if got := count("failed"); got != 5 {
		t.Fatalf("%d refused operations reported, want 5", got)
	}
}

// fakeGatewayShim adds the client certificate check the real gateway does.
type fakeGatewayShim struct{ h http.Handler }

func (s *fakeGatewayShim) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].URIs[0].String() != identity.URIPrefix+sid {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.h.ServeHTTP(w, r)
}
