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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"servernest.io/agent/internal/helper"
	"servernest.io/agent/internal/identity"
	"servernest.io/agent/internal/ops"
)

// gotMsg is one operation message the fake gateway received.
type gotMsg struct {
	sess   int
	typ    string
	id     string
	status string
	code   string
}

// opGateway is a scriptable gateway for the drop tests (servernest.io#493). Each connection is a
// numbered session; onReady runs once the agent is connected, ack decides whether a result is
// confirmed with operation.result.ok.
type opGateway struct {
	key      ed25519.PrivateKey
	features []string
	ack      func(sess int) bool
	onReady  func(g *opGateway, sess int)

	mu       sync.Mutex
	sessions int
	got      []gotMsg
	types    map[int][]string
	conns    map[int]*websocket.Conn
	sendFns  map[int]func(typ string, payload any)
}

func newOpGateway(t *testing.T, features ...string) *opGateway {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &opGateway{key: priv, features: features, types: map[int][]string{}, conns: map[int]*websocket.Conn{},
		sendFns: map[int]func(string, any){}, ack: func(int) bool { return true }}
}

func (g *opGateway) pub() []byte { return g.key.Public().(ed25519.PublicKey) }

func (g *opGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{subprotocol}})
	if err != nil {
		return
	}
	defer c.CloseNow()
	var wmu sync.Mutex
	seq := uint64(0)
	send := func(typ string, payload any) {
		wmu.Lock()
		defer wmu.Unlock()
		seq++
		p, _ := json.Marshal(payload)
		b, _ := json.Marshal(envelope{V: "1", ID: fmt.Sprintf("msg_gateway%06d", seq), Type: typ, ServerID: sid,
			TS: time.Now(), Seq: seq, Payload: p})
		_ = c.Write(context.Background(), websocket.MessageText, b)
	}
	g.mu.Lock()
	g.sessions++
	sess := g.sessions
	g.conns[sess], g.sendFns[sess] = c, send
	g.mu.Unlock()
	for {
		e, err := read(r.Context(), c)
		if err != nil {
			return
		}
		g.mu.Lock()
		g.types[sess] = append(g.types[sess], e.Type)
		g.mu.Unlock()
		switch e.Type {
		case "agent.hello":
			wmu.Lock()
			seq++
			p, _ := json.Marshal(map[string]any{"session_id": fmt.Sprintf("ses_%d", sess), "heartbeat_seconds": 30, "features": g.features})
			b, _ := json.Marshal(envelope{V: "1", ID: fmt.Sprintf("msg_gateway%06d", seq), Type: "gateway.hello", ServerID: sid,
				TS: time.Now(), Seq: seq, CorrelationID: e.ID, Payload: p})
			_ = c.Write(r.Context(), websocket.MessageText, b)
			wmu.Unlock()
		case "agent.inventory":
			if g.onReady != nil {
				go g.onReady(g, sess)
			}
		case "operation.ack", "operation.result", "operation.recovered":
			var p struct {
				OperationID string                 `json:"operation_id"`
				Status      string                 `json:"status"`
				Error       *struct{ Code string } `json:"error"`
			}
			_ = json.Unmarshal(e.Payload, &p)
			m := gotMsg{sess: sess, typ: e.Type, id: p.OperationID, status: p.Status}
			if p.Error != nil {
				m.code = p.Error.Code
			}
			g.mu.Lock()
			g.got = append(g.got, m)
			g.mu.Unlock()
			if e.Type != "operation.ack" && g.ack(sess) {
				send("operation.result.ok", map[string]string{"operation_id": p.OperationID})
			}
		}
	}
}

// dispatch sends a signed operation on a session.
func (g *opGateway) dispatch(sess int, id string) {
	now := time.Now().UTC()
	claim := fmt.Sprintf(`{"v":1,"id":%q,"type":"system.health.check","server_id":%q,"issued_at":%q,"expires_at":%q,"timeout_seconds":60,"payload":{}}`,
		id, sid, now.Format(time.RFC3339), now.Add(10*time.Minute).Format(time.RFC3339))
	g.mu.Lock()
	send := g.sendFns[sess]
	g.mu.Unlock()
	send("operation.dispatch", map[string]string{"operation": claim,
		"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(g.key, []byte(claim))), "key_id": "k"})
}

// drop closes a session's connection.
func (g *opGateway) drop(sess int) {
	g.mu.Lock()
	c := g.conns[sess]
	g.mu.Unlock()
	c.CloseNow()
}

func (g *opGateway) msgs() []gotMsg {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]gotMsg(nil), g.got...)
}

func (g *opGateway) sessionCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sessions
}

func (g *opGateway) sessionTypes(sess int) []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.types[sess]...)
}

// results returns the results (operation.result and operation.recovered) for one operation.
func (g *opGateway) results(id string) []gotMsg {
	var out []gotMsg
	for _, m := range g.msgs() {
		if m.id == id && m.typ != "operation.ack" {
			out = append(out, m)
		}
	}
	return out
}

func (g *opGateway) acked(id string) bool {
	for _, m := range g.msgs() {
		if m.id == id && m.typ == "operation.ack" {
			return true
		}
	}
	return false
}

// runs counts handler calls per operation; gate holds operations until released.
type runs struct {
	mu   sync.Mutex
	n    map[string]int
	gate chan struct{}
}

func (r *runs) count(id string) int { r.mu.Lock(); defer r.mu.Unlock(); return r.n[id] }

// opAgent starts an agent against g whose system.health.check waits for the gate.
func opAgent(t *testing.T, g *opGateway, dir string, ca *testCA) (*Agent, *runs, context.CancelFunc) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, ops.PublicKeyFile), []byte(base64.StdEncoding.EncodeToString(g.pub())), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &runs{n: map[string]int{}, gate: make(chan struct{})}
	a := newAgent(dir, startGateway(t, ca, &fakeGatewayShim{g}))
	a.handlers = func(*identity.Identity) map[string]ops.Handler {
		return map[string]ops.Handler{"system.health.check": func(ctx context.Context, op *ops.Operation) (any, error) {
			r.mu.Lock()
			r.n[op.ID]++
			r.mu.Unlock()
			select {
			case <-r.gate:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return map[string]string{"ran": op.ID}, nil
		}}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = a.Run(ctx) }()
	stop := func() { cancel(); <-done }
	t.Cleanup(stop)
	return a, r, stop
}

func opID(i int) string { return fmt.Sprintf("op_01jc%022d", i) }

// Operations queued in the agent and the running one survive a dropped connection: they still
// run, once each, and their results reach the gateway on the next connection (servernest.io#493).
// Before the fix the running one was cancelled and the queued ones were dropped without a word.
func TestQueuedAndRunningOperationsSurviveADrop(t *testing.T) {
	ca := newCA(t)
	dir := enroll(t, ca)
	g := newOpGateway(t, "recovered_results", "result_ack")
	ids := []string{opID(1), opID(2), opID(3)}
	g.onReady = func(g *opGateway, sess int) {
		if sess == 1 {
			for _, id := range ids {
				g.dispatch(1, id)
			}
		}
	}
	a, r, _ := opAgent(t, g, dir, ca)
	// The first runs and the other two wait in the agent's queue. Wait for both: under load the ack of
	// the first can come before the agent has read the other two dispatches, and a drop then loses them
	// on the wire (this fake gateway doesn't send them again), which is not what this test is about.
	// (a.dl is set in Run, so it is read only after the first ack has come back.)
	waitFor(t, func() bool { return g.acked(ids[0]) })
	waitFor(t, func() bool {
		a.dl.mu.Lock()
		defer a.dl.mu.Unlock()
		return a.dl.queued[ids[1]] != nil && a.dl.queued[ids[2]] != nil
	})
	g.drop(1)
	waitFor(t, func() bool { return g.sessionCount() >= 2 })
	close(r.gate)
	waitFor(t, func() bool {
		return len(g.results(ids[0])) > 0 && len(g.results(ids[1])) > 0 && len(g.results(ids[2])) > 0
	})
	for _, id := range ids {
		res := g.results(id)
		if len(res) != 1 || res[0].status != "succeeded" || res[0].typ != "operation.recovered" || res[0].sess < 2 {
			t.Errorf("results for %s = %+v, want one succeeded operation.recovered on a later session", id, res)
		}
		if n := r.count(id); n != 1 {
			t.Errorf("%s ran %d times", id, n)
		}
	}
}

// The gateway sends again what the agent never confirmed. A repeat of a running, queued or finished
// operation never runs twice and is never refused: a refusal would replace the real result.
func TestRepeatedDispatchRunsOnce(t *testing.T) {
	ca := newCA(t)
	dir := enroll(t, ca)
	g := newOpGateway(t, "recovered_results", "result_ack")
	a1, a2, marker := opID(1), opID(2), opID(9)
	g.onReady = func(g *opGateway, sess int) {
		switch sess {
		case 1:
			g.dispatch(1, a1)
			g.dispatch(1, a2)
			g.dispatch(1, a1) // a repeat on the same connection
		case 2:
			g.dispatch(2, a1) // what a new gateway does after a drop: send the unconfirmed again
			g.dispatch(2, a2)
		}
	}
	_, r, _ := opAgent(t, g, dir, ca)
	waitFor(t, func() bool { return g.acked(a1) })
	g.drop(1)
	waitFor(t, func() bool { return g.sessionCount() >= 2 })
	time.Sleep(50 * time.Millisecond) // let the repeats arrive while a1 runs and a2 waits
	close(r.gate)
	waitFor(t, func() bool { return len(g.results(a1)) > 0 && len(g.results(a2)) > 0 })
	// a2 came again on session 2, so it reports there as a normal result, with its start.
	if !slices.ContainsFunc(g.msgs(), func(m gotMsg) bool { return m.id == a2 && m.typ == "operation.ack" && m.sess == 2 }) {
		t.Errorf("a2 was not acknowledged on the session that sent it last: %+v", g.msgs())
	}
	// Finished and confirmed: one more repeat is ignored too.
	g.dispatch(2, a1)
	g.dispatch(2, marker)
	waitFor(t, func() bool { return len(g.results(marker)) > 0 })
	// The repeat after it finished is acknowledged, so the gateway stops sending it again.
	waitFor(t, func() bool {
		return slices.ContainsFunc(g.msgs(), func(m gotMsg) bool { return m.id == a1 && m.typ == "operation.ack" && m.sess == 2 })
	})
	for _, id := range []string{a1, a2, marker} {
		res := g.results(id)
		if len(res) != 1 || res[0].status != "succeeded" {
			t.Errorf("results for %s = %+v, want exactly one success (no REJECTED repeat)", id, res)
		}
		if n := r.count(id); n != 1 {
			t.Errorf("%s ran %d times", id, n)
		}
	}
}

// A result written into a connection that turns out dead (no confirmation) is sent again on the
// next connection, and forgotten only once confirmed (servernest.io#493). Before the fix it was
// marked as reported when the write returned, and never sent again.
func TestUnconfirmedResultIsSentAgain(t *testing.T) {
	ca := newCA(t)
	dir := enroll(t, ca)
	g := newOpGateway(t, "recovered_results", "result_ack")
	id := opID(1)
	g.ack = func(sess int) bool { return sess >= 2 } // session 1 is dead: nothing comes back
	g.onReady = func(g *opGateway, sess int) {
		if sess == 1 {
			g.dispatch(1, id)
		}
	}
	a, r, _ := opAgent(t, g, dir, ca)
	close(r.gate)
	waitFor(t, func() bool { return len(g.results(id)) == 1 })
	if got := a.dl.waiting(); len(got) != 1 || got[0] != id {
		t.Fatalf("waiting = %v, want the unconfirmed result", got)
	}
	if fi, err := os.Stat(filepath.Join(dir, outboxDirName, id+".json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("kept result: %v %v, want a 0600 file", fi, err)
	}
	if fi, err := os.Stat(filepath.Join(dir, outboxDirName)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("outbox folder: %v %v, want 0700", fi, err)
	}
	g.drop(1)
	waitFor(t, func() bool { return len(g.results(id)) == 2 })
	if res := g.results(id); res[1].typ != "operation.recovered" || res[1].sess != 2 {
		t.Fatalf("resend = %+v, want operation.recovered on session 2", res[1])
	}
	waitFor(t, func() bool { return len(a.dl.waiting()) == 0 })
	if _, err := os.Stat(filepath.Join(dir, outboxDirName, id+".json")); !os.IsNotExist(err) {
		t.Fatalf("confirmed result still on disk: %v", err)
	}
	// Confirmed: not sent on later connections.
	g.drop(2)
	waitFor(t, func() bool { return slices.Contains(g.sessionTypes(3), "agent.inventory") })
	time.Sleep(100 * time.Millisecond)
	if n := len(g.results(id)); n != 2 {
		t.Fatalf("%d sends, want 2", n)
	}
	if n := r.count(id); n != 1 {
		t.Fatalf("ran %d times", n)
	}
}

// The same for a result the helper saved while the agent was away.
func TestUnconfirmedSavedResultIsSentAgain(t *testing.T) {
	ca := newCA(t)
	dir := enroll(t, ca)
	g := newOpGateway(t, "recovered_results", "result_ack")
	g.ack = func(sess int) bool { return sess >= 2 }
	id := opID(5)
	saved := filepath.Join(t.TempDir(), helper.ResultsDirName)
	if err := os.MkdirAll(saved, 0o750); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(helper.SavedResult{OperationID: id, Status: "succeeded", Output: map[string]bool{"ok": true},
		StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC()})
	if err := os.WriteFile(filepath.Join(saved, id+".json"), b, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ops.PublicKeyFile), []byte(base64.StdEncoding.EncodeToString(g.pub())), 0o644); err != nil {
		t.Fatal(err)
	}
	a := newAgent(dir, startGateway(t, ca, &fakeGatewayShim{g}))
	a.savedResults = saved
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = a.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	waitFor(t, func() bool { return len(g.results(id)) == 1 })
	g.drop(1)
	waitFor(t, func() bool { return len(g.results(id)) == 2 })
	waitFor(t, func() bool { return len(a.dl.waiting()) == 0 })
	g.drop(2)
	waitFor(t, func() bool { return slices.Contains(g.sessionTypes(3), "agent.inventory") })
	time.Sleep(100 * time.Millisecond)
	if n := len(g.results(id)); n != 2 {
		t.Fatalf("%d sends, want 2 (one lost, one confirmed)", n)
	}
}

// A result kept on disk survives an agent restart and is reported by the next run.
func TestKeptResultSurvivesRestart(t *testing.T) {
	ca := newCA(t)
	dir := enroll(t, ca)
	g := newOpGateway(t, "recovered_results", "result_ack")
	g.ack = func(int) bool { return false }
	id := opID(1)
	g.onReady = func(g *opGateway, sess int) {
		if sess == 1 {
			g.dispatch(1, id)
		}
	}
	_, r, stop := opAgent(t, g, dir, ca)
	close(r.gate)
	waitFor(t, func() bool { return len(g.results(id)) == 1 })
	stop()

	g2 := newOpGateway(t, "recovered_results", "result_ack")
	g2.key = g.key
	a2, _, _ := opAgent(t, g2, dir, ca)
	waitFor(t, func() bool { return len(g2.results(id)) == 1 })
	if res := g2.results(id)[0]; res.typ != "operation.recovered" || res.status != "succeeded" {
		t.Fatalf("after restart: %+v", res)
	}
	waitFor(t, func() bool { return len(a2.dl.waiting()) == 0 })
	entries, _ := os.ReadDir(filepath.Join(dir, outboxDirName))
	if len(entries) != 0 {
		t.Fatalf("outbox not empty after confirmation: %v", entries)
	}
}

// With an older gateway (no result_ack) nothing changes: no agent.capabilities, each result is
// sent once as operation.result and then forgotten.
func TestOlderGatewayGetsResultOnce(t *testing.T) {
	ca := newCA(t)
	dir := enroll(t, ca)
	g := newOpGateway(t, "recovered_results")
	g.ack = func(int) bool { return false }
	id := opID(1)
	g.onReady = func(g *opGateway, sess int) {
		if sess == 1 {
			g.dispatch(1, id)
		}
	}
	a, r, _ := opAgent(t, g, dir, ca)
	close(r.gate)
	waitFor(t, func() bool { return len(g.results(id)) == 1 })
	waitFor(t, func() bool { return len(a.dl.waiting()) == 0 })
	if res := g.results(id)[0]; res.typ != "operation.result" {
		t.Fatalf("got %+v", res)
	}
	if slices.Contains(g.sessionTypes(1), "agent.capabilities") {
		t.Fatal("agent.capabilities sent to a gateway that did not list result_ack")
	}
}

func TestParseOutbox(t *testing.T) {
	id := opID(1)
	name := id + ".json"
	for _, tc := range []struct {
		name, file, body string
		ok               bool
	}{
		{"success", name, `{"operation_id":"` + id + `","status":"succeeded","output":{"a":1},"started_at":"2026-11-27T10:00:00Z","finished_at":"2026-11-27T10:00:01Z"}`, true},
		{"failure", name, `{"operation_id":"` + id + `","status":"failed","error":{"code":"FAILED","message":"no"}}`, true},
		{"rejected", name, `{"operation_id":"` + id + `","status":"failed","error":{"code":"REJECTED","message":"agent busy"}}`, true},
		{"name does not match", opID(2) + ".json", `{"operation_id":"` + id + `","status":"succeeded"}`, false},
		{"bad file name", "x.json", `{"operation_id":"x","status":"succeeded"}`, false},
		{"temp file", id + ".tmp", `{"operation_id":"` + id + `","status":"succeeded"}`, false},
		{"look-alike id", strings.ToUpper(id) + ".json", `{"operation_id":"` + strings.ToUpper(id) + `","status":"succeeded"}`, false},
		{"unknown status", name, `{"operation_id":"` + id + `","status":"running"}`, false},
		{"unknown field", name, `{"operation_id":"` + id + `","status":"succeeded","x":1}`, false},
		{"trailing data", name, `{"operation_id":"` + id + `","status":"succeeded"}{}`, false},
		{"bad error code", name, `{"operation_id":"` + id + `","status":"failed","error":{"code":"no\nway","message":""}}`, false},
		{"long error", name, `{"operation_id":"` + id + `","status":"failed","error":{"code":"FAILED","message":"` + strings.Repeat("x", maxErrorMessage+1) + `"}}`, false},
		{"too large", name, `{"operation_id":"` + id + `","status":"succeeded","output":"` + strings.Repeat("x", maxResultBytes) + `"}`, false},
		{"not json", name, `not json`, false},
		{"empty", name, ``, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := parseOutbox(tc.file, []byte(tc.body))
			if tc.ok != (err == nil) {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
			if err == nil && r.OperationID != id {
				t.Fatalf("id %q", r.OperationID)
			}
		})
	}
}

func FuzzParseOutbox(f *testing.F) {
	id := opID(1)
	f.Add(id+".json", `{"operation_id":"`+id+`","status":"succeeded","output":{"a":1}}`)
	f.Add(id+".json", `{"operation_id":"`+id+`","status":"failed","error":{"code":"FAILED","message":"x"}}`)
	f.Add("x.json", `{}`)
	f.Add(id+".json", strings.Repeat("[", 5000))
	f.Fuzz(func(t *testing.T, name, body string) {
		r, err := parseOutbox(name, []byte(body))
		if err != nil {
			return
		}
		switch {
		case !ops.ValidID(r.OperationID) || name != r.OperationID+".json":
			t.Fatalf("bad id %q from %q accepted", r.OperationID, name)
		case r.Status != "succeeded" && r.Status != "failed":
			t.Fatalf("status %q accepted", r.Status)
		case len(body) > maxResultBytes:
			t.Fatal("oversized file accepted")
		case r.Error != nil && (!errorCodeRe.MatchString(r.Error.Code) || len(r.Error.Message) > maxErrorMessage):
			t.Fatalf("bad error %+v accepted", r.Error)
		}
	})
}

func TestParseResultOK(t *testing.T) {
	id := opID(1)
	for _, tc := range []struct {
		name, body string
		ok         bool
	}{
		{"valid", `{"operation_id":"` + id + `"}`, true},
		{"empty id", `{"operation_id":""}`, false},
		{"no id", `{}`, false},
		{"look-alike id", `{"operation_id":"` + id + ` "}`, false},
		{"wrong prefix", `{"operation_id":"msg_01jc0000000000000000000001"}`, false},
		{"unknown field", `{"operation_id":"` + id + `","x":1}`, false},
		{"trailing data", `{"operation_id":"` + id + `"}{}`, false},
		{"number", `{"operation_id":1}`, false},
		{"not json", `x`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseResultOK([]byte(tc.body))
			if tc.ok != (err == nil) {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
			if err == nil && got != id {
				t.Fatalf("id %q", got)
			}
		})
	}
}

func FuzzParseResultOK(f *testing.F) {
	f.Add(`{"operation_id":"` + opID(1) + `"}`)
	f.Add(`{"operation_id":""}`)
	f.Add(`{"operation_id":"x","y":2}`)
	f.Fuzz(func(t *testing.T, body string) {
		id, err := parseResultOK([]byte(body))
		if err == nil && !ops.ValidID(id) {
			t.Fatalf("bad id %q accepted", id)
		}
	})
}

// A result too big for one message is cut down, never sent as is (the gateway would close the
// connection, and the result would be retried for ever).
func TestFitResult(t *testing.T) {
	big := opResult{OperationID: opID(1), Status: "succeeded", Output: json.RawMessage(`"` + strings.Repeat("x", maxMessageBytes) + `"`)}
	if got := fitResult(big); string(got.Output) != `{"truncated":true}` {
		t.Fatalf("big output kept: %d bytes", len(got.Output))
	}
	small := opResult{OperationID: opID(1), Status: "succeeded", Output: json.RawMessage(`{"a":1}`)}
	if got := fitResult(small); string(got.Output) != `{"a":1}` {
		t.Fatalf("small output changed: %s", got.Output)
	}
	long := opResult{OperationID: opID(1), Status: "failed", Error: &resultError{Code: "FAILED", Message: strings.Repeat("é", maxErrorMessage)}}
	got := fitResult(long)
	if len(got.Error.Message) > maxErrorMessage || !strings.HasPrefix(long.Error.Message, got.Error.Message) {
		t.Fatalf("message not cut safely: %d bytes", len(got.Error.Message))
	}
	if len(long.Error.Message) != 2*maxErrorMessage {
		t.Fatal("the original result was changed")
	}
}

// The outbox keeps at most outboxMax results on disk, never one with a confirm token, and reads
// back only what parseOutbox accepts.
func TestOutboxLimits(t *testing.T) {
	dir := filepath.Join(t.TempDir(), outboxDirName)
	d := newDelivery(dir, time.Now, quietLog())
	d.load()
	d.add(opResult{OperationID: opID(0), Status: "succeeded", Output: json.RawMessage(`{"confirm_token":"secret"}`)}, nil, false)
	if _, err := os.Stat(filepath.Join(dir, opID(0)+".json")); !os.IsNotExist(err) {
		t.Fatalf("a result with a confirm token was written to disk: %v", err)
	}
	for i := 1; i <= outboxMax+5; i++ {
		d.add(opResult{OperationID: opID(i), Status: "succeeded"}, nil, false)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != outboxMax {
		t.Fatalf("%d files, want %d", len(entries), outboxMax)
	}
	if n := len(d.waiting()); n != outboxMax+6 {
		t.Fatalf("%d waiting in memory, want %d", n, outboxMax+6)
	}
	// A planted or broken file is dropped on load.
	if err := os.WriteFile(filepath.Join(dir, opID(1)+".json"), []byte(`{"operation_id":"`+opID(1)+`","status":"running"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "junk.tmp"), []byte(`x`), 0o600); err != nil {
		t.Fatal(err)
	}
	d2 := newDelivery(dir, time.Now, quietLog())
	d2.load()
	if n := len(d2.waiting()); n != outboxMax-1 {
		t.Fatalf("%d loaded, want %d", n, outboxMax-1)
	}
	for _, name := range []string{opID(1) + ".json", "junk.tmp"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s not removed: %v", name, err)
		}
	}
	// Old results are dropped too.
	d3 := newDelivery(dir, func() time.Time { return time.Now().Add(outboxKeep + time.Minute) }, quietLog())
	d3.load()
	if n := len(d3.waiting()); n != 0 {
		t.Fatalf("%d old results loaded", n)
	}
}

// The outbox must be a real folder: a link in its place turns disk keeping off.
func TestOutboxRefusesSymlink(t *testing.T) {
	base := t.TempDir()
	target := t.TempDir()
	dir := filepath.Join(base, outboxDirName)
	if err := os.Symlink(target, dir); err != nil {
		t.Fatal(err)
	}
	d := newDelivery(dir, time.Now, quietLog())
	d.load()
	d.add(opResult{OperationID: opID(1), Status: "succeeded"}, nil, false)
	if entries, _ := os.ReadDir(target); len(entries) != 0 {
		t.Fatalf("wrote through a link: %v", entries)
	}
	if n := len(d.waiting()); n != 1 {
		t.Fatalf("result not kept in memory: %d", n)
	}
}

// A db.data result (skipDisk) is kept in memory only, never written to the outbox on disk, because
// it holds customer rows and secret-column values (servernest.io#503).
func TestOutboxSkipsDbDataResults(t *testing.T) {
	dir := filepath.Join(t.TempDir(), outboxDirName)
	d := newDelivery(dir, time.Now, quietLog())
	d.load()
	d.add(opResult{OperationID: opID(1), Status: "succeeded", Output: json.RawMessage(`{"rows":[["secret-value"]]}`), skipDisk: true}, nil, false)
	if _, err := os.Stat(filepath.Join(dir, opID(1)+".json")); !os.IsNotExist(err) {
		t.Fatalf("a db.data result was written to disk: %v", err)
	}
	// An ordinary result still is written.
	d.add(opResult{OperationID: opID(2), Status: "succeeded", Output: json.RawMessage(`{"ok":true}`)}, nil, false)
	if _, err := os.Stat(filepath.Join(dir, opID(2)+".json")); err != nil {
		t.Fatalf("an ordinary result was not written to disk: %v", err)
	}
}

// An operation ID that isn't in the ID form never becomes a file name, so a hostile gateway can't
// make the agent write outside the outbox (CodeQL go/path-injection, servernest.io#515).
func TestOutboxRefusesPathLikeOperationIDs(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, outboxDirName)
	d := newDelivery(dir, time.Now, quietLog())
	d.load()
	for _, id := range []string{"../escape", "../../tmp/x", "/abs", "a/b", "", ".."} {
		d.add(opResult{OperationID: id, Status: "failed", Output: json.RawMessage(`{}`)}, nil, false)
	}
	var found []string
	_ = filepath.Walk(base, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			found = append(found, p)
		}
		return nil
	})
	if len(found) != 0 {
		t.Fatalf("path-like operation IDs were written to disk: %v", found)
	}
}
