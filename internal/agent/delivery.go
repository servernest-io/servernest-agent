// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"servernest.io/agent/internal/helper"
	"servernest.io/agent/internal/ops"
)

// Operations and their results outlive a connection (servernest.io#493).
//
// Operations wait in one queue that belongs to the agent, not to a connection, and run one at a
// time. A dropped connection no longer throws the queue away or cancels the running operation.
// Every result goes to the outbox first (a file per result, 0600, in the state folder) and is then
// sent on the current connection. With a gateway that confirms results (result_ack) the result is
// forgotten only after operation.result.ok, and sent again on the next connection or after a
// minute until then. Older gateways get each result once, as before.
//
// The gateway sends again what the agent never confirmed. A repeat of an operation the agent
// already has (queued, running, journaled or reported) is ignored: it never runs twice, and it is
// not refused either, because a refusal would replace the real result.

const (
	queueSize       = 8 // operations waiting behind the running one; more are refused as "agent busy"
	outboxDirName   = "outbox"
	outboxKeep      = 3 * time.Hour // as long as the gateways keep an operation open for its result
	outboxMax       = 64            // results kept on disk; more are kept in memory only
	maxPending      = 256           // results kept in memory
	resendAfter     = time.Minute   // an unconfirmed result is sent again after this long
	doneKeep        = 3 * time.Hour // confirmed results are remembered this long, to ignore repeats
	maxDone         = 4096
	maxResultBytes  = maxMessageBytes - 4096 // room for the envelope; the gateway refuses bigger messages
	maxErrorMessage = 2000
)

var errorCodeRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

type resultError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// opResult is what the agent reports when an operation ends (operation.result / operation.recovered).
type opResult struct {
	OperationID string          `json:"operation_id"`
	Status      string          `json:"status"`
	Output      json.RawMessage `json:"output,omitempty"`
	Error       *resultError    `json:"error,omitempty"`
	StartedAt   *time.Time      `json:"started_at,omitempty"`
	FinishedAt  *time.Time      `json:"finished_at,omitempty"`

	// skipDisk keeps a result out of the on-disk outbox (it is re-runnable and read once). Unexported,
	// so it is never serialised; used for database-browser rows, which hold customer data and
	// secret-column values (servernest.io#503).
	skipDisk bool
}

// queuedOp is a dispatched operation waiting to run.
type queuedOp struct {
	id      string // read from the dispatch without trusting it; "" when unreadable
	payload json.RawMessage
	origin  *session // the connection it came on; the latest one when the gateway sent it again
}

// pending is a result the gateway has not confirmed yet.
type pending struct {
	res    opResult
	origin *session
	sentOn *session // nil until sent
	sentAt time.Time
	added  time.Time
	onDisk bool
	helper bool // saved by the helper; its file stays the helper's
}

type delivery struct {
	mu         sync.Mutex
	cur        *session // the live connection, nil between connections
	queue      chan *queuedOp
	queued     map[string]*queuedOp
	running    *queuedOp
	results    map[string]*pending
	done       map[string]time.Time // confirmed results, so a repeat is ignored
	helperSeen map[string]time.Time // helper results already taken into results
	dir        string               // "" when results can't be kept on disk
	now        func() time.Time
	log        *slog.Logger
	kickc      chan struct{}
	sendMu     sync.Mutex // one sender at a time, so a result is never sent twice at once
}

func newDelivery(dir string, now func() time.Time, log *slog.Logger) *delivery {
	return &delivery{queue: make(chan *queuedOp, queueSize), queued: map[string]*queuedOp{},
		results: map[string]*pending{}, done: map[string]time.Time{}, helperSeen: map[string]time.Time{},
		dir: dir, now: now, log: log, kickc: make(chan struct{}, 1)}
}

// load opens the outbox and takes in the results left by an earlier run.
func (d *delivery) load() {
	if err := d.openDir(); err != nil {
		d.log.Warn("results can't be kept on disk; they are kept in memory only", "error", err.Error())
		d.dir = ""
		return
	}
	entries, err := os.ReadDir(d.dir)
	if err != nil {
		d.log.Warn("could not read kept results", "error", err.Error())
		return
	}
	now := d.now()
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, e := range entries {
		path := filepath.Join(d.dir, e.Name())
		info, err := e.Info()
		if err != nil || !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".json") ||
			info.Size() > maxResultBytes || now.Sub(info.ModTime()) > outboxKeep || len(d.results) >= outboxMax {
			_ = os.Remove(path) // also leftovers of an interrupted write
			continue
		}
		b, err := os.ReadFile(path) // #nosec G304 -- a plain file in the agent's own 0700 outbox, name checked by parseOutbox
		if err != nil {
			continue
		}
		res, err := parseOutbox(e.Name(), b)
		if err != nil {
			d.log.Warn("dropping a kept result that can't be read", "file", e.Name(), "error", err.Error())
			_ = os.Remove(path)
			continue
		}
		d.results[res.OperationID] = &pending{res: res, added: info.ModTime(), onDisk: true}
	}
	if n := len(d.results); n > 0 {
		d.log.Info("results kept from before are waiting to be reported", "count", n)
	}
}

// openDir makes the outbox a real 0700 folder (not a link).
func (d *delivery) openDir() error {
	if d.dir == "" {
		return errors.New("no state folder")
	}
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(d.dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a folder", d.dir)
	}
	return os.Chmod(d.dir, 0o700)
}

// persist writes a result to the outbox. Called with mu held.
func (d *delivery) persist(res opResult) bool {
	// The ID becomes a file name: only the operation ID form, never a path (CodeQL go/path-injection,
	// servernest.io#515). Reading the outbox back checks the same.
	if d.dir == "" || res.skipDisk || hasConfirmToken(res.Output) || !ops.ValidID(res.OperationID) {
		return false
	}
	n := 0
	for _, p := range d.results {
		if p.onDisk {
			n++
		}
	}
	if n >= outboxMax {
		d.log.Warn("too many unreported results on disk; this one is kept in memory only", "operation_id", res.OperationID)
		return false
	}
	b, err := json.Marshal(res)
	if err != nil {
		return false
	}
	tmp := filepath.Join(d.dir, res.OperationID+".tmp")
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- fixed folder, checked operation ID
	if err != nil {
		d.log.Warn("could not keep a result on disk", "operation_id", res.OperationID, "error", err.Error())
		return false
	}
	_, werr := f.Write(b)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp, filepath.Join(d.dir, res.OperationID+".json"))
	}
	if werr != nil {
		_ = os.Remove(tmp)
		d.log.Warn("could not keep a result on disk", "operation_id", res.OperationID, "error", werr.Error())
		return false
	}
	return true
}

// hasConfirmToken: a change that waits for the agent's confirmation is never written down
// (the helper follows the same rule); the token never leaves this server anyway.
func hasConfirmToken(out json.RawMessage) bool {
	var top map[string]json.RawMessage
	return json.Unmarshal(out, &top) == nil && top["confirm_token"] != nil
}

// parseOutbox reads one outbox file. The file name must be the operation ID.
func parseOutbox(name string, b []byte) (opResult, error) {
	var r opResult
	id, ok := strings.CutSuffix(name, ".json")
	if !ok || !ops.ValidID(id) {
		return r, errors.New("bad file name")
	}
	if len(b) > maxResultBytes {
		return r, errors.New("too large")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return opResult{}, errors.New("malformed result")
	}
	if dec.More() {
		return opResult{}, errors.New("trailing data")
	}
	switch {
	case r.OperationID != id:
		return opResult{}, errors.New("operation ID does not match the file name")
	case r.Status != "succeeded" && r.Status != "failed":
		return opResult{}, errors.New("bad status")
	case r.Error != nil && (!errorCodeRe.MatchString(r.Error.Code) || len(r.Error.Message) > maxErrorMessage || !utf8.ValidString(r.Error.Message)):
		return opResult{}, errors.New("bad error")
	}
	return r, nil
}

// parseResultOK reads an operation.result.ok payload from the gateway.
func parseResultOK(payload []byte) (string, error) {
	var p struct {
		OperationID string `json:"operation_id"`
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return "", errors.New("malformed confirmation")
	}
	if dec.More() {
		return "", errors.New("trailing data")
	}
	if !ops.ValidID(p.OperationID) {
		return "", errors.New("bad operation ID")
	}
	return p.OperationID, nil
}

// fitResult keeps a result inside what the gateway accepts: a long error message is cut and an
// output too big for one message is replaced (the API does the same for big outputs).
func fitResult(r opResult) opResult {
	if r.Error != nil && len(r.Error.Message) > maxErrorMessage {
		m := r.Error.Message[:maxErrorMessage]
		for !utf8.ValidString(m) {
			m = m[:len(m)-1]
		}
		r.Error = &resultError{Code: r.Error.Code, Message: m}
	}
	if b, err := json.Marshal(r); err == nil && len(b) <= maxResultBytes {
		return r
	}
	r.Output = json.RawMessage(`{"truncated":true}`)
	return r
}

func (d *delivery) setCurrent(s *session) {
	d.mu.Lock()
	d.cur = s
	d.mu.Unlock()
	d.kick()
}

func (d *delivery) clearCurrent(s *session) {
	d.mu.Lock()
	if d.cur == s {
		d.cur = nil
	}
	d.mu.Unlock()
}

// admitResult says what admit did with a dispatched operation.
type admitResult int

const (
	admitted admitResult = iota
	queueFull
	// repeatActive: a repeat of an operation that is queued, running or has a result waiting. Its
	// start or result will be reported on the connection that sent it last.
	repeatActive
	// repeatFinished: a repeat of an operation that ran before (journaled, or its result confirmed).
	// Nothing more will be reported for it, so the repeat is acknowledged at once; otherwise the
	// gateway would keep it as unconfirmed and send it again after every reconnect.
	repeatFinished
)

// admit queues a dispatched operation, or recognises a repeat of one the agent already has.
func (d *delivery) admit(q *queuedOp, journaled func(string) bool) admitResult {
	d.mu.Lock()
	defer d.mu.Unlock()
	if q.id != "" {
		if e := d.queued[q.id]; e != nil {
			e.origin = q.origin
			return repeatActive
		}
		if d.running != nil && d.running.id == q.id {
			d.running.origin = q.origin
			return repeatActive
		}
		if p := d.results[q.id]; p != nil {
			p.origin = q.origin
			return repeatActive
		}
		if _, ok := d.done[q.id]; ok {
			return repeatFinished
		}
		if journaled != nil && journaled(q.id) {
			return repeatFinished
		}
	}
	select {
	case d.queue <- q:
		if q.id != "" {
			d.queued[q.id] = q
		}
		return admitted
	default:
		return queueFull
	}
}

// start marks a queued operation as running.
func (d *delivery) start(q *queuedOp) {
	d.mu.Lock()
	if d.queued[q.id] == q {
		delete(d.queued, q.id)
	}
	d.running = q
	d.mu.Unlock()
}

func (d *delivery) stop(q *queuedOp) {
	d.mu.Lock()
	if d.running == q {
		d.running = nil
	}
	d.mu.Unlock()
}

// originIfCurrent returns the operation's connection while it is the live one.
func (d *delivery) originIfCurrent(q *queuedOp) *session {
	d.mu.Lock()
	defer d.mu.Unlock()
	if q.origin != nil && q.origin == d.cur {
		return q.origin
	}
	return nil
}

// add keeps a result until the gateway confirms it. The first result for an operation wins.
func (d *delivery) add(res opResult, q *queuedOp, fromHelper bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	id := res.OperationID
	if _, ok := d.done[id]; ok || d.results[id] != nil {
		return
	}
	if len(d.results) >= maxPending {
		d.dropOldest()
	}
	p := &pending{res: res, added: d.now(), helper: fromHelper}
	if q != nil {
		p.origin = q.origin
	}
	if !fromHelper {
		p.onDisk = d.persist(res)
	}
	d.results[id] = p
}

// dropOldest makes room in memory. Called with mu held.
func (d *delivery) dropOldest() {
	var oldest *pending
	for _, p := range d.results {
		if oldest == nil || p.added.Before(oldest.added) {
			oldest = p
		}
	}
	if oldest != nil {
		d.log.Warn("too many unreported results; dropping the oldest", "operation_id", oldest.res.OperationID)
		d.forget(oldest.res.OperationID)
	}
}

// forget drops a result for good. Called with mu held.
func (d *delivery) forget(id string) {
	p := d.results[id]
	if p == nil {
		return
	}
	delete(d.results, id)
	if p.onDisk && d.dir != "" {
		if err := os.Remove(filepath.Join(d.dir, id+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			d.log.Warn("could not remove a reported result", "operation_id", id, "error", err.Error())
		}
	}
	now := d.now()
	if len(d.done) >= maxDone {
		for k, at := range d.done {
			if now.Sub(at) > doneKeep || len(d.done) >= maxDone {
				delete(d.done, k)
			}
		}
	}
	d.done[id] = now
}

// confirm forgets a result the gateway stored.
func (d *delivery) confirm(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.results[id] != nil {
		d.forget(id)
	}
}

// waiting lists the operations whose results wait for a confirmation.
func (d *delivery) waiting() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for id := range d.results {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// takeHelperResults takes results the helper saved while the agent was away.
func (d *delivery) takeHelperResults(dir string) {
	if dir == "" {
		return
	}
	d.mu.Lock()
	saved := helper.ReadSavedResults(dir, d.now(), d.helperSeen)
	d.mu.Unlock()
	for _, r := range saved {
		res := opResult{OperationID: r.OperationID, Status: r.Status}
		if r.Output != nil {
			b, err := json.Marshal(r.Output)
			if err != nil {
				continue
			}
			res.Output = b
		}
		if r.Error != nil {
			res.Error = &resultError{Code: r.Error.Code, Message: r.Error.Message}
		}
		if !r.StartedAt.IsZero() {
			res.StartedAt = &r.StartedAt
		}
		if !r.FinishedAt.IsZero() {
			res.FinishedAt = &r.FinishedAt
		}
		d.log.Info("reporting a result saved during a restart", "operation_id", r.OperationID, "status", r.Status)
		d.add(fitResult(res), nil, true)
	}
}

// kick asks the sender to send what is waiting.
func (d *delivery) kick() {
	select {
	case d.kickc <- struct{}{}:
	default:
	}
}

// sendLoop sends waiting results whenever kicked, until ctx ends.
func (d *delivery) sendLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.kickc:
			d.sendWaiting(ctx)
		}
	}
}

// sendWaiting sends each result not yet sent on the live connection, or sent there more than a
// minute ago without a confirmation. A result goes as operation.result only on the connection
// its operation came on, the first time; otherwise as operation.recovered, which any gateway
// accepts for an operation still waiting for its result.
func (d *delivery) sendWaiting(ctx context.Context) {
	d.sendMu.Lock()
	defer d.sendMu.Unlock()
	d.mu.Lock()
	s := d.cur
	if s == nil {
		d.mu.Unlock()
		return
	}
	now := d.now()
	var todo []*pending
	for _, p := range d.results {
		if p.sentOn != s || now.Sub(p.sentAt) >= resendAfter {
			todo = append(todo, p)
		}
	}
	d.mu.Unlock()
	slices.SortFunc(todo, func(a, b *pending) int { return a.added.Compare(b.added) })
	for _, p := range todo {
		d.mu.Lock()
		typ := "operation.recovered"
		if p.origin == s && p.sentOn == nil {
			typ = "operation.result"
		}
		res := p.res
		d.mu.Unlock()
		if typ == "operation.recovered" && !s.recovers {
			continue // this gateway can't take it; kept for the next one
		}
		if _, err := s.send(ctx, typ, res); err != nil {
			d.log.Info("could not send a result; it is kept and sent again", "operation_id", res.OperationID, "error", err.Error())
			return
		}
		d.mu.Lock()
		if s.acks {
			p.sentOn, p.sentAt = s, now
		} else if d.results[res.OperationID] == p {
			d.forget(res.OperationID) // an older gateway never confirms: sent once, as before
		}
		d.mu.Unlock()
	}
}
