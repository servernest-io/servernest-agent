// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// When the agent restarts during a long change, the helper finishes the work but has
// nobody to tell. It saves the result here so the agent can report it after it is back.

// ResultsDirName sits next to the socket (root:agent 0750). The agent can read it, not change it.
const ResultsDirName = "results"

const (
	// resultKeep is how long a saved result stays. The agent may send it twice; the API ignores repeats.
	resultKeep     = time.Hour
	maxSavedResult = 1 << 20
	maxSavedCount  = 50
)

var resultName = regexp.MustCompile(`^op_[0-9a-z]{26}$`)

// SavedResult is the result of an operation whose agent had gone away.
type SavedResult struct {
	OperationID string         `json:"operation_id"`
	Status      string         `json:"status"`
	Output      any            `json:"output,omitempty"`
	Error       *ResponseError `json:"error,omitempty"`
	StartedAt   time.Time      `json:"started_at"`
	FinishedAt  time.Time      `json:"finished_at"`
}

// saveResult keeps a result nobody could receive. A change that still needs the
// agent's confirmation is not saved: without it the helper undoes the change.
func (s *Server) saveResult(id string, started time.Time, r Response) error {
	if !resultName.MatchString(id) {
		return nil
	}
	b, err := json.Marshal(SavedResult{OperationID: id, Status: r.Status, Output: r.Output, Error: r.Error,
		StartedAt: started.UTC(), FinishedAt: time.Now().UTC()})
	if err != nil || len(b) > maxSavedResult {
		return err
	}
	var top struct {
		Output map[string]json.RawMessage `json:"output"`
	}
	if json.Unmarshal(b, &top) == nil && top.Output["confirm_token"] != nil {
		return nil
	}
	dir := filepath.Join(filepath.Dir(s.Socket), ResultsDirName)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(dir, 0, s.AgentGID); err != nil {
			return err
		}
	}
	pruneResults(dir, time.Now())
	tmp := filepath.Join(dir, id+".tmp")
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(tmp, 0, s.AgentGID); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	}
	return os.Rename(tmp, filepath.Join(dir, id+".json"))
}

// restoreResultAccess runs at start: systemd gives the run folder's contents back to root
// on a restart, and the agent must still be able to read saved results.
func (s *Server) restoreResultAccess() {
	if os.Geteuid() != 0 {
		return
	}
	dir := filepath.Join(filepath.Dir(s.Socket), ResultsDirName)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	_ = os.Chown(dir, 0, s.AgentGID)
	for _, e := range entries {
		if e.Type().IsRegular() {
			_ = os.Lchown(filepath.Join(dir, e.Name()), 0, s.AgentGID)
		}
	}
}

func pruneResults(dir string, now time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if i, err := e.Info(); err == nil && now.Sub(i.ModTime()) > resultKeep {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// ReadSavedResults returns saved results the caller has not seen yet, and marks them seen.
func ReadSavedResults(dir string, now time.Time, seen map[string]time.Time) []SavedResult {
	for k, at := range seen {
		if now.Sub(at) > 2*resultKeep {
			delete(seen, k)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []SavedResult
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !resultName.MatchString(id) || !e.Type().IsRegular() {
			continue
		}
		if _, done := seen[id]; done || len(out) >= maxSavedCount {
			continue
		}
		i, err := e.Info()
		if err != nil || i.Size() > maxSavedResult || now.Sub(i.ModTime()) > resultKeep {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		var r SavedResult
		if err != nil || json.Unmarshal(b, &r) != nil || r.OperationID != id {
			continue
		}
		seen[id] = now
		out = append(out, r)
	}
	return out
}
