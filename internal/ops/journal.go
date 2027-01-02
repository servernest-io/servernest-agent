// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package ops

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// JournalFile records operation IDs this agent has accepted.
const JournalFile = "ops-journal.json"

// Journal remembers accepted operation IDs until shortly after they expire,
// so a replayed operation is never run twice (also across restarts).
type Journal struct {
	path string
	mu   sync.Mutex
	seen map[string]time.Time
	now  func() time.Time
}

func OpenJournal(stateDir string, now func() time.Time) (*Journal, error) {
	j := &Journal{path: filepath.Join(stateDir, JournalFile), seen: map[string]time.Time{}, now: now}
	b, err := os.ReadFile(j.path)
	if errors.Is(err, os.ErrNotExist) {
		return j, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &j.seen); err != nil {
		return nil, err
	}
	return j, nil
}

// Has says whether id was accepted before. A repeat delivery of an operation (the gateway sends
// again what a dropped connection may have lost) is then ignored, not run and not refused, so it
// can't replace the real result (servernest.io#493).
func (j *Journal) Has(id string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	_, ok := j.seen[id]
	return ok
}

// Record stores id and returns false if it was already there.
func (j *Journal) Record(id string, expires time.Time) (bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if _, ok := j.seen[id]; ok {
		return false, nil
	}
	now := j.now()
	for k, exp := range j.seen {
		if now.After(exp.Add(time.Hour)) {
			delete(j.seen, k)
		}
	}
	j.seen[id] = expires
	b, err := json.Marshal(j.seen)
	if err != nil {
		return false, err
	}
	tmp := j.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		delete(j.seen, id)
		return false, err
	}
	if err := os.Rename(tmp, j.path); err != nil {
		delete(j.seen, id)
		return false, err
	}
	return true, nil
}
