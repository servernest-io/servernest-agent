// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"

	"servernest.io/agent/internal/ops"
)

// backup.rekey changes the repository password (#173). restic keeps one data key and wraps it
// with each password ("key"), so nothing is uploaded again:
//  1. note the ID of the key that opens the repository now,
//  2. `restic key add` with the new password (from a 0600 file, never argv),
//  3. check the new password opens the repository, then make it the password file,
//  4. `restic key remove` the old key.
//
// If step 4 fails, the new password is already in use and the result says the old one still
// works, so the customer can try again.

var resticKeyIDRe = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

type resticKey struct {
	Current bool   `json:"current"`
	ID      string `json:"id"`
}

// currentKeyID returns the ID of the key that the given password file opens.
func (e *AppEnv) currentKeyID(ctx context.Context, cfg backupConfig, passFile string) (string, error) {
	out, err := e.resticWith(ctx, cfg, passFile, "key", "list", "--json", "--no-lock")
	if err != nil {
		return "", fmt.Errorf("could not read the repository keys: %s", scrubSecret(lastLine(out, err)))
	}
	return parseCurrentKey(out)
}

func parseCurrentKey(out string) (string, error) {
	var keys []resticKey
	if err := json.Unmarshal([]byte(out), &keys); err != nil {
		return "", errors.New("unexpected answer from restic")
	}
	id := ""
	for _, k := range keys {
		if k.Current {
			if id != "" || !resticKeyIDRe.MatchString(k.ID) {
				return "", errors.New("unexpected answer from restic")
			}
			id = k.ID
		}
	}
	if id == "" {
		return "", errors.New("unexpected answer from restic")
	}
	return id, nil
}

func (e *AppEnv) backupRekey(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		SealedPassword string `json:"sealed_password"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	pw, err := e.openSealed(p.SealedPassword, "backup password")
	if err != nil {
		return nil, err
	}
	if err := validRepoPassword(pw); err != nil {
		return nil, err
	}
	if !backupTask.TryLock() {
		return nil, errBackupBusy
	}
	defer backupTask.Unlock()
	cfg, err := e.loadBackupConfig("")
	if err != nil {
		return nil, err
	}
	// With a second place, both repositories change, or neither does (servernest.io#225).
	places := []backupConfig{cfg}
	if e.hasCopy() {
		c, err := e.loadBackupConfig(copyTarget)
		if err != nil {
			return nil, err
		}
		places = append(places, c)
	}
	passFile := e.backupFile("restic.pass")
	old, err := os.ReadFile(passFile)
	if err != nil {
		return nil, errors.New("this server has no backup password yet")
	}
	if subtle.ConstantTimeCompare(old, pw) == 1 {
		return nil, errors.New("the new password is the same as the current one")
	}

	oldIDs := make([]string, len(places))
	for i, c := range places {
		if oldIDs[i], err = e.currentKeyID(ctx, c, passFile); err != nil {
			return nil, withPlace(c.target, err)
		}
	}
	newFile := e.backupFile("restic.pass.new")
	if err := writeAtomic(newFile, string(pw), 0o600); err != nil {
		return nil, err
	}
	defer os.Remove(newFile)
	added := []int{}
	undo := func() {
		// Take the new password out of the places that already have it: the old one stays the only one.
		// Its own time limit: the operation's may already be used up (that can be why we undo).
		uctx, cancel := context.WithTimeout(context.Background(), rekeyUndoTimeout)
		defer cancel()
		for _, i := range added {
			if id, err := e.currentKeyID(uctx, places[i], newFile); err == nil && id != oldIDs[i] {
				_, _ = e.restic(uctx, places[i], "key", "remove", id)
			}
		}
	}
	for i, c := range places {
		if out, err := e.restic(ctx, c, "key", "add", "--new-password-file", newFile); err != nil {
			undo()
			return nil, withPlace(c.target, fmt.Errorf("could not add the new password: %s; the old password is still in use", scrubSecret(lastLine(out, err))))
		}
		added = append(added, i)
		if newID, err := e.currentKeyID(ctx, c, newFile); err != nil || newID == oldIDs[i] {
			undo()
			// The old password still works and is still the one in use; nothing else changed.
			return nil, withPlace(c.target, errors.New("the new password was added but does not open the repository; the old password is still in use"))
		}
	}
	if err := os.Rename(newFile, passFile); err != nil {
		undo()
		return nil, err
	}
	removed := true
	for i, c := range places {
		if _, err := e.restic(ctx, c, "key", "remove", oldIDs[i]); err != nil {
			removed = false
		}
	}
	return map[string]any{"old_key_removed": removed, "places": len(places)}, nil
}
