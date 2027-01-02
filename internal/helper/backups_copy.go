// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// More backup choices (servernest.io#225):
//
//   - A second storage place ("copy"): its own restic repository in another bucket or SFTP
//     server, with its own schedule and clean-up rules. Backups run to it on their own, not
//     copied from the main place, so the copy still works when the main place is gone. It uses
//     the SAME password file as the main place: one encryption password opens both, and
//     backup.rekey changes it on both.
//   - "Keep forever": a restore point with the keepTag is never removed by the clean-up
//     (forget --keep-tag). At most maxKept per place, so it can't fill a storage silently.
//
// Operations name the place with "target": "" (the main place, as older APIs send) or "copy".

// rekeyUndoTimeout limits taking a new password back out after a failed password change.
const rekeyUndoTimeout = 3 * time.Minute

const (
	copyTarget = "copy"
	keepTag    = "servernest-keep"
	maxKept    = 12
)

func validTarget(t string) bool { return t == "" || t == copyTarget }

// configFile is where the settings of one place are kept.
func (e *AppEnv) configFile(target string) string {
	if target == copyTarget {
		return e.backupFile("config-copy.json")
	}
	return e.backupFile("config.json")
}

// knownHostsFile is the one confirmed SFTP host key of one place.
func (e *AppEnv) knownHostsFile(target string) string {
	if target == copyTarget {
		return e.backupFile("known_hosts-copy")
	}
	return e.backupFile("known_hosts")
}

// hasCopy says whether a second place is set up on this server.
func (e *AppEnv) hasCopy() bool {
	_, err := os.Stat(e.configFile(copyTarget))
	return err == nil
}

// targetPayload reads an action's options that are only the place.
func targetPayload(op *ops.Operation) (string, error) {
	var p struct {
		Target string `json:"target"`
	}
	if err := strictPayload(op, &p); err != nil {
		return "", err
	}
	if !validTarget(p.Target) {
		return "", errors.New("invalid storage place")
	}
	return p.Target, nil
}

type resticSnapshot struct {
	ID      string    `json:"id"`
	ShortID string    `json:"short_id"`
	Time    time.Time `json:"time"`
	Tags    []string  `json:"tags"`
	Summary *struct {
		Files int   `json:"total_files_processed"`
		Bytes int64 `json:"total_bytes_processed"`
	} `json:"summary"`
}

func (s resticSnapshot) kept() bool {
	for _, t := range s.Tags {
		if t == keepTag {
			return true
		}
	}
	return false
}

// listSnapshots returns this server's restore points in one place, oldest first (as restic lists them).
func (e *AppEnv) listSnapshots(ctx context.Context, cfg backupConfig) ([]resticSnapshot, error) {
	out, err := e.restic(ctx, cfg, "snapshots", "--json", "--no-lock", "--tag", "servernest")
	if err != nil {
		return nil, fmt.Errorf("could not list backups: %s", scrubSecret(lastLine(out, err)))
	}
	var snaps []resticSnapshot
	if err := json.Unmarshal([]byte(out), &snaps); err != nil {
		return nil, errors.New("unexpected answer from restic")
	}
	return snaps, nil
}

// snapshotRows is the list people see: newest first, at most 60, plus every kept one.
func snapshotRows(snaps []resticSnapshot) []map[string]any {
	list := []map[string]any{}
	for i := len(snaps) - 1; i >= 0; i-- {
		s := snaps[i]
		if len(list) >= 60 && !s.kept() {
			continue
		}
		if len(list) >= 60+maxKept {
			break
		}
		row := map[string]any{"id": s.ShortID, "time": s.Time.UTC(), "kept": s.kept()}
		if s.Summary != nil {
			row["files"], row["bytes"] = s.Summary.Files, s.Summary.Bytes
		}
		list = append(list, row)
	}
	return list
}

// backup.keep marks one restore point "keep forever", or stops keeping it.
func (e *AppEnv) backupKeep(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Snapshot string `json:"snapshot"`
		Keep     bool   `json:"keep"`
		Target   string `json:"target"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !snapshotIDRe.MatchString(p.Snapshot) {
		return nil, errors.New("invalid restore point")
	}
	if !validTarget(p.Target) {
		return nil, errors.New("invalid storage place")
	}
	if !backupTask.TryLock() {
		return nil, errBackupBusy
	}
	defer backupTask.Unlock()
	cfg, err := e.loadBackupConfig(p.Target)
	if err != nil {
		return nil, err
	}
	snaps, err := e.listSnapshots(ctx, cfg)
	if err != nil {
		return nil, err
	}
	var found *resticSnapshot
	kept := 0
	for i := range snaps {
		if snaps[i].kept() {
			kept++
		}
		if snaps[i].ShortID == p.Snapshot || snaps[i].ID == p.Snapshot {
			found = &snaps[i]
		}
	}
	if found == nil || !snapshotIDRe.MatchString(found.ID) {
		return nil, errors.New("this restore point is not in the storage any more; refresh the list")
	}
	if found.kept() != p.Keep {
		if p.Keep && kept >= maxKept {
			return nil, fmt.Errorf("you keep %d backups forever already; stop keeping one first", maxKept)
		}
		change := "--remove"
		if p.Keep {
			change = "--add"
		}
		// restic writes the restore point again with the new tags (it gets a new ID).
		if out, err := e.restic(ctx, cfg, "tag", change, keepTag, found.ID); err != nil {
			return nil, fmt.Errorf("could not change the restore point: %s", scrubSecret(lastLine(out, err)))
		}
		if snaps, err = e.listSnapshots(ctx, cfg); err != nil {
			return nil, err
		}
	}
	return map[string]any{"snapshots": snapshotRows(snaps)}, nil
}

// backup.copy.off forgets the second place on this server. The backups in it stay where they are.
func (e *AppEnv) backupCopyOff(_ context.Context, op *ops.Operation) (any, error) {
	if err := emptyPayload(op); err != nil {
		return nil, err
	}
	if !backupTask.TryLock() {
		return nil, errBackupBusy
	}
	defer backupTask.Unlock()
	for _, f := range []string{e.configFile(copyTarget), e.knownHostsFile(copyTarget)} {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return map[string]any{"removed": true}, nil
}

// placeName is how errors name a place.
func placeName(target string) string {
	if target == copyTarget {
		return "the second storage place"
	}
	return "the storage"
}

// withPlace adds the place to an error about the second place, so people know which one failed.
func withPlace(target string, err error) error {
	if err == nil || target != copyTarget || strings.Contains(err.Error(), "second storage place") {
		return err
	}
	return fmt.Errorf("%s: %w", placeName(target), err)
}

// repositoryID is the restic repository's own ID ("" when it can't be read). It is the same for
// every address that reaches one repository.
func (e *AppEnv) repositoryID(ctx context.Context, c backupConfig) string {
	short, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	out, err := e.restic(short, c, "cat", "config", "--no-lock")
	if err != nil {
		return ""
	}
	var v struct {
		ID string `json:"id"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(out)), &v) != nil {
		return ""
	}
	return v.ID
}

// sameRepository reports whether the copy's settings reach the main place's repository. The API
// compares addresses first; this catches what it can't see (another name, an IP, a port mapping).
func (e *AppEnv) sameRepository(ctx context.Context, copyCfg backupConfig) bool {
	main, err := e.loadBackupConfig("")
	if err != nil {
		return false
	}
	id := e.repositoryID(ctx, copyCfg)
	return id != "" && id == e.repositoryID(ctx, main)
}
