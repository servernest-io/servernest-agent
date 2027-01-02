// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

const testResultID = "op_01m70abcdefghjkmnpqrstvwxy"

func TestSavedResultIsReadOnce(t *testing.T) {
	dir := t.TempDir()
	s := &Server{Socket: filepath.Join(dir, "h.sock")}
	if err := s.saveResult(testResultID, time.Now(), Response{Status: "succeeded", Output: map[string]any{"version": "8.4"}}); err != nil {
		t.Fatal(err)
	}
	seen := map[string]time.Time{}
	got := ReadSavedResults(filepath.Join(dir, ResultsDirName), time.Now(), seen)
	if len(got) != 1 || got[0].OperationID != testResultID || got[0].Status != "succeeded" {
		t.Fatalf("got %+v", got)
	}
	if again := ReadSavedResults(filepath.Join(dir, ResultsDirName), time.Now(), seen); len(again) != 0 {
		t.Fatalf("sent twice: %+v", again)
	}
}

func TestSavedResultSkipsUnsafe(t *testing.T) {
	dir := t.TempDir()
	s := &Server{Socket: filepath.Join(dir, "h.sock")}
	_ = s.saveResult("../../etc/x", time.Now(), Response{Status: "succeeded"})
	_ = s.saveResult(testResultID, time.Now(), Response{Status: "succeeded", Output: map[string]any{"confirm_token": "abc"}})
	if _, err := os.Stat(filepath.Join(dir, ResultsDirName)); !os.IsNotExist(err) {
		t.Fatalf("nothing should be saved: %v", err)
	}
}

func TestOldSavedResultIgnoredAndPruned(t *testing.T) {
	dir := t.TempDir()
	s := &Server{Socket: filepath.Join(dir, "h.sock")}
	if err := s.saveResult(testResultID, time.Now(), Response{Status: "failed"}); err != nil {
		t.Fatal(err)
	}
	rd := filepath.Join(dir, ResultsDirName)
	later := time.Now().Add(2 * time.Hour)
	if got := ReadSavedResults(rd, later, map[string]time.Time{}); len(got) != 0 {
		t.Fatalf("old result sent: %+v", got)
	}
	pruneResults(rd, later)
	if left, _ := os.ReadDir(rd); len(left) != 0 {
		t.Fatalf("not pruned: %v", left)
	}
}
