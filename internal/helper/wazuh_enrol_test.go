// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"servernest.io/agent/internal/ops"
)

// servernest.io#438: joining with the enrolment password (port 1515) can be turned off.

func TestWazuhGuardRulesetEnrolOff(t *testing.T) {
	off := false
	r := wazuhGuardRuleset(wazuhAccess{Allow: []string{"203.0.113.7/32"}, Dashboard: []string{}, Enrol: &off})
	drop := strings.Index(r, "tcp dport 1515 drop")
	accept := strings.Index(r, "tcp dport { 1514, 1515 } ip saddr { 203.0.113.7/32 } accept")
	if drop < 0 || accept < 0 || drop > accept {
		t.Fatalf("1515 must be dropped before the listed addresses are let in:\n%s", r)
	}
	// "Open to all" still keeps joining by password off.
	all := wazuhGuardRuleset(wazuhAccess{OpenAll: true, Enrol: &off})
	if !strings.Contains(all, "tcp dport 1515 drop") {
		t.Fatalf("open to all reopened 1515:\n%s", all)
	}
	// On (and "as before", nil): no extra drop.
	on := true
	for _, e := range []*bool{&on, nil} {
		if r := wazuhGuardRuleset(wazuhAccess{Allow: []string{"203.0.113.7/32"}, Enrol: e}); strings.Contains(r, "tcp dport 1515 drop") {
			t.Fatalf("joining is on but 1515 is dropped:\n%s", r)
		}
	}
}

func TestWazuhAccessSavedBeforeEnrolKeepsItOpen(t *testing.T) {
	e := &AppEnv{Root: t.TempDir()}
	mustWrite(t, e.path(wazuhAccessFile), `{"allow":["198.51.100.0/24"],"open_all":false,"dashboard_allow":[]}`)
	if a, _ := e.wazuhAccessSaved(); a.Enrol == nil || !*a.Enrol {
		t.Fatalf("a list saved before #438 = %+v, want joining kept open", a)
	}
	mustWrite(t, e.path(wazuhAccessFile), `{not json`)
	if a, _ := e.wazuhAccessSaved(); a.enrolOpen() {
		t.Fatal("an unreadable file must fail closed")
	}
}

func enrolServer(t *testing.T, saved string) (*fakeSys, *AppEnv) {
	t.Helper()
	f, e := newFakeSys(t, false, false)
	mustWrite(t, e.path(wazuhAnalysisd), "")
	mustWrite(t, e.path(nftBin), "")
	mustWrite(t, e.path(wazuhAccessFile), saved)
	return f, e
}

func accessOp(payload string) *ops.Operation {
	return &ops.Operation{Type: "wazuh.server.access.set", Payload: json.RawMessage(payload)}
}

func TestWazuhAccessSetEnrol(t *testing.T) {
	// A change that doesn't mention joining (an older API, or connecting a server in #434) keeps it.
	_, e := enrolServer(t, `{"allow":[],"open_all":false,"dashboard_allow":[],"enrol_open":false}`)
	if _, err := e.wazuhAccessSet(context.Background(), accessOp(`{"allow":["198.51.100.20"],"open_all":false,"dashboard_allow":[]}`)); err != nil {
		t.Fatal(err)
	}
	if a, _ := e.wazuhAccessSaved(); a.enrolOpen() {
		t.Fatal("changing the list reopened joining by password")
	}
	b, _ := os.ReadFile(e.path(wazuhGuardFile))
	if !strings.Contains(string(b), "tcp dport 1515 drop") {
		t.Fatalf("the loaded rules don't close 1515:\n%s", b)
	}
	// Turned on explicitly.
	if _, err := e.wazuhAccessSet(context.Background(), accessOp(`{"allow":["198.51.100.20"],"open_all":false,"dashboard_allow":[],"enrol_open":true}`)); err != nil {
		t.Fatal(err)
	}
	if a, _ := e.wazuhAccessSaved(); !a.enrolOpen() {
		t.Fatal("joining was not turned on")
	}
	if b, _ := os.ReadFile(e.path(wazuhGuardFile)); strings.Contains(string(b), "tcp dport 1515 drop") {
		t.Fatalf("1515 still closed:\n%s", b)
	}
	if _, err := e.wazuhAccessSet(context.Background(), accessOp(`{"allow":[],"open_all":false,"dashboard_allow":[],"enrol_open":"yes"}`)); err == nil {
		t.Fatal("a non-boolean was accepted")
	}
}

func TestWazuhNewServerStartsWithJoiningOff(t *testing.T) {
	a, err := wazuhNewServerAccess([]string{"198.51.100.7"}, false, nil, nil)
	if err != nil || a.enrolOpen() {
		t.Fatalf("new server = %+v, %v; want joining by password off", a, err)
	}
	on := true
	if a, _ := wazuhNewServerAccess(nil, true, nil, &on); !a.enrolOpen() {
		t.Fatal("asked for joining on, got off")
	}
	if _, err := wazuhNewServerAccess([]string{"0.0.0.0/0"}, false, nil, nil); err == nil {
		t.Fatal("everywhere accepted")
	}
}
