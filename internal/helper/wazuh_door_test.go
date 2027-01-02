// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

func TestWazuhDoorAddr(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"203.0.113.7", "203.0.113.7"},
		{"2001:db8::7", "2001:db8::7"},
		{"::ffff:203.0.113.7", "203.0.113.7"},
		{"192.168.1.20", "192.168.1.20"}, // same network as a Wazuh server behind a router
		{"127.0.0.1", ""},
		{"0.0.0.0", ""},
		{"::", ""},
		{"169.254.169.254", ""},
		{"fe80::1", ""},
		{"fe80::1%eth0", ""},
		{"224.0.0.1", ""},
		{"203.0.113.0/24", ""}, // one address, never a range
		{"203.0.113.7 timeout 999d", ""},
		{"203.0.113.7 }; flush ruleset; {", ""},
		{"", ""},
	} {
		got, err := wazuhDoorAddr(tc.in)
		if tc.want == "" {
			if err == nil {
				t.Errorf("wazuhDoorAddr(%q) = %v, want refused", tc.in, got)
			}
			continue
		}
		if err != nil || got.String() != tc.want {
			t.Errorf("wazuhDoorAddr(%q) = %v, %v; want %s", tc.in, got, err, tc.want)
		}
	}
}

func FuzzWazuhDoorAddr(f *testing.F) {
	seed(f, "203.0.113.7", "2001:db8::1", "127.0.0.1", "1.2.3.4 }", "fe80::1%x", "::ffff:10.0.0.1")
	f.Fuzz(func(t *testing.T, s string) {
		a, err := wazuhDoorAddr(s)
		if err != nil {
			return
		}
		if strings.ContainsAny(a.String(), " {};/%\n") || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
			t.Fatalf("wazuhDoorAddr(%q) let %q through", s, a)
		}
	})
}

func TestWazuhGuardRulesetHasTheDoor(t *testing.T) {
	r := wazuhGuardRuleset(wazuhAccess{Allow: []string{"203.0.113.7/32"}, Dashboard: []string{}})
	for _, want := range []string{"set door4 {", "type ipv4_addr", "set door6 {", "type ipv6_addr", "flags timeout",
		"tcp dport 8443 ip saddr @door4 accept", "tcp dport 8443 ip6 saddr @door6 accept"} {
		if !strings.Contains(r, want) {
			t.Errorf("ruleset is missing %q:\n%s", want, r)
		}
	}
	// The door comes before the dashboard's drop, and it never opens the agent ports.
	if strings.Index(r, "@door4 accept") > strings.Index(r, "tcp dport 8443 drop") {
		t.Errorf("the door comes after the drop:\n%s", r)
	}
	if strings.Contains(r, "1515 } ip saddr @door") || strings.Contains(r, "1514, 1515 } ip6 saddr @door") {
		t.Errorf("the door opens the agent ports:\n%s", r)
	}
}

func doorServer(t *testing.T) (*fakeSys, *AppEnv) {
	t.Helper()
	f, e := newFakeSys(t, false, false)
	f.users["wazuh-dashboard"] = true
	mustWrite(t, e.path(wazuhAnalysisd), "")
	mustWrite(t, e.path(wazuhDashYML), wazuhDashYMLText(false))
	mustWrite(t, e.path(nftBin), "")
	mustWrite(t, e.path(wazuhAccessFile), `{"allow":["198.51.100.0/24"],"open_all":false,"dashboard_allow":[]}`)
	now := time.Date(2026, 11, 25, 20, 0, 0, 0, time.UTC)
	e.Now = func() time.Time { return now }
	e.WazuhDash = func(context.Context) error { return nil }
	return f, e
}

func doorOp(payload string) *ops.Operation {
	return &ops.Operation{ID: "op_d", Type: "wazuh.server.dashboard.open", Payload: json.RawMessage(payload)}
}

func callIndex(calls []string, prefix string) int {
	for i, c := range calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

func TestWazuhDoorOpenAndClose(t *testing.T) {
	f, e := doorServer(t)
	out, err := e.wazuhDoorOpen(context.Background(), doorOp(`{"addr":"203.0.113.7","minutes":60}`))
	if err != nil {
		t.Fatal(err)
	}
	door, _ := out.(map[string]any)["door"].(map[string]any)
	if door["addr"] != "203.0.113.7" || door["until"] != "2026-11-25T21:00:00Z" {
		t.Fatalf("door = %v", door)
	}
	timer := callIndex(f.calls, "systemctl restart servernest-wazuh-door.timer")
	add := callIndex(f.calls, "nft add element inet servernest_wazuh door4 { 203.0.113.7 timeout 60m }")
	listen := callIndex(f.calls, "systemctl restart wazuh-dashboard")
	if timer < 0 || add < 0 || listen < 0 || timer > add || add > listen {
		t.Fatalf("want the closing timer, then the address, then the dashboard: %q", f.calls)
	}
	if b, _ := os.ReadFile(e.path(wazuhDashYML)); !strings.Contains(string(b), "server.host: 0.0.0.0") {
		t.Fatalf("the dashboard still listens locally only:\n%s", b)
	}
	unit, _ := os.ReadFile(e.path(wazuhDoorUnit))
	for _, want := range []string{"nft flush set inet servernest_wazuh door4", "nft flush set inet servernest_wazuh door6",
		wazuhDashLocalYML + " " + wazuhDashYML, "systemctl restart wazuh-dashboard"} {
		if !strings.Contains(string(unit), want) {
			t.Errorf("the closing unit is missing %q:\n%s", want, unit)
		}
	}
	if strings.Contains(string(unit), "203.0.113.7") {
		t.Errorf("the closing unit holds a value from the request:\n%s", unit)
	}
	if local, _ := os.ReadFile(e.path(wazuhDashLocalYML)); !strings.Contains(string(local), "server.host: 127.0.0.1") {
		t.Errorf("the local copy to put back = %s", local)
	}
	if timerText, _ := os.ReadFile(e.path(wazuhDoorTimer)); !strings.Contains(string(timerText), "OnActiveSec=3600s") {
		t.Errorf("timer = %s", timerText)
	}

	f.calls = nil
	if _, err := e.wazuhDoorClose(context.Background(), &ops.Operation{Payload: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if callIndex(f.calls, "systemctl start servernest-wazuh-door.service") < 0 || callIndex(f.calls, "nft flush set inet servernest_wazuh door4") < 0 {
		t.Fatalf("close did not close: %q", f.calls)
	}
	if _, err := os.Stat(e.path(wazuhDoorFile)); !os.IsNotExist(err) || e.wazuhDoorNow() != nil {
		t.Fatal("the door is still marked open")
	}
}

func TestWazuhDoorRefusals(t *testing.T) {
	for name, payload := range map[string]string{
		"loopback":      `{"addr":"127.0.0.1","minutes":60}`,
		"range":         `{"addr":"203.0.113.0/24","minutes":60}`,
		"everywhere":    `{"addr":"0.0.0.0","minutes":60}`,
		"too long":      `{"addr":"203.0.113.7","minutes":61}`,
		"zero":          `{"addr":"203.0.113.7","minutes":0}`,
		"unknown field": `{"addr":"203.0.113.7","minutes":5,"ports":"22"}`,
	} {
		t.Run(name, func(t *testing.T) {
			f, e := doorServer(t)
			if _, err := e.wazuhDoorOpen(context.Background(), doorOp(payload)); err == nil {
				t.Fatal("accepted")
			}
			if callIndex(f.calls, "nft add element") >= 0 {
				t.Fatalf("something was opened: %q", f.calls)
			}
		})
	}
	t.Run("no dashboard", func(t *testing.T) {
		_, e := doorServer(t)
		_ = os.Remove(e.path(wazuhDashYML))
		if _, err := e.wazuhDoorOpen(context.Background(), doorOp(`{"addr":"203.0.113.7","minutes":5}`)); err == nil || !strings.Contains(err.Error(), "no dashboard") {
			t.Fatalf("got %v", err)
		}
	})
}

func TestWazuhDoorClosesWhenOpeningFails(t *testing.T) {
	f, e := doorServer(t)
	f.fail = "nft add element"
	if _, err := e.wazuhDoorOpen(context.Background(), doorOp(`{"addr":"2001:db8::7","minutes":5}`)); err == nil {
		t.Fatal("no error")
	}
	if callIndex(f.calls, "systemctl start servernest-wazuh-door.service") < 0 {
		t.Fatalf("the half-open door was not closed: %q", f.calls)
	}
	if b, _ := os.ReadFile(e.path(wazuhDashYML)); strings.Contains(string(b), "0.0.0.0") {
		t.Fatal("the dashboard was opened although the address could not be added")
	}
}

func TestWazuhDoorExpiredIsClosedByTheCheck(t *testing.T) {
	f, e := doorServer(t)
	if _, err := e.wazuhDoorOpen(context.Background(), doorOp(`{"addr":"203.0.113.7","minutes":5}`)); err != nil {
		t.Fatal(err)
	}
	later := time.Date(2026, 11, 25, 20, 6, 0, 0, time.UTC)
	e.Now = func() time.Time { return later }
	if e.wazuhDoorNow() != nil {
		t.Fatal("an expired door counts as open")
	}
	f.calls = nil
	_ = e.wazuhGuardCheck(context.Background())
	if callIndex(f.calls, "systemctl start servernest-wazuh-door.service") < 0 {
		t.Fatalf("the regular check did not close an expired door: %q", f.calls)
	}
}

func TestWazuhAccessSetClosesAnOpenDoor(t *testing.T) {
	f, e := doorServer(t)
	if _, err := e.wazuhDoorOpen(context.Background(), doorOp(`{"addr":"203.0.113.7","minutes":30}`)); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	_, _ = e.wazuhAccessSet(context.Background(), &ops.Operation{Payload: json.RawMessage(`{"allow":["198.51.100.0/24"],"open_all":false,"dashboard_allow":["192.0.2.4"]}`)})
	if callIndex(f.calls, "systemctl start servernest-wazuh-door.service") < 0 {
		t.Fatalf("saving a new list left the door open: %q", f.calls)
	}
}

// The door says "open" only once the dashboard answers after its restart (servernest.io#474).
func TestWazuhDoorWaitsForTheDashboard(t *testing.T) {
	f, e := doorServer(t)
	e.WazuhDashWait = time.Second
	tries, firstAt := 0, -1
	e.WazuhDash = func(context.Context) error {
		if tries == 0 {
			firstAt = len(f.calls)
		}
		tries++
		if tries < 4 {
			return errors.New("connection refused")
		}
		return nil
	}
	out, err := e.wazuhDoorOpen(context.Background(), doorOp(`{"addr":"203.0.113.7","minutes":60}`))
	if err != nil {
		t.Fatal(err)
	}
	if tries != 4 {
		t.Fatalf("asked the dashboard %d times, want 4 (until it answers)", tries)
	}
	if restart := callIndex(f.calls, "systemctl restart wazuh-dashboard"); restart < 0 || firstAt <= restart {
		t.Fatalf("the dashboard was asked before its restart (%d, restart %d): %q", firstAt, restart, f.calls)
	}
	if door, _ := out.(map[string]any)["door"].(map[string]any); door["addr"] != "203.0.113.7" {
		t.Fatalf("door = %v", out)
	}
	if callIndex(f.calls, "systemctl start servernest-wazuh-door.service") >= 0 || e.wazuhDoorNow() == nil {
		t.Fatalf("an answering dashboard was closed again: %q", f.calls)
	}
}

func TestWazuhDoorClosesWhenTheDashboardNeverAnswers(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(e *AppEnv)
		want string
	}{
		{"no answer", func(e *AppEnv) {
			e.WazuhDashWait = 50 * time.Millisecond
			e.WazuhDash = func(context.Context) error { return errors.New("connection refused") }
		}, "did not answer in time"},
		{"no CA to check it with", func(e *AppEnv) { e.WazuhDash = nil }, "CA certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, e := doorServer(t)
			tc.set(e)
			start := time.Now()
			out, err := e.wazuhDoorOpen(context.Background(), doorOp(`{"addr":"203.0.113.7","minutes":60}`))
			if err == nil || !strings.Contains(err.Error(), tc.want) || out != nil {
				t.Fatalf("got %v, %v; want an error with %q", out, err, tc.want)
			}
			if strings.Contains(err.Error(), "refused") {
				t.Errorf("the probe's own error is shown: %v", err)
			}
			if time.Since(start) > 10*time.Second {
				t.Errorf("the wait ran past its cap: %v", time.Since(start))
			}
			if callIndex(f.calls, "systemctl start servernest-wazuh-door.service") < 0 {
				t.Fatalf("the door was left open: %q", f.calls)
			}
			if _, err := os.Stat(e.path(wazuhDoorFile)); !os.IsNotExist(err) || e.wazuhDoorNow() != nil {
				t.Fatal("the door is still marked open")
			}
		})
	}
}

func TestWazuhDoorStopsWaitingWhenCancelled(t *testing.T) {
	f, e := doorServer(t)
	e.WazuhDashWait = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tries := 0
	e.WazuhDash = func(context.Context) error {
		tries++
		cancel()
		return errors.New("connection refused")
	}
	start := time.Now()
	_, err := e.wazuhDoorOpen(ctx, doorOp(`{"addr":"203.0.113.7","minutes":60}`))
	if err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("got %v", err)
	}
	if tries != 1 || time.Since(start) > 10*time.Second {
		t.Fatalf("kept waiting after the cancel: %d tries in %v", tries, time.Since(start))
	}
	// Closing again still runs, although the operation's context is done.
	if callIndex(f.calls, "systemctl start servernest-wazuh-door.service") < 0 {
		t.Fatalf("the door was left open: %q", f.calls)
	}
	if e.wazuhDoorNow() != nil {
		t.Fatal("the door is still marked open")
	}
}

func TestWazuhDashAnswers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		ok     bool
	}{
		{"sign-in page", http.StatusOK, true},
		{"redirect to sign-in", http.StatusFound, true},
		{"needs a login", http.StatusUnauthorized, true},
		{"not ready yet", http.StatusServiceUnavailable, false},
		{"server error", http.StatusInternalServerError, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.status == http.StatusFound {
					http.Redirect(w, r, "/app/login", tc.status)
					return
				}
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()
			c := srv.Client()
			c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			err := wazuhDashAnswers(context.Background(), c, srv.URL+"/")
			if (err == nil) != tc.ok {
				t.Fatalf("status %d: err = %v, want ok=%v", tc.status, err, tc.ok)
			}
		})
	}
	t.Run("connection refused", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.NotFoundHandler())
		c, url := srv.Client(), srv.URL
		srv.Close()
		if err := wazuhDashAnswers(context.Background(), c, url); err == nil {
			t.Fatal("a closed port counts as an answer")
		}
	})
}
