// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

func fwHandlers(out any) map[string]ops.Handler {
	return map[string]ops.Handler{"firewall.apply": func(context.Context, *ops.Operation) (any, error) { return out, nil }}
}

func TestFirewallCheckConfirmsAfterReachingGateway(t *testing.T) {
	tries, confirmed := 0, ""
	h := withFirewallCheck(fwHandlers(map[string]any{"confirm_token": "tok", "changed": true}), firewallCheck{
		reach: func(context.Context) error {
			if tries++; tries < 3 {
				return errors.New("no route")
			}
			return nil
		},
		confirm: func(_ context.Context, id, token string) error { confirmed = id + "/" + token; return nil },
		wait:    5 * time.Second, retry: time.Millisecond,
	})
	out, err := h["firewall.apply"](context.Background(), &ops.Operation{ID: "op_1"})
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if confirmed != "op_1/tok" || tries != 3 || m["confirmed"] != true {
		t.Errorf("confirmed %q tries %d out %v", confirmed, tries, m)
	}
	if _, leaked := m["confirm_token"]; leaked {
		t.Error("the token must not leave the server")
	}
}

func TestFirewallCheckNeverConfirmsWithoutGateway(t *testing.T) {
	called := false
	h := withFirewallCheck(fwHandlers(map[string]any{"confirm_token": "tok"}), firewallCheck{
		reach:   func(context.Context) error { return errors.New("no route") },
		confirm: func(context.Context, string, string) error { called = true; return nil },
		wait:    10 * time.Millisecond, retry: time.Millisecond,
	})
	_, err := h["firewall.apply"](context.Background(), &ops.Operation{ID: "op_1"})
	if err == nil || !strings.Contains(err.Error(), "comes back automatically") || called {
		t.Errorf("err %v, confirm called %v", err, called)
	}
}

func TestSSHChangeGetsTheSameCheck(t *testing.T) {
	confirmed := ""
	h := map[string]ops.Handler{"ssh.set": func(context.Context, *ops.Operation) (any, error) {
		return map[string]any{"confirm_token": "tok"}, nil
	}}
	h = withFirewallCheck(h, firewallCheck{
		reach:   func(context.Context) error { return errors.New("down") },
		confirm: func(_ context.Context, id, tok string) error { confirmed = id + tok; return nil },
		wait:    5 * time.Millisecond, retry: time.Millisecond,
	})
	if _, err := h["ssh.set"](context.Background(), &ops.Operation{ID: "op_2"}); err == nil || !strings.Contains(err.Error(), "SSH settings") || confirmed != "" {
		t.Errorf("err %v confirmed %q", err, confirmed)
	}
}

func TestFirewallCheckSkipsChangesWithoutToken(t *testing.T) {
	h := withFirewallCheck(fwHandlers(map[string]any{"changed": false}), firewallCheck{
		reach:   func(context.Context) error { t.Error("no check needed"); return nil },
		confirm: func(context.Context, string, string) error { t.Error("nothing to confirm"); return nil },
		wait:    time.Millisecond, retry: time.Millisecond,
	})
	if _, err := h["firewall.apply"](context.Background(), &ops.Operation{ID: "op_1"}); err != nil {
		t.Fatal(err)
	}
}
