// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"net"
	"testing"
)

func TestEnvQuoteKeepsPasswordsLiteral(t *testing.T) {
	cases := map[string]string{`a$b c#d`: `'a$b c#d'`, `it's"$x\`: `"it's\"\$x\\"`}
	for in, want := range cases {
		if got := envQuote(in); got != want {
			t.Errorf("%q: got %s want %s", in, got, want)
		}
	}
}

func TestExtDBBlockedIP(t *testing.T) {
	for ip, want := range map[string]bool{"127.0.0.1": true, "169.254.169.254": true, "0.0.0.0": true, "::1": true, "10.0.0.5": false, "203.0.113.9": false} {
		if extDBBlockedIP(net.ParseIP(ip)) != want {
			t.Errorf("%s should be blocked=%v", ip, want)
		}
	}
}

func TestExtDBHostRefusesInjection(t *testing.T) {
	for _, h := range []string{"a\nDB_PASSWORD=x", "a b", "a;b", "$(id)", "-x"} {
		if extDBHostRe.MatchString(h) {
			t.Errorf("%q must be refused", h)
		}
	}
	for _, h := range []string{"db.example.com", "10.0.0.5", "2001:db8::1"} {
		if !extDBHostRe.MatchString(h) {
			t.Errorf("%q must work", h)
		}
	}
}
