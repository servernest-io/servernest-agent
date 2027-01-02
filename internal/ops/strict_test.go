// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package ops

import "testing"

// TestStrictDecodeOneValueOnly: strictDecode takes exactly one JSON value and only whitespace after
// it. A stray "]" or "}" used to pass because dec.More() reports false for them (servernest.io#524).
func TestStrictDecodeOneValueOnly(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		ok   bool
	}{
		{"object", `{"a":"x"}`, true},
		{"trailing whitespace", "{\"a\":\"x\"} \t\r\n ", true},
		{"leading whitespace", "\n {\"a\":\"x\"}", true},
		{"trailing ]", `{"a":"x"}]`, false},
		{"trailing }", `{"a":"x"}}`, false},
		{"trailing ] after whitespace", "{\"a\":\"x\"}\n]", false},
		{"trailing garbage", `{"a":"x"}garbage`, false},
		{"trailing comma", `{"a":"x"},`, false},
		{"trailing colon", `{"a":"x"}:`, false},
		{"trailing NUL", "{\"a\":\"x\"}\x00", false},
		{"second object", `{"a":"x"}{"a":"y"}`, false},
		{"second object after newline", "{\"a\":\"x\"}\n{\"a\":\"y\"}", false},
		{"second value", `{"a":"x"} 1`, false},
		{"unknown field", `{"b":"x"}`, false},
		{"empty", ``, false},
		{"whitespace only", " \n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var v struct {
				A string `json:"a"`
			}
			err := strictDecode([]byte(tc.in), &v)
			if (err == nil) != tc.ok {
				t.Fatalf("strictDecode(%q) = %v, want ok=%v", tc.in, err, tc.ok)
			}
		})
	}
}

// TestVerifyRefusesTrailingBytes: the dispatch and the signed claim both go through strictDecode.
func TestVerifyRefusesTrailingBytes(t *testing.T) {
	for _, tail := range []string{"]", "}", "garbage", `{"operation":"x"}`} {
		t.Run("dispatch "+tail, func(t *testing.T) {
			v, priv := verifier(t)
			_, err := v.Verify(append(signed(t, priv, claim(nil)), tail...))
			wantReject(t, err, "malformed dispatch")
		})
		t.Run("claim "+tail, func(t *testing.T) {
			v, priv := verifier(t)
			_, err := v.Verify(signed(t, priv, claim(nil)+tail))
			wantReject(t, err, "malformed operation")
		})
	}
	t.Run("whitespace after the dispatch is fine", func(t *testing.T) {
		v, priv := verifier(t)
		if _, err := v.Verify(append(signed(t, priv, claim(nil)), " \n"...)); err != nil {
			t.Fatalf("want accepted, got %v", err)
		}
	})
	t.Run("whitespace after the claim is fine", func(t *testing.T) {
		v, priv := verifier(t)
		if _, err := v.Verify(signed(t, priv, claim(nil)+" \n")); err != nil {
			t.Fatalf("want accepted, got %v", err)
		}
	})
}
