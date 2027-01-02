// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package localhttp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/key":
			_, _ = w.Write([]byte(r.Header.Get("X-Key")))
		case "/big":
			_, _ = w.Write([]byte(strings.Repeat("x", 100)))
		case "/away":
			http.Redirect(w, r, "http://example.com/", http.StatusFound)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()
	if !strings.HasPrefix(srv.URL, "http://127.0.0.1:") {
		t.Skip("test server is not on 127.0.0.1")
	}
	code, b, err := Get(t.Context(), srv.URL+"/key", 100, http.Header{"X-Key": {"abc"}})
	if err != nil || code != 200 || string(b) != "abc" {
		t.Errorf("Get(/key) = %d %q %v, want 200 abc", code, b, err)
	}
	if _, _, err := Get(t.Context(), srv.URL+"/big", 10, nil); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Get(/big) error = %v, want ErrTooLarge", err)
	}
	if code, _, err := Get(t.Context(), srv.URL+"/away", 1000, nil); err != nil || code != http.StatusFound {
		t.Errorf("Get(/away) = %d %v, want 302 (not followed)", code, err)
	}
	for _, u := range []string{"http://example.com/", "https://127.0.0.1:1/", "http://127.0.0.1.evil.com:80/", "http://10.0.0.1:80/", "http://127.0.0.1:80@example.com/", "http://[::1]:80@example.com/", "http://127.0.0.1:/", "file:///etc/passwd"} {
		if _, _, err := Get(t.Context(), u, 10, nil); !errors.Is(err, ErrNotLocal) {
			t.Errorf("Get(%q) error = %v, want ErrNotLocal", u, err)
		}
	}
}
