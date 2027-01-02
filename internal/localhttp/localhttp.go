// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

// Package localhttp asks services on this machine over plain HTTP: localhost only, GET only, short time
// limits, size limits, no redirects and no proxy. The agent uses it to find and read self-hosted apps and
// the helper uses it for the few checks that need an API key the customer gave us.
package localhttp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Timeout is the most one request may take, connection included.
const Timeout = 2 * time.Second

// ErrNotLocal is returned for any address other than 127.0.0.1 or [::1].
var ErrNotLocal = errors.New("not a local address")

// ErrTooLarge is returned when the answer is larger than the limit.
var ErrTooLarge = errors.New("answer too large")

// IsLocal is true for http://127.0.0.1:<port>/... and http://[::1]:<port>/... only.
// A prefix check alone is not enough: "http://127.0.0.1:80@example.com/" names example.com.
func IsLocal(raw string) bool {
	if !strings.HasPrefix(raw, "http://127.0.0.1:") && !strings.HasPrefix(raw, "http://[::1]:") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Port() == "" {
		return false
	}
	h := u.Hostname()
	return h == "127.0.0.1" || h == "::1"
}

// Get asks a local URL and returns the status code and at most limit bytes of the answer. header may be
// nil; it carries an API key only when the customer gave one for this app.
func Get(ctx context.Context, rawURL string, limit int64, header http.Header) (int, []byte, error) {
	if !IsLocal(rawURL) {
		return 0, nil, ErrNotLocal
	}
	client := &http.Client{
		Timeout:       Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true,
			DialContext: (&net.Dialer{Timeout: Timeout}).DialContext},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return res.StatusCode, nil, err
	}
	if int64(len(b)) > limit {
		return res.StatusCode, nil, ErrTooLarge
	}
	return res.StatusCode, b, nil
}
