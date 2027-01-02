// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"errors"
	"io"
	"strings"
	"testing"
)

const tcp4 = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:2CAA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   998        0 1 1 0000000000000000 100 0 0 10 0
   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 100 0 0 10 0
   2: 0A00000A:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3 1 0000000000000000 100 0 0 10 0
   3: 0100007F:1F40 0100007F:D431 01 00000000:00000000 00:00000000 00000000     0        0 4 1 0000000000000000 100 0 0 10 0
`

const tcp6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1F40 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5 1 0000000000000000 100 0 0 10 0
`

func TestListeningPorts(t *testing.T) {
	open := func(p string) (io.ReadCloser, error) {
		switch p {
		case "/proc/net/tcp":
			return io.NopCloser(strings.NewReader(tcp4)), nil
		case "/proc/net/tcp6":
			return io.NopCloser(strings.NewReader(tcp6)), nil
		}
		return nil, errors.New("missing")
	}
	got := listeningPorts(open, []int{11434, 8000, 8080, 9999})
	// 11434 on 127.0.0.1, 8080 on 0.0.0.0, 8000 on ::1 (the 10.0.0.10 one and the connected one don't count).
	if !got[11434] || !got[8080] || !got[8000] || got[9999] || len(got) != 3 {
		t.Fatalf("got %v", got)
	}
	if n := listeningPorts(func(string) (io.ReadCloser, error) { return nil, errors.New("no proc") }, []int{8000}); len(n) != 0 {
		t.Fatalf("without /proc: %v", n)
	}
}
