// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package localhttp

import (
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

const tcp4 = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:162E 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11 1 0000000000000000 100 0 0 10 0
   1: 00000000:0BB9 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12 1 0000000000000000 100 0 0 10 0
   2: 0A00000A:162E 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 13 1 0000000000000000 100 0 0 10 0
   3: 0100007F:162E 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1002        0 14 1 0000000000000000 100 0 0 10 0
`

const tcp6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:162E 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 21 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000000000000:0BB9 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000   998        0 22 1 0000000000000000 100 0 0 10 0
`

func procFiles(files map[string]string) func(string) (io.ReadCloser, error) {
	return func(p string) (io.ReadCloser, error) {
		s, ok := files[p]
		if !ok {
			return nil, errors.New("missing")
		}
		return io.NopCloser(strings.NewReader(s)), nil
	}
}

func TestListeners(t *testing.T) {
	open := procFiles(map[string]string{"/proc/net/tcp": tcp4, "/proc/net/tcp6": tcp6})
	// 5678: 127.0.0.1 and ::1 by uid 1000; the 10.0.0.10 listener and the open connection don't count.
	if got, want := Listeners(open, 5678), []Listener{{UID: 1000, V4: true}, {UID: 1000, V6: true}}; !reflect.DeepEqual(got, want) {
		t.Errorf("Listeners(5678) = %+v, want %+v", got, want)
	}
	// 3001: 0.0.0.0 by root and :: by uid 998.
	if got, want := Listeners(open, 3001), []Listener{{UID: 0, V4: true}, {UID: 998, V4: true, V6: true}}; !reflect.DeepEqual(got, want) {
		t.Errorf("Listeners(3001) = %+v, want %+v", got, want)
	}
	if got := Listeners(open, 80); got != nil {
		t.Errorf("Listeners(80) = %+v, want none", got)
	}
	if got := Listeners(procFiles(nil), 5678); got != nil {
		t.Errorf("Listeners without /proc = %+v, want none", got)
	}
}
