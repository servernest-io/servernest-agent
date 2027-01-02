// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package localhttp

import (
	"bufio"
	"io"
	"strconv"
	"strings"
)

// Listener is a listening TCP socket that this machine can reach on 127.0.0.1 (V4) and/or [::1] (V6),
// with the user ID that owns it, as /proc/net/tcp and /proc/net/tcp6 show it.
type Listener struct {
	UID    int
	V4, V6 bool
}

// Listeners returns the sockets listening on port that 127.0.0.1 or [::1] can reach. It reads /proc/net/tcp
// and /proc/net/tcp6 through open (os.Open, or a test stand-in); no connection is made.
func Listeners(open func(string) (io.ReadCloser, error), port int) []Listener {
	var out []Listener
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		r, err := open(f)
		if err != nil {
			continue
		}
		out = append(out, parseListeners(r, port)...)
		_ = r.Close()
	}
	return out
}

// parseListeners reads one /proc/net/tcp* table. Lines look like:
//
//	sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
//	 0: 0100007F:2CAA 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345
//
// State 0A is LISTEN. The address is hex in network byte order per 32-bit word.
func parseListeners(r io.Reader, port int) []Listener {
	var out []Listener
	sc := bufio.NewScanner(io.LimitReader(r, 4<<20))
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[3] != "0A" {
			continue
		}
		addr, portHex, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		p, err := strconv.ParseUint(portHex, 16, 16)
		if err != nil || int(p) != port {
			continue
		}
		uid, err := strconv.Atoi(f[7])
		if err != nil || uid < 0 {
			continue
		}
		l := Listener{UID: uid}
		switch {
		case addr == "00000000" || (len(addr) == 8 && strings.HasSuffix(addr, "7F")): // 0.0.0.0 or 127.x.x.x
			l.V4 = true
		case addr == "00000000000000000000000000000000": // ::, which usually takes IPv4 too
			l.V4, l.V6 = true, true
		case addr == "00000000000000000000000001000000": // ::1
			l.V6 = true
		case addr == "0000000000000000FFFF00000100007F": // ::ffff:127.0.0.1
			l.V4 = true
		default:
			continue
		}
		out = append(out, l)
	}
	return out
}
