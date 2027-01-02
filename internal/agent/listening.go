// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"bufio"
	"io"
	"os"
	"strconv"
	"strings"
)

// listeningPorts returns which of the wanted TCP ports have a listening socket that this machine can reach on
// localhost (bound to all addresses or to loopback). It reads /proc/net/tcp and /proc/net/tcp6, which costs a
// few kilobytes of text and no connection, so nothing is ever asked on a port where nothing listens.
func listeningPorts(open func(string) (io.ReadCloser, error), wanted []int) map[int]bool {
	want := map[int]bool{}
	for _, p := range wanted {
		want[p] = true
	}
	out := map[int]bool{}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		r, err := open(f)
		if err != nil {
			continue
		}
		parseListening(r, want, out)
		_ = r.Close()
	}
	return out
}

// parseListening reads one /proc/net/tcp* table. Lines look like:
//
//	sl  local_address rem_address   st ...
//	 0: 0100007F:2CAA 00000000:0000 0A ...
//
// State 0A is LISTEN. The address is hex in network byte order per 32-bit word.
func parseListening(r io.Reader, want, out map[int]bool) {
	sc := bufio.NewScanner(io.LimitReader(r, 4<<20))
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[3] != "0A" {
			continue
		}
		addr, portHex, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		port, err := strconv.ParseUint(portHex, 16, 16)
		if err != nil || !want[int(port)] {
			continue
		}
		if reachable(addr) {
			out[int(port)] = true
		}
	}
}

// reachable is true for "any address" and loopback, in IPv4 or IPv6 form.
func reachable(addr string) bool {
	switch addr {
	case "00000000", // 0.0.0.0
		"00000000000000000000000000000000", // ::
		"00000000000000000000000001000000", // ::1
		"0000000000000000FFFF00000100007F": // ::ffff:127.0.0.1
		return true
	}
	// 127.x.x.x: the first byte is the last two hex digits (little-endian word).
	return len(addr) == 8 && strings.HasSuffix(addr, "7F")
}

func openFile(p string) (io.ReadCloser, error) { return os.Open(p) }
