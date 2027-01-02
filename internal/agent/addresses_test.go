// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"
)

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

const up = net.FlagUp | net.FlagBroadcast | net.FlagMulticast

func TestClassifyAddresses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ifs     []ifaceAddrs
		primary string
		local   []string
		bridges []string
		want    string // primary
	}{
		{
			name: "home PC behind a router",
			ifs: []ifaceAddrs{
				{name: "lo", flags: net.FlagUp | net.FlagLoopback, addrs: addrs("127.0.0.1", "::1")},
				{name: "enp3s0", flags: up, addrs: addrs("192.168.1.42", "fe80::1")},
			},
			primary: "192.168.1.42", local: []string{"192.168.1.42"}, bridges: []string{}, want: "192.168.1.42",
		},
		{
			name: "public server with IPv6 and docker",
			ifs: []ifaceAddrs{
				{name: "eth0", flags: up, addrs: addrs("2001:db8::10", "203.0.113.5", "fe80::abcd")},
				{name: "docker0", flags: up, addrs: addrs("172.17.0.1")},
				{name: "br-1a2b3c", flags: up, addrs: addrs("172.18.0.1")},
				{name: "veth12ab", flags: up, addrs: addrs("fe80::99")},
			},
			primary: "203.0.113.5", local: []string{"203.0.113.5", "2001:db8::10"}, bridges: []string{"172.17.0.1", "172.18.0.1"}, want: "203.0.113.5",
		},
		{
			name: "VPN and VM bridges are listed apart",
			ifs: []ifaceAddrs{
				{name: "ens18", flags: up, addrs: addrs("10.0.0.5")},
				{name: "tailscale0", flags: up, addrs: addrs("100.101.102.103")},
				{name: "wg0", flags: up, addrs: addrs("10.8.0.1")},
				{name: "virbr0", flags: up, addrs: addrs("192.168.122.1")},
				{name: "podman1", flags: up, addrs: addrs("10.89.0.1")},
				{name: "cni0", flags: up, addrs: addrs("10.88.0.1")},
			},
			primary: "10.0.0.5", local: []string{"10.0.0.5"},
			bridges: []string{"10.8.0.1", "10.88.0.1", "10.89.0.1", "100.101.102.103", "192.168.122.1"}, want: "10.0.0.5",
		},
		{
			name: "down interfaces, link-local, multicast and unspecified are dropped",
			ifs: []ifaceAddrs{
				{name: "eth1", flags: net.FlagBroadcast, addrs: addrs("198.51.100.9")},
				{name: "eth0", flags: up, addrs: addrs("169.254.10.1", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "ff01::1", "198.51.100.7")},
			},
			primary: "", local: []string{"198.51.100.7"}, bridges: []string{}, want: "",
		},
		{
			name: "loopback-named look-alike is not loopback",
			ifs: []ifaceAddrs{
				{name: "lo0x", flags: up, addrs: addrs("127.0.0.2", "192.0.2.1")},
			},
			primary: "127.0.0.2", local: []string{"192.0.2.1"}, bridges: []string{}, want: "",
		},
		{
			name: "IPv4-mapped addresses are unmapped and repeats removed",
			ifs: []ifaceAddrs{
				{name: "eth0", flags: up, addrs: addrs("::ffff:203.0.113.5", "203.0.113.5")},
			},
			primary: "::ffff:203.0.113.5", local: []string{"203.0.113.5"}, bridges: []string{}, want: "203.0.113.5",
		},
		{
			name: "a primary the machine doesn't have is not reported",
			ifs: []ifaceAddrs{
				{name: "eth0", flags: up, addrs: addrs("192.168.1.42")},
			},
			primary: "192.168.1.43", local: []string{"192.168.1.42"}, bridges: []string{}, want: "",
		},
		{
			name: "default route through a VPN: primary is a bridge address",
			ifs: []ifaceAddrs{
				{name: "eth0", flags: up, addrs: addrs("192.168.1.42")},
				{name: "wg0", flags: up, addrs: addrs("10.8.0.2")},
			},
			primary: "10.8.0.2", local: []string{"192.168.1.42"}, bridges: []string{"10.8.0.2"}, want: "10.8.0.2",
		},
		{
			name: "no interfaces", primary: "", local: []string{}, bridges: []string{}, want: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var p netip.Addr
			if tc.primary != "" {
				p = netip.MustParseAddr(tc.primary)
			}
			got := classifyAddresses(tc.ifs, p)
			if !slices.Equal(got.Local, tc.local) {
				t.Errorf("local = %v, want %v", got.Local, tc.local)
			}
			if !slices.Equal(got.Bridges, tc.bridges) {
				t.Errorf("bridges = %v, want %v", got.Bridges, tc.bridges)
			}
			if got.Primary != tc.want {
				t.Errorf("primary = %q, want %q", got.Primary, tc.want)
			}
		})
	}
}

func TestClassifyAddressesCapsEachList(t *testing.T) {
	var many []netip.Addr
	for i := range 100 {
		many = append(many, netip.MustParseAddr(fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)))
	}
	got := classifyAddresses([]ifaceAddrs{{name: "eth0", flags: up, addrs: many}, {name: "docker0", flags: up, addrs: many}}, netip.Addr{})
	if len(got.Local) != maxAddresses || len(got.Bridges) != maxAddresses {
		t.Fatalf("lists not capped: %d local, %d bridges", len(got.Local), len(got.Bridges))
	}
}

func TestIsBridge(t *testing.T) {
	for name, want := range map[string]bool{
		"docker0": true, "br-abc": true, "podman0": true, "cni0": true, "veth1": true, "tailscale0": true,
		"wg0": true, "virbr0": true, "eth0": false, "enp3s0": false, "bridge0": false, "wlan0": false, "ens18": false,
	} {
		if isBridge(name) != want {
			t.Errorf("isBridge(%q) = %v, want %v", name, !want, want)
		}
	}
}

// fakeConn reports a fixed local address, like a connected UDP socket.
type fakeConn struct {
	net.Conn
	local net.Addr
}

func (c fakeConn) LocalAddr() net.Addr { return c.local }
func (fakeConn) Close() error          { return nil }

func TestRouteSource(t *testing.T) {
	for _, tc := range []struct {
		name, url, wantDial, want string
		local                     net.Addr
		err                       error
	}{
		{name: "IPv4 route", url: "wss://gw.servernest.io/agent", wantDial: "gw.servernest.io:443",
			local: &net.UDPAddr{IP: net.ParseIP("192.168.1.42"), Port: 5555}, want: "192.168.1.42"},
		{name: "explicit port and mapped address", url: "wss://gw.example.com:8443/agent", wantDial: "gw.example.com:8443",
			local: &net.UDPAddr{IP: net.ParseIP("::ffff:10.0.0.5"), Port: 1}, want: "10.0.0.5"},
		{name: "IPv6 route", url: "wss://[2001:db8::1]:443/agent", wantDial: "[2001:db8::1]:443",
			local: &net.UDPAddr{IP: net.ParseIP("2001:db8::10"), Port: 1}, want: "2001:db8::10"},
		{name: "no route", url: "wss://gw.servernest.io/agent", wantDial: "gw.servernest.io:443", err: errors.New("network is unreachable"), want: "invalid IP"},
		{name: "not a UDP address", url: "wss://gw.servernest.io/agent", wantDial: "gw.servernest.io:443", local: &net.TCPAddr{}, want: "invalid IP"},
		{name: "bad gateway URL", url: "://", want: "invalid IP"},
		{name: "no host", url: "wss:///agent", want: "invalid IP"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dialled := ""
			dial := func(ctx context.Context, network, address string) (net.Conn, error) {
				if network != "udp" {
					t.Errorf("network = %q, want udp (no packets, no TCP handshake)", network)
				}
				if _, ok := ctx.Deadline(); !ok {
					t.Error("dial without a deadline")
				}
				dialled = address
				if tc.err != nil {
					return nil, tc.err
				}
				return fakeConn{local: tc.local}, nil
			}
			got := routeSource(context.Background(), dial, tc.url)
			if got.String() != tc.want {
				t.Errorf("routeSource = %v, want %v", got, tc.want)
			}
			if dialled != tc.wantDial {
				t.Errorf("dialled %q, want %q", dialled, tc.wantDial)
			}
		})
	}
}

// The real system read works without root and never reports loopback.
func TestCollectAddressesOnThisMachine(t *testing.T) {
	got := collectAddresses(context.Background(), "wss://127.0.0.1:9/agent")
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if _, ok := back["local"].([]any); !ok {
		t.Fatalf("local must be a JSON list, got %s", b)
	}
	for _, s := range append(slices.Clone(got.Local), got.Bridges...) {
		if a := netip.MustParseAddr(s); a.IsLoopback() || a.IsLinkLocalUnicast() {
			t.Errorf("reported %s", s)
		}
	}
	if got.Primary == "127.0.0.1" {
		t.Error("loopback reported as the primary address")
	}
}

func FuzzClassifyAddresses(f *testing.F) {
	f.Add("eth0", "192.168.1.42", "192.168.1.42")
	f.Add("docker0", "::ffff:172.17.0.1", "172.17.0.1")
	f.Add("lo", "127.0.0.1", "")
	f.Fuzz(func(t *testing.T, name, addr, primary string) {
		a, err := netip.ParseAddr(addr)
		if err != nil {
			return
		}
		p, _ := netip.ParseAddr(primary)
		got := classifyAddresses([]ifaceAddrs{{name: name, flags: up, addrs: []netip.Addr{a}}}, p)
		for _, s := range append(slices.Clone(got.Local), got.Bridges...) {
			if x := netip.MustParseAddr(s); !usable(x) || x.Is4In6() {
				t.Fatalf("reported %s", s)
			}
		}
		if got.Primary != "" && !slices.Contains(got.Local, got.Primary) && !slices.Contains(got.Bridges, got.Primary) {
			t.Fatalf("primary %s not among the addresses", got.Primary)
		}
	})
}
