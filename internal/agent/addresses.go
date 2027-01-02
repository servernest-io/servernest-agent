// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

// The machine's own addresses (servernest.io#290). The gateway only sees the address a server
// connects from, which is a router's or an ISP's shared address for a server behind NAT. The agent
// reports what the machine itself has, so the control plane can tell "direct" from "behind a
// router". Read-only and unprivileged: the interface list (netlink) and one UDP "connect", which
// only asks the kernel for a route and sends no packet.

// maxAddresses caps each list sent to the control plane. The API caps it again.
const maxAddresses = 32

// bridgePrefixes name interfaces of containers, VMs and VPNs. Their addresses are the machine's
// own, but nobody on the internet or the LAN reaches the server through them, so they are listed
// apart.
var bridgePrefixes = []string{"docker", "br-", "podman", "cni", "veth", "tailscale", "wg", "virbr"}

// ifaceAddrs is one network interface as read from the system.
type ifaceAddrs struct {
	name  string
	flags net.Flags
	addrs []netip.Addr
}

// ownAddresses is the "addresses" part of the inventory.
type ownAddresses struct {
	// Local holds the addresses of the machine's real interfaces.
	Local []string `json:"local"`
	// Bridges holds container, VM and VPN interface addresses (docker0, tailscale0, ...).
	Bridges []string `json:"bridges"`
	// Primary is the source address of the route to the gateway, when known.
	Primary string `json:"primary,omitempty"`
}

// isBridge tells whether an interface belongs to a container, VM or VPN.
func isBridge(name string) bool {
	for _, p := range bridgePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// usable drops addresses nobody can reach the server on: loopback, link-local, multicast and
// unspecified ones.
func usable(a netip.Addr) bool {
	return a.IsValid() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsLinkLocalMulticast() &&
		!a.IsInterfaceLocalMulticast() && !a.IsMulticast() && !a.IsUnspecified()
}

// classifyAddresses sorts interface addresses into own and bridge lists (sorted, without
// repeats, at most maxAddresses each) and keeps primary only when it is one of them.
func classifyAddresses(ifs []ifaceAddrs, primary netip.Addr) ownAddresses {
	var local, bridges []netip.Addr
	for _, in := range ifs {
		if in.flags&net.FlagUp == 0 || in.flags&net.FlagLoopback != 0 {
			continue
		}
		for _, a := range in.addrs {
			a = a.Unmap()
			if !usable(a) {
				continue
			}
			if isBridge(in.name) {
				bridges = append(bridges, a)
			} else {
				local = append(local, a)
			}
		}
	}
	out := ownAddresses{Local: addrStrings(local), Bridges: addrStrings(bridges)}
	if p := primary.Unmap(); usable(p) && (slices.Contains(out.Local, p.String()) || slices.Contains(out.Bridges, p.String())) {
		out.Primary = p.String()
	}
	return out
}

// addrStrings sorts, removes repeats and caps the list.
func addrStrings(as []netip.Addr) []string {
	slices.SortFunc(as, func(a, b netip.Addr) int { return a.Compare(b) })
	as = slices.Compact(as)
	if len(as) > maxAddresses {
		as = as[:maxAddresses]
	}
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.String())
	}
	return out
}

// readInterfaces lists the system's interfaces and their addresses.
func readInterfaces() ([]ifaceAddrs, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]ifaceAddrs, 0, len(ifs))
	for _, in := range ifs {
		addrs, err := in.Addrs()
		if err != nil {
			continue
		}
		ia := ifaceAddrs{name: in.Name, flags: in.Flags}
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				ia.addrs = append(ia.addrs, p.Addr())
			}
		}
		out = append(out, ia)
	}
	return out, nil
}

// dialFunc opens a connection; net.Dialer.DialContext in production, a fake in tests.
type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// routeSource returns the local address the kernel would use to reach the gateway. A UDP
// "connect" only picks a route and a source address; no packet is sent.
func routeSource(ctx context.Context, dial dialFunc, gatewayURL string) netip.Addr {
	u, err := url.Parse(gatewayURL)
	if err != nil || u.Hostname() == "" {
		return netip.Addr{}
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	c, err := dial(ctx, "udp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return netip.Addr{}
	}
	defer func() { _ = c.Close() }()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return ua.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}

// collectAddresses reads the machine's addresses for the inventory. Nothing here needs root.
func collectAddresses(ctx context.Context, gatewayURL string) ownAddresses {
	ifs, err := readInterfaces()
	if err != nil {
		return ownAddresses{Local: []string{}, Bridges: []string{}}
	}
	d := &net.Dialer{Timeout: 3 * time.Second}
	return classifyAddresses(ifs, routeSource(ctx, d.DialContext, gatewayURL))
}
