// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Connections to hosts a customer gave us (servernest.io#281): backup storage (S3 endpoint, SFTP
// host, for the main place and the copy), an app's external database, a self-managed GitLab
// server and a migration's destination.
//
// The API checks the text of these hosts, but only this server can see what a name really points
// to, and a DNS answer can change between the API's check and our connection. So every such
// connection goes through one check here:
//
//   - The name is looked up once. Every address it has must pass; one bad answer refuses the
//     whole name, so a resolver that rotates its answers can't slip one through.
//   - Addresses are judged as parsed values (net/netip), never as text. The odd IPv4 spellings
//     (127.1, 0177.0.0.1, 0x7f.0.0.1, 2130706433) are either refused as names (a real top-level
//     domain never starts with a digit) or, when a C resolver turns them into an address, judged
//     by that address. IPv4-mapped IPv6 (::ffff:127.0.0.1) is unmapped first.
//   - We then connect to exactly the address that was checked: Go dials the address itself,
//     ssh gets it as the destination (the name only names the pinned host key), and restic's
//     S3 traffic goes through a small local proxy that only reaches the checked address
//     (egress_proxy.go). Nothing looks the name up a second time.
//
// This server's own addresses (every interface, public and private) are always refused too, so a
// "private network" target can't be used to reach services that listen on this server
// (servernest.io#520).
//
// Loopback, link-local, cloud metadata, unspecified, multicast and reserved addresses are always
// refused. Private networks (RFC 1918, IPv6 ULA, carrier-grade NAT) only when the customer said
// the target is on a private network; the metadata addresses inside those ranges stay refused.

const egressLookupTimeout = 10 * time.Second

var (
	errEgressBlocked = errors.New("points to an address that is not allowed")
	errEgressPrivate = errors.New("is on a private network")
	errEgressName    = errors.New("is not a valid host name")
	errEgressLookup  = errors.New("could not be looked up")
)

func prefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

var (
	// Cloud metadata and platform addresses. 169.254.169.254 (AWS, GCP, Azure, Oracle, Hetzner, ...)
	// is in link-local already; these sit in ranges that are otherwise private or public.
	egressMetadata = map[netip.Addr]bool{
		netip.MustParseAddr("169.254.169.254"): true,
		netip.MustParseAddr("fd00:ec2::254"):   true, // AWS over IPv6 (inside fc00::/7)
		netip.MustParseAddr("100.100.100.200"): true, // Alibaba Cloud (inside 100.64.0.0/10)
		netip.MustParseAddr("168.63.129.16"):   true, // Azure WireServer (a public address)
	}

	// Never a target, whatever the customer ticked. Same special-purpose ranges as the API's
	// PublicAddress::BLOCKED, minus the private ones below. The IPv4 documentation ranges are left
	// out there and here (nothing answers there, and tests use them).
	egressAlwaysBlocked = prefixes(
		"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "192.88.99.0/24", "198.18.0.0/15",
		"224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16",
		"3fff::/20", "5f00::/16", "fe80::/10", "fec0::/10", "ff00::/8",
	)

	// Private networks: allowed only when the customer said the target is on one.
	egressPrivateRanges = prefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")

	// NAT64 (RFC 6052 well-known prefix): the last 32 bits are the IPv4 address really reached,
	// which is what is judged. An IPv6-only server reaches IPv4 storage this way.
	egressNAT64 = netip.MustParsePrefix("64:ff9b::/96")
)

func inPrefixes(a netip.Addr, list []netip.Prefix) bool {
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// egressCheck says whether a connection to a may be made. It returns nil, errEgressPrivate (a
// private address while private networks are not allowed) or errEgressBlocked.
func egressCheck(a netip.Addr, allowPrivate bool) error {
	if !a.IsValid() || a.Zone() != "" {
		return errEgressBlocked
	}
	a = a.Unmap()
	if a.Is6() && egressNAT64.Contains(a) {
		b := a.As16()
		return egressCheck(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), allowPrivate)
	}
	if egressMetadata[a] || inPrefixes(a, egressAlwaysBlocked) ||
		a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() {
		return errEgressBlocked
	}
	if inPrefixes(a, egressPrivateRanges) {
		if allowPrivate {
			return nil
		}
		return errEgressPrivate
	}
	if !a.IsGlobalUnicast() {
		return errEgressBlocked
	}
	return nil
}

// InterfaceAddrs returns this server's own addresses, for AppEnv.OwnAddrs.
func InterfaceAddrs() ([]netip.Addr, error) {
	list, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(list))
	for _, a := range list {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}

// ownAddrs returns this server's addresses as a set. ok is false when they can't be read: callers
// then refuse (fail closed).
func (e *AppEnv) ownAddrs() (set map[netip.Addr]bool, ok bool) {
	set = map[netip.Addr]bool{}
	if e.OwnAddrs == nil {
		return set, true
	}
	list, err := e.OwnAddrs()
	if err != nil {
		return nil, false
	}
	for _, a := range list {
		set[a.Unmap().WithZone("")] = true
	}
	return set, true
}

// egressNotOwn refuses one of this server's own addresses, also when reached through NAT64.
func egressNotOwn(a netip.Addr, own map[netip.Addr]bool) error {
	a = a.Unmap()
	if a.Is6() && egressNAT64.Contains(a) {
		b := a.As16()
		a = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	if own[a] {
		return errEgressBlocked
	}
	return nil
}

// egressName refuses names that are not plain DNS names, or that only a C resolver would read as
// an address (127.1, 0x7f.1, 2130706433): the last label of a real name starts with a letter.
func egressName(host string) error {
	h := strings.ToLower(host)
	if h == "" || len(h) > 253 || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return errEgressName
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if !hostLabelRe.MatchString(l) {
			return errEgressName
		}
	}
	if last := labels[len(labels)-1]; last[0] < 'a' || last[0] > 'z' {
		return errEgressName
	}
	return nil
}

// egressResolve returns the one address to connect to for host (a name or an IP address), checked.
// Callers connect to this address only and never look the name up again.
func (e *AppEnv) egressResolve(ctx context.Context, host string, allowPrivate bool) (netip.Addr, error) {
	own, ok := e.ownAddrs()
	if !ok {
		return netip.Addr{}, errEgressBlocked
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if err := egressNotOwn(a, own); err != nil {
			return netip.Addr{}, err
		}
		if err := egressCheck(a, allowPrivate); err != nil {
			return netip.Addr{}, err
		}
		return a.Unmap(), nil
	}
	if err := egressName(host); err != nil {
		return netip.Addr{}, err
	}
	if e.Resolve == nil {
		return netip.Addr{}, errEgressLookup // fail closed: no way to see where the name points
	}
	rctx, cancel := context.WithTimeout(ctx, egressLookupTimeout)
	defer cancel()
	addrs, err := e.Resolve(rctx, host)
	if err != nil || len(addrs) == 0 {
		return netip.Addr{}, errEgressLookup
	}
	var first netip.Addr
	private := false
	for _, s := range addrs {
		a, perr := netip.ParseAddr(s)
		if perr != nil {
			return netip.Addr{}, errEgressBlocked
		}
		if egressNotOwn(a, own) != nil {
			return netip.Addr{}, errEgressBlocked
		}
		switch err := egressCheck(a, allowPrivate); {
		case errors.Is(err, errEgressPrivate):
			private = true
		case err != nil:
			return netip.Addr{}, errEgressBlocked
		}
		if !first.IsValid() {
			first = a.Unmap()
		}
	}
	if private {
		return netip.Addr{}, errEgressPrivate
	}
	return first, nil
}

// egressDial resolves and checks host, then connects to the checked address.
func (e *AppEnv) egressDial(ctx context.Context, host string, port int, allowPrivate bool) (net.Conn, netip.Addr, error) {
	a, err := e.egressResolve(ctx, host, allowPrivate)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if e.Dial == nil {
		return nil, a, errors.New("this server can't open connections")
	}
	if port < 1 || port > 65535 {
		return nil, a, errors.New("invalid port")
	}
	c, err := e.Dial(ctx, "tcp", netip.AddrPortFrom(a, uint16(port)).String()) // #nosec G115 -- port range checked above
	if err != nil {
		return nil, a, err
	}
	return c, a, nil
}

// egressMessage turns a check error into the sentence a customer sees. what is the setting's name.
func egressMessage(host, what string, err error) error {
	switch {
	case errors.Is(err, errEgressPrivate):
		return fmt.Errorf("%s is on a private network; tick \"My %s is on a private network\" in the settings if that is right", host, what)
	case errors.Is(err, errEgressName):
		return fmt.Errorf("%s is not a valid address for the %s; use its DNS name or a normal IP address", host, what)
	case errors.Is(err, errEgressLookup):
		return fmt.Errorf("could not find the address of %s", host)
	case err != nil:
		return fmt.Errorf("%s points to an address that is not allowed for the %s (this server, a link-local, metadata or reserved address)", host, what)
	}
	return nil
}

// egressPort parses a URL port ("" means def).
func egressPort(s string, def int) (int, bool) {
	if s == "" {
		return def, true
	}
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= 1 && n <= 65535
}
