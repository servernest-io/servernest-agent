// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

// This server's own addresses are never an outbound target, also when private networks are
// allowed (servernest.io#520).

func ownAddrs(list ...string) func() ([]netip.Addr, error) {
	return func() ([]netip.Addr, error) {
		out := make([]netip.Addr, len(list))
		for i, s := range list {
			out[i] = netip.MustParseAddr(s)
		}
		return out, nil
	}
}

func TestEgressRefusesOwnAddresses(t *testing.T) {
	r := &cResolver{answers: map[string][]string{
		"self.example.com":    {"10.0.0.7"},
		"selfpub.example.com": {"203.0.113.9"},
		"self6.example.com":   {"2a01:4f8::7"},
		"mixed.example.com":   {"203.0.113.10", "10.0.0.7"},
		"other.example.com":   {"10.0.0.8"},
	}}
	e := &AppEnv{Resolve: r.resolve, OwnAddrs: ownAddrs("10.0.0.7", "203.0.113.9", "2a01:4f8::7")}
	ctx := context.Background()
	for _, host := range []string{
		"10.0.0.7", "::ffff:10.0.0.7", "203.0.113.9", "2a01:4f8::7",
		"64:ff9b::cb00:7109", // NAT64 spelling of 203.0.113.9
		"self.example.com", "selfpub.example.com", "self6.example.com", "mixed.example.com",
	} {
		for _, allow := range []bool{true, false} {
			if _, err := e.egressResolve(ctx, host, allow); !errors.Is(err, errEgressBlocked) {
				t.Errorf("egressResolve(%q, %v) = %v; this server's own address must be refused", host, allow, err)
			}
		}
	}
	for _, host := range []string{"10.0.0.8", "other.example.com", "203.0.113.10"} {
		if _, err := e.egressResolve(ctx, host, true); err != nil {
			t.Errorf("egressResolve(%q) = %v; another address must still pass", host, err)
		}
	}
	// Own addresses that can't be read: refuse (fail closed).
	broken := &AppEnv{Resolve: r.resolve, OwnAddrs: func() ([]netip.Addr, error) { return nil, errors.New("no netlink") }}
	if _, err := broken.egressResolve(ctx, "203.0.113.10", true); !errors.Is(err, errEgressBlocked) {
		t.Errorf("unreadable own addresses: %v", err)
	}
}

func TestInterfaceAddrsHasLoopback(t *testing.T) {
	list, err := InterfaceAddrs()
	if err != nil {
		t.Fatalf("InterfaceAddrs: %v", err)
	}
	for _, a := range list {
		if a.IsLoopback() {
			return
		}
	}
	t.Fatalf("InterfaceAddrs() = %v; want the loopback address among them", list)
}

// Call sites: backup storage check and an app's external database.
func TestReachabilityChecksRefuseOwnAddress(t *testing.T) {
	d := &echoDial{}
	res := (&cResolver{answers: map[string][]string{"s3.example.com": {"10.0.0.7"}, "db.example.com": {"10.0.0.7"}}}).resolve
	e := &AppEnv{Resolve: res, Dial: d.dial, OwnAddrs: ownAddrs("10.0.0.7")}
	if err := e.reachable(context.Background(), "https://s3.example.com", true); err == nil {
		t.Fatal("backup storage on this server's own address was accepted")
	}

	_, env := newFakeSys(t, true, true)
	newApp(t, env, "shop")
	env.Dial, env.Resolve, env.OwnAddrs = d.dial, res, ownAddrs("10.0.0.7")
	h := ExternalDBActions(env)
	out, err := h["app.extdb.key"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{"name":"shop"}`)})
	if err != nil {
		t.Fatal(err)
	}
	var pub [32]byte
	k, _ := base64.StdEncoding.DecodeString(out.(map[string]any)["public_key"].(string))
	copy(pub[:], k)
	sealed, _ := box.SealAnonymous(nil, []byte("db-password-1"), &pub, rand.Reader)
	for _, host := range []string{"10.0.0.7", "db.example.com"} {
		b, _ := json.Marshal(map[string]any{"name": "shop", "engine": "mysql", "host": host, "port": 3306, "database": "shop",
			"username": "shop", "tls": false, "sealed_secret": base64.StdEncoding.EncodeToString(sealed)})
		if _, err := h["app.extdb.set"](context.Background(), &ops.Operation{Payload: b}); err == nil {
			t.Errorf("extdb host %q on this server's own address accepted", host)
		}
	}
	if got := d.list(); len(got) != 0 {
		t.Fatalf("dialled this server's own address: %v", got)
	}
}

// A closed port and a filtered one (timeout) give the same answer, so the checks can't tell
// a caller which ports are open behind a firewall (servernest.io#520).
func TestReachabilityOneErrorText(t *testing.T) {
	res := (&cResolver{answers: map[string][]string{"s3.example.com": {"10.0.0.9"}}}).resolve
	failWith := func(err error) func(context.Context, string, string) (net.Conn, error) {
		return func(context.Context, string, string) (net.Conn, error) { return nil, err }
	}
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	timeout := &net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded}
	unreach := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)}

	s3 := func(err error) string {
		e := &AppEnv{Resolve: res, Dial: failWith(err)}
		got := e.reachable(context.Background(), "https://s3.example.com:9000", true)
		if got == nil {
			t.Fatalf("reachable passed with a failing dial (%v)", err)
		}
		return got.Error()
	}
	if a, b, c := s3(refused), s3(timeout), s3(unreach); a != b || b != c {
		t.Errorf("backup storage check: refused %q, timeout %q, unreachable %q; want one text", a, b, c)
	}

	sftp := func(err error) string {
		e := &AppEnv{Resolve: res, Dial: failWith(err)}
		_, got := e.sftpHostKeys(context.Background(), "s3.example.com", 22, true)
		if got == nil {
			t.Fatalf("sftp check passed with a failing dial (%v)", err)
		}
		return got.Error()
	}
	if a, b, c := sftp(refused), sftp(timeout), sftp(unreach); a != b || b != c {
		t.Errorf("SFTP storage check: refused %q, timeout %q, unreachable %q; want one text", a, b, c)
	}
}
