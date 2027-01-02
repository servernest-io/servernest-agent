// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

// Outbound connections to customer-given hosts (servernest.io#281).

func TestEgressCheck(t *testing.T) {
	type want struct{ public, private error }
	blocked := want{errEgressBlocked, errEgressBlocked}
	priv := want{errEgressPrivate, nil}
	ok := want{nil, nil}
	cases := map[string]want{
		// this server
		"127.0.0.1": blocked, "127.1.2.3": blocked, "::1": blocked, "0.0.0.0": blocked, "::": blocked,
		"0.1.2.3": blocked, // 0.0.0.0/8: Linux connects 0.x to this server
		// IPv4-mapped and IPv4-compatible forms of those
		"::ffff:127.0.0.1": blocked, "::ffff:7f00:1": blocked, "0:0:0:0:0:ffff:7f00:0001": blocked,
		"::ffff:169.254.169.254": blocked, "::ffff:0.0.0.0": blocked, "::127.0.0.1": blocked,
		// link-local and cloud metadata, including those inside private ranges
		"169.254.169.254": blocked, "169.254.170.2": blocked, "fe80::1": blocked, "fd00:ec2::254": blocked,
		"100.100.100.200": blocked, "168.63.129.16": blocked, "::ffff:100.100.100.200": blocked,
		// NAT64: judged by the IPv4 address really reached
		"64:ff9b::7f00:1": blocked, "64:ff9b::a9fe:a9fe": blocked, "64:ff9b::a00:5": priv, "64:ff9b::808:808": ok,
		// multicast, broadcast, reserved
		"224.0.0.1": blocked, "239.255.255.250": blocked, "255.255.255.255": blocked, "240.0.0.1": blocked,
		"ff02::1": blocked, "ff05::2": blocked, "192.0.0.170": blocked, "198.18.0.1": blocked,
		"2001:db8::1": blocked, "2002:7f00:1::1": blocked, "2001::1": blocked, "fec0::1": blocked, "100::1": blocked,
		// private networks: only when the customer said so
		"10.0.0.5": priv, "172.16.0.1": priv, "172.31.255.255": priv, "192.168.5.20": priv, "100.64.0.1": priv,
		"100.127.255.254": priv, "fd12:3456::1": priv, "fc00::1": priv, "::ffff:10.0.0.5": priv,
		// public
		"8.8.8.8": ok, "140.82.112.3": ok, "203.0.113.10": ok, "2a01:4f8::1": ok, "::ffff:8.8.8.8": ok,
	}
	for s, w := range cases {
		a := netip.MustParseAddr(s)
		if got := egressCheck(a, false); !errors.Is(got, w.public) && got != w.public {
			t.Errorf("egressCheck(%s, false) = %v, want %v", s, got, w.public)
		}
		if got := egressCheck(a, true); !errors.Is(got, w.private) && got != w.private {
			t.Errorf("egressCheck(%s, true) = %v, want %v", s, got, w.private)
		}
	}
	if egressCheck(netip.Addr{}, true) == nil || egressCheck(netip.MustParseAddr("fe80::1%eth0"), true) == nil ||
		egressCheck(netip.MustParseAddr("fd12::1%eth0"), true) == nil {
		t.Error("zero address or address with a zone accepted")
	}
}

// cResolver acts like getaddrinfo (the C resolver ssh and cgo programs use): it reads the old
// IPv4 spellings as addresses. It also counts lookups.
type cResolver struct {
	mu      sync.Mutex
	answers map[string][]string
	calls   map[string]int
}

func (r *cResolver) resolve(_ context.Context, host string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.calls == nil {
		r.calls = map[string]int{}
	}
	r.calls[host]++
	if a, ok := r.answers[host]; ok {
		return a, nil
	}
	switch host {
	case "127.1", "127.0.1", "0177.0.0.1", "0x7f.0.0.1", "0x7f000001", "2130706433", "017700000001":
		return []string{"127.0.0.1"}, nil
	case "10.1":
		return []string{"10.0.0.1"}, nil
	case "0251.0376.0251.0376", "0xa9fea9fe", "2852039166":
		return []string{"169.254.169.254"}, nil
	}
	return nil, errors.New("no such host")
}

func (r *cResolver) count(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[host]
}

func TestEgressResolveSpellingsAndRanges(t *testing.T) {
	r := &cResolver{answers: map[string][]string{
		"public.example.com":    {"203.0.113.10", "2a01:4f8::1"},
		"nas.example.com":       {"192.168.5.20"},
		"loop.example.com":      {"127.0.0.1"},
		"mapped.example.com":    {"::ffff:127.0.0.1"},
		"meta.example.com":      {"169.254.169.254"},
		"meta6.example.com":     {"fd00:ec2::254"},
		"ali.example.com":       {"100.100.100.200"},
		"cgnat.example.com":     {"100.64.1.1"},
		"zero.example.com":      {"0.0.0.0"},
		"nat64.example.com":     {"64:ff9b::7f00:1"},
		"mixed.example.com":     {"203.0.113.10", "127.0.0.1"},
		"mixedpriv.example.com": {"203.0.113.10", "10.0.0.9"},
		"octal.example.com":     {"0177.0.0.1"}, // not an address: a broken answer refuses the name
		"empty.example.com":     {},
	}}
	e := &AppEnv{Resolve: r.resolve}
	ctx := context.Background()
	type want struct{ public, private error }
	blocked := want{errEgressBlocked, errEgressBlocked}
	cases := map[string]want{
		// odd IPv4 spellings: refused as names, before any lookup
		"127.1": {errEgressName, errEgressName}, "127.0.1": {errEgressName, errEgressName},
		"0177.0.0.1": {errEgressName, errEgressName}, "0x7f.0.0.1": {errEgressName, errEgressName},
		"0x7f000001": {errEgressName, errEgressName}, "2130706433": {errEgressName, errEgressName},
		"017700000001": {errEgressName, errEgressName}, "10.1": {errEgressName, errEgressName},
		"0251.0376.0251.0376": {errEgressName, errEgressName}, "0xa9fea9fe": {errEgressName, errEgressName},
		"localhost": {errEgressName, errEgressName}, "db.localhost": {errEgressName, errEgressName},
		"a..b": {errEgressName, errEgressName}, "-a.example.com": {errEgressName, errEgressName}, "": {errEgressName, errEgressName},
		// literal addresses: no lookup needed
		"127.0.0.1": blocked, "::ffff:127.0.0.1": blocked, "169.254.169.254": blocked, "fd00:ec2::254": blocked,
		"10.0.0.5": {errEgressPrivate, nil}, "203.0.113.10": {nil, nil},
		// names, judged by every address they have
		"public.example.com": {nil, nil}, "nas.example.com": {errEgressPrivate, nil},
		"loop.example.com": blocked, "mapped.example.com": blocked, "meta.example.com": blocked,
		"meta6.example.com": blocked, "ali.example.com": blocked, "zero.example.com": blocked, "nat64.example.com": blocked,
		"cgnat.example.com": {errEgressPrivate, nil}, "mixed.example.com": blocked,
		"mixedpriv.example.com": {errEgressPrivate, nil}, "octal.example.com": blocked,
		"empty.example.com": {errEgressLookup, errEgressLookup}, "unknown.example.com": {errEgressLookup, errEgressLookup},
	}
	for host, w := range cases {
		for _, allow := range []bool{false, true} {
			want := w.public
			if allow {
				want = w.private
			}
			a, err := e.egressResolve(ctx, host, allow)
			if !errors.Is(err, want) && err != want {
				t.Errorf("egressResolve(%q, %v) = %v, %v; want %v", host, allow, a, err, want)
			}
			if err == nil && egressCheck(a, allow) != nil {
				t.Errorf("egressResolve(%q, %v) returned unchecked %v", host, allow, a)
			}
		}
	}
	for _, h := range []string{"127.1", "0177.0.0.1", "0x7f.0.0.1", "2130706433", "10.1", "localhost"} {
		if n := r.count(h); n != 0 {
			t.Errorf("%q was looked up %d times; odd spellings must be refused first", h, n)
		}
	}
	if a, _ := e.egressResolve(ctx, "public.example.com", false); a != netip.MustParseAddr("203.0.113.10") {
		t.Errorf("pinned %v, want the first checked address", a)
	}
	if a, _ := e.egressResolve(ctx, "::ffff:8.8.8.8", false); a != netip.MustParseAddr("8.8.8.8") {
		t.Errorf("mapped literal pinned as %v, want 8.8.8.8", a)
	}
	// No resolver: a name is refused, never passed through unchecked.
	if _, err := (&AppEnv{}).egressResolve(ctx, "public.example.com", true); !errors.Is(err, errEgressLookup) {
		t.Errorf("no resolver: %v", err)
	}
}

func TestEgressDialConnectsToCheckedAddress(t *testing.T) {
	var dialed []string
	r := &cResolver{answers: map[string][]string{"db.example.com": {"203.0.113.10"}}}
	e := &AppEnv{Resolve: r.resolve, Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}}
	c, a, err := e.egressDial(context.Background(), "db.example.com", 5432, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if a != netip.MustParseAddr("203.0.113.10") || len(dialed) != 1 || dialed[0] != "203.0.113.10:5432" {
		t.Fatalf("egressDial = %v, dialed %v; want 203.0.113.10:5432", a, dialed)
	}
	if _, _, err := e.egressDial(context.Background(), "127.0.0.1", 5432, true); err == nil || len(dialed) != 1 {
		t.Fatalf("loopback dialled: %v %v", err, dialed)
	}
}

func TestValidEndpointNeverLoopbackOrMetadata(t *testing.T) {
	for _, bad := range []string{"http://127.0.0.1:9000", "http://[::1]:9000", "http://[::ffff:127.0.0.1]:9000", "http://[fd00:ec2::254]",
		"http://169.254.169.254", "http://0.0.0.0:9000", "http://100.100.100.200"} {
		if validEndpoint(bad, true) == nil {
			t.Errorf("validEndpoint(%q) = nil, want an error", bad)
		}
	}
}

// proxyConnect asks the proxy for a tunnel and returns the status code and the open connection.
func proxyConnect(t *testing.T, proxyEnv, target, auth string) (int, net.Conn) {
	t.Helper()
	raw := strings.TrimPrefix(proxyEnv, "HTTPS_PROXY=http://")
	at := strings.LastIndex(raw, "@")
	if auth == "" {
		auth = raw[:at]
	}
	c, err := net.Dial("tcp", raw[at+1:])
	if err != nil {
		t.Fatal(err)
	}
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Authorization: Basic " +
		base64.StdEncoding.EncodeToString([]byte(auth)) + "\r\n\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, &bufConn{Conn: c, r: br}
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// echoDial is a Dial that records the address and echoes what it gets.
type echoDial struct {
	mu     sync.Mutex
	dialed []string
}

func (d *echoDial) dial(_ context.Context, _, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, addr)
	d.mu.Unlock()
	c1, c2 := net.Pipe()
	go func() { _, _ = io.Copy(c2, c2); _ = c2.Close() }()
	return c1, nil
}

func (d *echoDial) list() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.dialed...)
}

func TestEgressProxyPinsAndRefuses(t *testing.T) {
	r := &cResolver{answers: map[string][]string{
		"s3.example.com":     {"203.0.113.30"},
		"bkt.s3.example.com": {"203.0.113.31"},
		"other.example.com":  {"203.0.113.32"},
	}}
	d := &echoDial{}
	e := &AppEnv{Resolve: r.resolve, Dial: d.dial}
	p, err := e.startEgressProxy(t.Context(), backupConfig{Endpoint: "https://s3.example.com", Bucket: "bkt"})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	env := p.Env()[0]
	if !strings.HasPrefix(env, "HTTPS_PROXY=http://servernest:") || !strings.Contains(env, "@127.0.0.1:") {
		t.Fatalf("proxy env %q", env)
	}

	// The storage itself: tunnel to the checked address, data flows both ways.
	code, c := proxyConnect(t, env, "s3.example.com:443", "")
	if code != http.StatusOK {
		t.Fatalf("CONNECT storage = %d, want 200", code)
	}
	if _, err := io.WriteString(c, "ping"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("tunnel echo %q %v", buf, err)
	}
	_ = c.Close()
	// The bucket's virtual-host name works too, pinned to its own checked address.
	if code, c := proxyConnect(t, env, "BKT.s3.example.com:443", ""); code != http.StatusOK {
		t.Errorf("CONNECT bucket host = %d, want 200", code)
	} else {
		_ = c.Close()
	}
	// Anything else is refused: other hosts, other ports, metadata, no or a wrong password.
	for _, tc := range []struct{ target, auth string }{
		{"other.example.com:443", ""}, {"s3.example.com:22", ""}, {"169.254.169.254:80", ""}, {"127.0.0.1:443", ""},
		{"s3.example.com:443", "servernest:wrong"}, {"s3.example.com:443", "x:y"},
	} {
		code, c := proxyConnect(t, env, tc.target, tc.auth)
		_ = c.Close()
		if code == http.StatusOK {
			t.Errorf("CONNECT %s with %q = 200, want a refusal", tc.target, tc.auth)
		}
	}
	got := d.list()
	if len(got) != 2 || got[0] != "203.0.113.30:443" || got[1] != "203.0.113.31:443" {
		t.Errorf("dialled %v, want only the two checked addresses", got)
	}
	if r.count("other.example.com") != 0 {
		t.Error("the proxy looked up a host it must refuse")
	}
	p.Close()
	if _, err := net.Dial("tcp", env[strings.LastIndex(env, "@")+1:]); err == nil {
		t.Error("proxy still listening after Close")
	}
}

// DNS rebinding: the name points to a public address at the check and to this server afterwards.
// The proxy looks it up once per run and every tunnel goes to the address it checked.
func TestEgressProxyRebinding(t *testing.T) {
	var mu sync.Mutex
	lookups := 0
	resolve := func(_ context.Context, host string) ([]string, error) {
		mu.Lock()
		defer mu.Unlock()
		lookups++
		if lookups == 1 {
			return []string{"203.0.113.30"}, nil
		}
		return []string{"127.0.0.1"}, nil
	}
	d := &echoDial{}
	e := &AppEnv{Resolve: resolve, Dial: d.dial}
	p, err := e.startEgressProxy(t.Context(), backupConfig{Endpoint: "https://s3.example.com:9000", Bucket: "b.with.dots"})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for range 3 {
		code, c := proxyConnect(t, p.Env()[0], "s3.example.com:9000", "")
		_ = c.Close()
		if code != http.StatusOK {
			t.Fatalf("CONNECT = %d", code)
		}
	}
	for _, a := range d.list() {
		if a != "203.0.113.30:9000" {
			t.Fatalf("dialled %s after rebinding, want only 203.0.113.30:9000", a)
		}
	}
	mu.Lock()
	n := lookups
	mu.Unlock()
	if n != 1 {
		t.Errorf("looked up %d times, want 1", n)
	}
	// A new run looks up again and refuses the new answer.
	if _, err := e.startEgressProxy(t.Context(), backupConfig{Endpoint: "https://s3.example.com:9000"}); err == nil {
		t.Error("second run accepted a name that now points to this server")
	}
}

func TestEgressProxyHTTPEndpoint(t *testing.T) {
	e := &AppEnv{}
	p, err := e.startEgressProxy(t.Context(), backupConfig{Endpoint: "http://192.168.5.60:9000"})
	if err != nil || p != nil || p.Env() != nil {
		t.Fatalf("http private literal: %v %v", p, err)
	}
	for _, ep := range []string{"http://127.0.0.1:9000", "https://127.0.0.1", "https://[::ffff:127.0.0.1]", "https://169.254.169.254", "https://127.1"} {
		if p, err := e.startEgressProxy(t.Context(), backupConfig{Endpoint: ep}); err == nil {
			p.Close()
			t.Errorf("startEgressProxy(%q) accepted", ep)
		}
	}
}

// Call site: S3 backups. The check runs before restic, and restic gets the proxy.
func TestBackupS3UsesEgressCheck(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	r := withRestic(f, env)
	env.Resolve = (&cResolver{answers: map[string][]string{"s3.example.com": {"203.0.113.40"}, "evil.example.com": {"169.254.169.254"}}}).resolve
	h := BackupActions(env)
	op, _, _ := configurePayload(t, env, map[string]any{"endpoint": "https://evil.example.com"})
	r.calls = nil
	if _, err := h["backup.configure"](context.Background(), op); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("metadata endpoint: %v", err)
	}
	if len(r.calls) != 0 || f.exists("state/backup/config.json") {
		t.Fatalf("restic ran or settings saved for a refused endpoint: %v", r.calls)
	}
	op, _, _ = configurePayload(t, env, map[string]any{"endpoint": "https://s3.example.com"})
	r.calls, r.envs = nil, nil
	if _, err := h["backup.configure"](context.Background(), op); err != nil {
		t.Fatal(err)
	}
	if len(r.envs) == 0 {
		t.Fatal("restic not run")
	}
	for i, ev := range r.envs {
		if !strings.Contains(strings.Join(ev, "\n"), "HTTPS_PROXY=http://servernest:") {
			t.Errorf("restic call %q without the egress proxy", r.calls[i])
		}
	}
	for _, c := range r.calls {
		if strings.Contains(c, "servernest:") {
			t.Errorf("proxy password in argv: %s", c)
		}
	}
}

// Call site: SFTP backups. Each run checks the name and ssh gets the checked address.
func TestBackupSFTPPinsCheckedAddress(t *testing.T) {
	l := newSFTPLab(t)
	answers := map[string][]string{"storage.example.com": {"203.0.113.10"}}
	var mu sync.Mutex
	l.env.Resolve = func(_ context.Context, host string) ([]string, error) {
		mu.Lock()
		defer mu.Unlock()
		if a, ok := answers[host]; ok {
			return a, nil
		}
		return nil, errors.New("no such host")
	}
	if _, err := l.configure(t, nil); err != nil {
		t.Fatal(err)
	}
	if len(l.r.calls) == 0 {
		t.Fatal("restic not run")
	}
	for _, c := range l.r.calls {
		if !strings.Contains(c, " -- 203.0.113.10 sftp ") || !strings.Contains(c, "HostKeyAlias=[storage.example.com]:23 ") {
			t.Fatalf("ssh not pinned to the checked address: %s", c)
		}
	}
	// The name now points to this server (rebinding): the next run is refused before restic starts.
	mu.Lock()
	answers["storage.example.com"] = []string{"127.0.0.1"}
	mu.Unlock()
	l.r.calls = nil
	if _, err := runOp(t, l.h, "backup.run", `{}`); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("run after rebinding: %v", err)
	}
	if len(l.r.calls) != 0 {
		t.Fatalf("restic ran after rebinding: %v", l.r.calls)
	}
	// A private answer is refused when the customer did not say the storage is private.
	mu.Lock()
	answers["storage.example.com"] = []string{"10.0.0.7"}
	mu.Unlock()
	if _, err := runOp(t, l.h, "backup.run", `{}`); err == nil || !strings.Contains(err.Error(), "private network") {
		t.Fatalf("run to a private address: %v", err)
	}
}

// Settings saved before #281 have no private-network flag: private stays allowed, loopback does not.
func TestBackupSFTPLegacySettings(t *testing.T) {
	c := backupConfig{Type: "sftp", SFTPHost: "nas.lan"}
	if !c.allowPrivate() {
		t.Error("old settings lost private networks")
	}
	f := false
	if c.SFTPPrivate = &f; c.allowPrivate() {
		t.Error("allow_private false ignored")
	}
	// S3 (servernest.io#524): settings without the flag keep the old rule (allowed); the flag decides otherwise.
	if !(backupConfig{}).allowPrivate() {
		t.Error("old S3 settings lost private networks")
	}
	if (backupConfig{S3Private: &f}).allowPrivate() {
		t.Error("S3 allow_private false ignored")
	}
	var oldS3 backupConfig
	_ = json.Unmarshal([]byte(`{"endpoint":"https://s3.example.com","bucket":"b"}`), &oldS3)
	if oldS3.S3Private != nil || !oldS3.allowPrivate() {
		t.Error("old S3 settings read with a flag")
	}
	var saved backupConfig
	_ = json.Unmarshal([]byte(`{"type":"sftp","sftp_host":"nas.lan"}`), &saved)
	if saved.SFTPPrivate != nil {
		t.Error("old settings read with a flag")
	}
}

// Call site: an app's external database.
func TestExtDBUsesEgressCheck(t *testing.T) {
	_, env := newFakeSys(t, true, true)
	newApp(t, env, "shop")
	d := &echoDial{}
	env.Dial = d.dial
	env.Resolve = (&cResolver{answers: map[string][]string{
		"db.example.com": {"203.0.113.50"}, "db.lan": {"10.0.0.5"}, "loop.example.com": {"127.0.0.1"},
		"meta.example.com": {"fd00:ec2::254"},
	}}).resolve
	h := ExternalDBActions(env)
	out, err := h["app.extdb.key"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{"name":"shop"}`)})
	if err != nil {
		t.Fatal(err)
	}
	var pub [32]byte
	k, _ := base64.StdEncoding.DecodeString(out.(map[string]any)["public_key"].(string))
	copy(pub[:], k)
	sealed, _ := box.SealAnonymous(nil, []byte("db-password-1"), &pub, rand.Reader)
	set := func(host string, allowPrivate bool) (map[string]any, error) {
		b, _ := json.Marshal(map[string]any{"name": "shop", "engine": "mysql", "host": host, "port": 3306, "database": "shop",
			"username": "shop", "tls": false, "allow_private": allowPrivate, "sealed_secret": base64.StdEncoding.EncodeToString(sealed)})
		out, err := h["app.extdb.set"](context.Background(), &ops.Operation{Payload: b})
		if err != nil {
			return nil, err
		}
		return out.(map[string]any), nil
	}
	for _, host := range []string{"127.0.0.1", "127.1", "0x7f.0.0.1", "loop.example.com", "meta.example.com", "169.254.169.254", "100.100.100.200"} {
		if _, err := set(host, true); err == nil {
			t.Errorf("extdb host %q accepted", host)
		}
	}
	if len(d.list()) != 0 {
		t.Fatalf("dialled a refused host: %v", d.list())
	}
	for host, addr := range map[string]string{"db.example.com": "203.0.113.50:3306", "db.lan": "10.0.0.5:3306"} {
		before := len(d.list())
		res, err := set(host, host == "db.lan")
		if err != nil || res["reachable"] != true {
			t.Fatalf("extdb %q: %v %v", host, res, err)
		}
		if got := d.list(); len(got) != before+1 || got[before] != addr {
			t.Errorf("extdb %q dialled %v, want %s", host, got, addr)
		}
	}
}

// Call site: a self-managed GitLab server (strict: public addresses only).
func TestGitHostAddrUsesEgressCheck(t *testing.T) {
	e := &AppEnv{Resolve: (&cResolver{answers: map[string][]string{
		"gitlab.example.com": {"203.0.113.60"}, "ali.example.com": {"100.100.100.200"}, "nat.example.com": {"64:ff9b::7f00:1"},
		"lan.example.com": {"192.168.1.10"}, "mapped.example.com": {"::ffff:10.0.0.1"},
	}}).resolve}
	if a, err := e.gitHostAddr(context.Background(), "gitlab.example.com"); err != nil || a != "203.0.113.60" {
		t.Errorf("gitHostAddr = %q, %v; want 203.0.113.60", a, err)
	}
	for _, h := range []string{"ali.example.com", "nat.example.com", "lan.example.com", "mapped.example.com"} {
		if a, err := e.gitHostAddr(context.Background(), h); err == nil {
			t.Errorf("gitHostAddr(%q) = %q, want a refusal", h, a)
		}
	}
	// Fails closed when Resolve is nil (servernest.io#663 F6).
	if a, err := (&AppEnv{}).gitHostAddr(context.Background(), "gitlab.example.com"); err == nil {
		t.Errorf("gitHostAddr with nil Resolve = %q, want fail-closed refusal", a)
	}
}

// Call site: a migration's destination.
func TestMigrateDestinationUsesEgressCheck(t *testing.T) {
	_, env, h := migSys(t)
	env.Resolve = (&cResolver{answers: map[string][]string{"dest.example.com": {"127.0.0.1"}}}).resolve
	var sshRan bool
	env.Stream = func(context.Context, io.Reader, io.Writer, []string, string, ...string) (string, error) {
		sshRan = true
		return "", nil
	}
	for _, host := range []string{"dest.example.com", "127.0.0.1", "::ffff:127.0.0.1", "169.254.169.254", "fd00:ec2::254"} {
		// A send ends the migration whatever happens, so prepare a fresh one each time.
		if _, err := h["migrate.source.prepare"](context.Background(), migOp("migrate.source.prepare", `{"id":"`+testMigID+`","app":"shop","files":true}`)); err != nil {
			t.Fatal(err)
		}
		_, err := h["migrate.source.send"](context.Background(), migOp("migrate.source.send",
			`{"id":"`+testMigID+`","app":"shop","files":true,"host":"`+host+`","port":22,"user":"`+migrateUser(testMigID)+`","host_key":"`+testPubKey(t)+`"}`))
		if err == nil || !strings.Contains(err.Error(), "not allowed") {
			t.Errorf("destination %q: %v, want refused as not allowed", host, err)
		}
	}
	if sshRan {
		t.Error("ssh ran to a refused destination")
	}
}

// FuzzEgressCheck: an allowed address is never this server, link-local, metadata or multicast, in
// any IPv6 form, and a private one only when private networks are allowed.
func FuzzEgressCheck(f *testing.F) {
	for _, s := range []string{"127.0.0.1", "::ffff:127.0.0.1", "169.254.169.254", "fd00:ec2::254", "100.100.100.200",
		"64:ff9b::7f00:1", "10.0.0.5", "8.8.8.8", "2a01:4f8::1", "::", "ff02::1"} {
		b := netip.MustParseAddr(s).As16()
		f.Add(b[:], true)
	}
	f.Fuzz(func(t *testing.T, raw []byte, allowPrivate bool) {
		a, ok := netip.AddrFromSlice(raw)
		if !ok || egressCheck(a, allowPrivate) != nil {
			return
		}
		u := a.Unmap()
		if egressNAT64.Contains(u) {
			b := u.As16()
			u = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		}
		if u.IsLoopback() || u.IsLinkLocalUnicast() || u.IsMulticast() || u.IsUnspecified() || !u.IsGlobalUnicast() ||
			egressMetadata[u] || netip.MustParsePrefix("0.0.0.0/8").Contains(u) {
			t.Fatalf("egressCheck(%v, %v) allowed %v", a, allowPrivate, u)
		}
		if !allowPrivate && (u.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(u)) {
			t.Fatalf("egressCheck(%v, false) allowed a private address", a)
		}
	})
}

// FuzzEgressResolve: whatever the host text, an accepted host gives a checked address, and a
// host that is not an address was a plain DNS name whose last label starts with a letter.
func FuzzEgressResolve(f *testing.F) {
	seed(f, "127.1", "0177.0.0.1", "0x7f.0.0.1", "2130706433", "10.1", "::ffff:127.0.0.1", "storage.example.com",
		"localhost", "a.localhost", "fe80::1%eth0", "[::1]", "1.2.3.4.example.com", "example.com.")
	// Names under example.com are public; anything else reads as this server, like a C resolver
	// reading an odd spelling.
	e := &AppEnv{Resolve: func(_ context.Context, host string) ([]string, error) {
		if strings.HasSuffix(host, ".example.com") {
			return []string{"203.0.113.10"}, nil
		}
		return []string{"127.0.0.1"}, nil
	}}
	f.Fuzz(func(t *testing.T, host string) {
		for _, allow := range []bool{false, true} {
			a, err := e.egressResolve(context.Background(), host, allow)
			if err != nil {
				continue
			}
			if egressCheck(a, allow) != nil {
				t.Fatalf("egressResolve(%q) = %v, not checked", host, a)
			}
			if _, perr := netip.ParseAddr(host); perr != nil {
				last := host[strings.LastIndex(host, ".")+1:]
				if last == "" || last[0] < 'A' || (last[0] > 'Z' && last[0] < 'a') || last[0] > 'z' || !noControl(host) {
					t.Fatalf("egressResolve accepted name %q", host)
				}
			}
		}
	})
}

// The request head is read through a limit before anything else (review F1, #281): an endless
// header line gets 431 and the helper reads at most egressProxyMaxHead bytes of it.
func TestEgressProxyHeadIsBounded(t *testing.T) {
	e := &AppEnv{Resolve: (&cResolver{answers: map[string][]string{"s3.example.com": {"203.0.113.30"}}}).resolve, Dial: (&echoDial{}).dial}
	p, err := e.startEgressProxy(t.Context(), backupConfig{Endpoint: "https://s3.example.com", Bucket: "bkt"})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.handle(server)
		_ = server.Close()
	}()
	written := make(chan int, 1)
	go func() {
		n, _ := io.WriteString(client, "CONNECT s3.example.com:443 HTTP/1.1\r\nX-Big: ")
		chunk := []byte(strings.Repeat("a", 1024))
		for range 1024 { // 1 MB of one header line
			m, err := client.Write(chunk)
			n += m
			if err != nil {
				break
			}
		}
		written <- n
	}()
	res, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("no answer to an oversized head: %v", err)
	}
	if res.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("oversized head = %d, want 431", res.StatusCode)
	}
	<-done
	_ = client.Close()
	if n := <-written; n > egressProxyMaxHead {
		t.Errorf("the proxy read %d bytes of head, want at most %d", n, egressProxyMaxHead)
	}
}

// Plain http goes to the proxy too (review F3, #281), which only tunnels: a direct request is refused.
func TestEgressProxyEnvCoversPlainHTTP(t *testing.T) {
	d := &echoDial{}
	e := &AppEnv{Resolve: (&cResolver{answers: map[string][]string{"s3.example.com": {"203.0.113.30"}}}).resolve, Dial: d.dial}
	p, err := e.startEgressProxy(t.Context(), backupConfig{Endpoint: "https://s3.example.com", Bucket: "bkt"})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	env := p.Env()
	want := strings.TrimPrefix(env[0], "HTTPS_PROXY=")
	if len(env) != 3 || !strings.HasPrefix(env[0], "HTTPS_PROXY=http://servernest:") || env[1] != "HTTP_PROXY="+want || env[2] != "NO_PROXY=" {
		t.Fatalf("Env() = %q", env)
	}
	raw := strings.TrimPrefix(want, "http://")
	at := strings.LastIndex(raw, "@")
	c, err := net.Dial("tcp", raw[at+1:])
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\nProxy-Authorization: Basic "+
		base64.StdEncoding.EncodeToString([]byte(raw[:at]))+"\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || res.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("plain http through the proxy = %v %v, want 405", res, err)
	}
	if l := d.list(); len(l) != 0 {
		t.Errorf("dialled %v for a plain http request", l)
	}
}

func TestEgressProxyChecksEndpointForm(t *testing.T) {
	e := &AppEnv{Resolve: (&cResolver{answers: map[string][]string{"s3.example.com": {"203.0.113.30"}}}).resolve}
	for _, ep := range []string{"https://s3.example.com/x", "https://u:p@s3.example.com", "http://s3.example.com", "http://8.8.8.8", "ftp://s3.example.com"} {
		if p, err := e.startEgressProxy(t.Context(), backupConfig{Endpoint: ep}); err == nil {
			p.Close()
			t.Errorf("startEgressProxy(%q) accepted", ep)
		}
	}
}

// AWS names minio-go may rewrite to (getS3Endpoint: s3.<region> and s3.dualstack.<region>, with the
// bucket for virtual-host style) are allowed for an AWS endpoint only (review F2, #281). minio-go is
// not a dependency of the agent, so this table mirrors it.
func TestS3ProxyNames(t *testing.T) {
	for _, tc := range []struct {
		name, host, bucket, region string
		want                       []string
	}{
		{"ip endpoint", "10.0.0.5", "bkt", "us-east-1", []string{"10.0.0.5"}},
		{"plain name", "S3.Example.com", "bkt", "eu-1", []string{"s3.example.com", "bkt.s3.example.com"}},
		{"bucket with dots", "s3.example.com", "b.k.t", "", []string{"s3.example.com"}},
		{"aws", "s3.amazonaws.com", "bkt", "eu-central-1", []string{"s3.amazonaws.com", "bkt.s3.amazonaws.com",
			"s3.eu-central-1.amazonaws.com", "bkt.s3.eu-central-1.amazonaws.com",
			"s3.dualstack.eu-central-1.amazonaws.com", "bkt.s3.dualstack.eu-central-1.amazonaws.com"}},
		{"aws regional endpoint", "s3.us-east-1.amazonaws.com", "bkt", "us-east-1", []string{"s3.us-east-1.amazonaws.com", "bkt.s3.us-east-1.amazonaws.com",
			"s3.dualstack.us-east-1.amazonaws.com", "bkt.s3.dualstack.us-east-1.amazonaws.com"}},
		{"aws china", "s3.cn-north-1.amazonaws.com.cn", "bkt", "cn-north-1", []string{"s3.cn-north-1.amazonaws.com.cn", "bkt.s3.cn-north-1.amazonaws.com.cn",
			"s3.dualstack.cn-north-1.amazonaws.com.cn", "bkt.s3.dualstack.cn-north-1.amazonaws.com.cn"}},
		{"aws without region", "s3.amazonaws.com", "bkt", "", []string{"s3.amazonaws.com", "bkt.s3.amazonaws.com"}},
		{"aws look-alike", "s3.amazonaws.com.evil.example", "bkt", "eu-central-1", []string{"s3.amazonaws.com.evil.example", "bkt.s3.amazonaws.com.evil.example"}},
		{"bad region", "s3.amazonaws.com", "bkt", "a b", []string{"s3.amazonaws.com", "bkt.s3.amazonaws.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := s3ProxyNames(tc.host, tc.bucket, tc.region); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("s3ProxyNames(%q, %q, %q) = %q, want %q", tc.host, tc.bucket, tc.region, got, tc.want)
			}
		})
	}
	// An extra AWS name is still checked before the proxy connects to it.
	d := &echoDial{}
	e := &AppEnv{Resolve: (&cResolver{answers: map[string][]string{
		"s3.amazonaws.com": {"52.216.0.1"}, "bkt.s3.dualstack.eu-central-1.amazonaws.com": {"169.254.169.254"},
	}}).resolve, Dial: d.dial}
	p, err := e.startEgressProxy(t.Context(), backupConfig{Endpoint: "https://s3.amazonaws.com", Bucket: "bkt", Region: "eu-central-1"})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	code, c := proxyConnect(t, p.Env()[0], "bkt.s3.dualstack.eu-central-1.amazonaws.com:443", "")
	_ = c.Close()
	if code == http.StatusOK || len(d.list()) != 0 {
		t.Errorf("CONNECT to a regional name pointing at metadata = %d, dialled %v", code, d.list())
	}
}

// S3 storage on a private network only when the customer ticked the box (servernest.io#524).
func TestBackupS3PrivateNetworkBox(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	withRestic(f, env)
	env.Resolve = (&cResolver{answers: map[string][]string{"minio.lan": {"10.0.0.9"}, "s3.example.com": {"203.0.113.40"}}}).resolve
	h := BackupActions(env)
	for _, tc := range []struct {
		name     string
		endpoint string
		private  any // nil: not sent (API before #524)
		ok       bool
	}{
		{"private name, box ticked", "https://minio.lan:9000", true, true},
		{"private name, box not ticked", "https://minio.lan:9000", false, false},
		{"private name, old API", "https://minio.lan:9000", nil, true},
		{"http private IP, box ticked", "http://192.168.5.60:9000", true, true},
		{"http private IP, box not ticked", "http://192.168.5.60:9000", false, false},
		{"public, box not ticked", "https://s3.example.com", false, true},
		{"loopback, box ticked", "https://127.0.0.1:9000", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			over := map[string]any{"endpoint": tc.endpoint}
			if tc.private != nil {
				over["allow_private"] = tc.private
			}
			op, _, _ := configurePayload(t, env, over)
			_, err := h["backup.configure"](context.Background(), op)
			if tc.ok && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("accepted")
			}
			if !tc.ok && tc.private == false && strings.Contains(tc.endpoint, "minio") && !strings.Contains(err.Error(), "private network") {
				t.Errorf("error does not name the box: %v", err)
			}
		})
	}
}

// The S3 proxy follows the box too: a name that points to a private address is refused when it isn't ticked.
func TestEgressProxyFollowsTheS3Box(t *testing.T) {
	e := &AppEnv{Resolve: (&cResolver{answers: map[string][]string{"minio.lan": {"10.0.0.9"}}}).resolve}
	no, yes := false, true
	if p, err := e.startEgressProxy(t.Context(), backupConfig{Endpoint: "https://minio.lan:9000", S3Private: &no}); err == nil {
		p.Close()
		t.Fatal("proxy started for a private address without the box")
	}
	if _, err := e.startEgressProxy(t.Context(), backupConfig{Endpoint: "http://10.0.0.9:9000", S3Private: &no}); err == nil {
		t.Fatal("plain http to a private address accepted without the box")
	}
	p, err := e.startEgressProxy(t.Context(), backupConfig{Endpoint: "https://minio.lan:9000", S3Private: &yes})
	if err != nil {
		t.Fatalf("box ticked: %v", err)
	}
	defer p.Close()
	if !p.allowPrivate {
		t.Error("proxy does not allow private addresses with the box ticked")
	}
}

// An app's external database on a private network only when the box is ticked (servernest.io#524).
func TestExtDBPrivateNetworkBox(t *testing.T) {
	_, env := newFakeSys(t, true, true)
	newApp(t, env, "shop")
	d := &echoDial{}
	env.Dial = d.dial
	env.Resolve = (&cResolver{answers: map[string][]string{"db.lan": {"10.0.0.5"}, "db.example.com": {"203.0.113.50"}}}).resolve
	h := ExternalDBActions(env)
	out, err := h["app.extdb.key"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{"name":"shop"}`)})
	if err != nil {
		t.Fatal(err)
	}
	var pub [32]byte
	k, _ := base64.StdEncoding.DecodeString(out.(map[string]any)["public_key"].(string))
	copy(pub[:], k)
	sealed, _ := box.SealAnonymous(nil, []byte("db-password-1"), &pub, rand.Reader)
	for _, tc := range []struct {
		name    string
		host    string
		private any
		ok      bool
	}{
		{"private, ticked", "db.lan", true, true},
		{"private, not ticked", "db.lan", false, false},
		{"private IP, not ticked", "10.0.0.5", false, false},
		{"private, omitted fails closed", "db.lan", nil, false},
		{"public, not ticked", "db.example.com", false, true},
		{"public, omitted", "db.example.com", nil, true},
		{"loopback, ticked", "127.0.0.1", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := map[string]any{"name": "shop", "engine": "mysql", "host": tc.host, "port": 3306, "database": "shop",
				"username": "shop", "tls": false, "sealed_secret": base64.StdEncoding.EncodeToString(sealed)}
			if tc.private != nil {
				p["allow_private"] = tc.private
			}
			b, _ := json.Marshal(p)
			before := len(d.list())
			_, err := h["app.extdb.set"](context.Background(), &ops.Operation{Payload: b})
			if tc.ok && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !tc.ok {
				if err == nil {
					t.Fatal("accepted")
				}
				if len(d.list()) != before {
					t.Error("dialled a refused host")
				}
				if tc.private == false && !strings.Contains(err.Error(), "private network") {
					t.Errorf("error does not name the box: %v", err)
				}
			}
		})
	}
}
