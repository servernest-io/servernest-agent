// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
	"servernest.io/agent/internal/ops"
)

func TestWazuhPrefixes(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
		bad  bool
	}{
		{"single v4", []string{"203.0.113.7"}, []string{"203.0.113.7/32"}, false},
		{"range masked", []string{"198.51.100.9/24"}, []string{"198.51.100.0/24"}, false},
		{"v6", []string{"2001:db8::1", "2001:db8::/48"}, []string{"2001:db8::1/128", "2001:db8::/48"}, false},
		{"duplicates once", []string{"10.0.0.1", " 10.0.0.1 "}, []string{"10.0.0.1/32"}, false},
		{"empty", []string{}, []string{}, false},
		{"everywhere v4", []string{"0.0.0.0/0"}, nil, true},
		{"everywhere v6", []string{"::/0"}, nil, true},
		{"name", []string{"example.com"}, nil, true},
		{"injection", []string{"1.2.3.4 } accept; tcp dport 22 drop {"}, nil, true},
		{"zone", []string{"fe80::1%eth0"}, nil, true},
		{"mapped", []string{"::ffff:1.2.3.4"}, nil, true},
		{"bad bits", []string{"10.0.0.0/33"}, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := wazuhPrefixes(tc.in, "x")
			if (err != nil) != tc.bad {
				t.Fatalf("wazuhPrefixes(%q) error = %v, want error %v", tc.in, err, tc.bad)
			}
			if !tc.bad && !reflect.DeepEqual(got, tc.want) {
				t.Errorf("wazuhPrefixes(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
	many := make([]string, wazuhAccessMax+1)
	for i := range many {
		many[i] = netip.AddrFrom4([4]byte{10, 0, byte(i / 256), byte(i % 256)}).String()
	}
	if _, err := wazuhPrefixes(many, "x"); err == nil {
		t.Error("wazuhPrefixes() accepted more than the limit")
	}
}

func FuzzWazuhPrefixes(f *testing.F) {
	seed(f, "203.0.113.7", "198.51.100.0/24", "2001:db8::/48", "0.0.0.0/0", "a b", "1.2.3.4}", "::ffff:1.2.3.4", "fe80::1%x")
	f.Fuzz(func(t *testing.T, s string) {
		got, err := wazuhPrefixes([]string{s}, "x")
		if err != nil {
			return
		}
		for _, p := range got {
			pp, err := netip.ParsePrefix(p)
			if err != nil || pp.Bits() == 0 || pp.String() != p || strings.ContainsAny(p, " {};\"\n") {
				t.Fatalf("wazuhPrefixes(%q) gave unsafe %q", s, p)
			}
		}
	})
}

func TestWazuhGuardRuleset(t *testing.T) {
	r := wazuhGuardRuleset(wazuhAccess{Allow: []string{"203.0.113.7/32", "2001:db8::/48"}, Dashboard: []string{}})
	for _, want := range []string{
		"type filter hook input priority -10; policy accept;",
		"tcp dport { 1514, 1515 } ip saddr { 203.0.113.7/32 } accept",
		"tcp dport { 1514, 1515 } ip6 saddr { 2001:db8::/48 } accept",
		"tcp dport { 1514, 1515 } drop",
		"tcp dport 8443 drop", // no dashboard list: nobody from outside
	} {
		if !strings.Contains(r, want) {
			t.Errorf("wazuhGuardRuleset() is missing %q:\n%s", want, r)
		}
	}
	if strings.Contains(r, "dport 22") || strings.Contains(r, "policy drop") {
		t.Errorf("wazuhGuardRuleset() touches more than the Wazuh ports:\n%s", r)
	}
	open := wazuhGuardRuleset(wazuhAccess{OpenAll: true, Dashboard: []string{"198.51.100.0/24"}})
	if strings.Contains(open, "{ 1514, 1515 } drop") || !strings.Contains(open, "tcp dport 8443 ip saddr { 198.51.100.0/24 } accept") {
		t.Errorf("open to all:\n%s", open)
	}
	// An empty list still drops: nobody can connect until addresses are listed.
	none := wazuhGuardRuleset(wazuhAccess{})
	if !strings.Contains(none, "tcp dport { 1514, 1515 } drop") {
		t.Errorf("empty list:\n%s", none)
	}
}

func TestWazuhAccessSavedDefaults(t *testing.T) {
	e := &AppEnv{Root: t.TempDir()}
	a, saved := e.wazuhAccessSaved()
	if saved || !a.OpenAll {
		t.Errorf("no file (a server from before #266) = %+v %v, want open to all, not saved", a, saved)
	}
	mustWrite(t, e.path(wazuhAccessFile), "{not json")
	if a, saved := e.wazuhAccessSaved(); !saved || a.OpenAll || len(a.Allow) != 0 {
		t.Errorf("unreadable file = %+v, want closed", a)
	}
	mustWrite(t, e.path(wazuhAccessFile), `{"allow":["0.0.0.0/0"],"open_all":false,"dashboard_allow":[]}`)
	if a, _ := e.wazuhAccessSaved(); a.OpenAll || len(a.Allow) != 0 {
		t.Errorf("invalid list = %+v, want closed", a)
	}
}

func TestWazuhCerts(t *testing.T) {
	t.Parallel()
	now := time.Now()
	set, err := wazuhNewCerts(now)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]wazuhCert{"indexer": set.Indexer, "server": set.Server, "dashboard": set.Dashboard, "api": set.API} {
		if err := wazuhCheckCert(set.CA, c.Cert, now); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]wazuhCert{"indexer": set.Indexer, "admin": set.Admin, "server": set.Server, "dashboard": set.Dashboard, "api": set.API} {
		b, _ := pem.Decode(c.Key)
		if b == nil || b.Type != "PRIVATE KEY" {
			t.Fatalf("%s: key is not PKCS#8 PEM", name)
		}
		if _, err := x509.ParsePKCS8PrivateKey(b.Bytes); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	dn := func(c wazuhCert) string {
		b, _ := pem.Decode(c.Cert)
		x, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return x.Subject.String()
	}
	if got := dn(set.Indexer); got != wazuhNodeDN {
		t.Errorf("indexer DN = %q, want %q", got, wazuhNodeDN)
	}
	if got := dn(set.Admin); got != wazuhAdminDN {
		t.Errorf("admin DN = %q, want %q", got, wazuhAdminDN)
	}
	otherCA, _, _, err := wazuhNewCA(now)
	if err != nil {
		t.Fatal(err)
	}
	if err := wazuhCheckCert(otherCA, set.Indexer.Cert, now); err == nil {
		t.Error("a certificate from another server's CA was accepted")
	}
}

func TestWazuhPassword(t *testing.T) {
	seen := map[string]bool{}
	for range 50 {
		p, err := wazuhPassword(32)
		if err != nil {
			t.Fatal(err)
		}
		if len(p) != 32 || seen[p] {
			t.Fatalf("wazuhPassword() = %q (length %d, repeated %v)", p, len(p), seen[p])
		}
		seen[p] = true
		for _, set := range []string{pwLower, pwUpper, pwDigits, pwSymbol} {
			if !strings.ContainsAny(p, set) {
				t.Errorf("wazuhPassword() = %q has nothing from %q", p, set)
			}
		}
		if strings.ContainsAny(p, "\"'\\\n $`<>&") {
			t.Errorf("wazuhPassword() = %q has a character unsafe in YAML or XML", p)
		}
	}
}

func TestWazuhGroupTemplatesAreXML(t *testing.T) {
	names := map[string]bool{}
	for _, g := range wazuhGroups {
		if names[g.Name] || !strings.HasPrefix(g.Conf, "<agent_config os=") {
			t.Errorf("group %q: duplicate or no OS filter", g.Name)
		}
		names[g.Name] = true
		d := xml.NewDecoder(strings.NewReader(g.Conf))
		for {
			_, err := d.Token()
			if err != nil {
				if err.Error() != "EOF" {
					t.Errorf("group %q is not well-formed: %v", g.Name, err)
				}
				break
			}
		}
	}
	if got := WazuhGroupNames(); !reflect.DeepEqual(got, []string{"linux-server", "linux-web", "linux-db", "linux-docker", "windows-server", "windows-desktop", "macos"}) {
		t.Errorf("WazuhGroupNames() = %v", got)
	}
}

func TestWazuhServerInstallRefusesBadInput(t *testing.T) {
	_, env := newFakeSys(t, false, false)
	pub, _, _ := box.GenerateKey(strings.NewReader(strings.Repeat("k", 64)))
	key := base64.StdEncoding.EncodeToString(pub[:])
	for name, payload := range map[string]string{
		"everywhere":    `{"allow":["0.0.0.0/0"],"open_all":false,"dashboard_allow":[],"reveal_key":"` + key + `"}`,
		"not an ip":     `{"allow":["x;y"],"open_all":false,"dashboard_allow":[],"reveal_key":"` + key + `"}`,
		"no key":        `{"allow":[],"open_all":false,"dashboard_allow":[],"reveal_key":""}`,
		"unknown field": `{"allow":[],"open_all":false,"dashboard_allow":[],"reveal_key":"` + key + `","xml":"<x/>"}`,
		"old payload":   `{"sealed_secret":"abc"}`,
	} {
		if _, err := env.wazuhServerInstall(context.Background(), &ops.Operation{Payload: []byte(payload)}); err == nil {
			t.Errorf("%s: install accepted %s", name, payload)
		}
	}
}

func TestWazuhRoomCheck(t *testing.T) {
	e := &AppEnv{Root: t.TempDir()}
	mustWrite(t, e.path("/proc/meminfo"), "MemTotal:        4000000 kB\n")
	if err := os.MkdirAll(e.path("/var"), 0o755); err != nil {
		t.Fatal(err)
	}
	err := e.wazuhServerRoomCheck()
	if err == nil || !strings.Contains(err.Error(), "8 GB of memory") || !strings.Contains(err.Error(), "Nothing was installed") {
		t.Errorf("wazuhServerRoomCheck() = %v, want the memory named", err)
	}
	mustWrite(t, e.path("/proc/meminfo"), "MemTotal:        16000000 kB\n")
	mustWrite(t, e.path("/sys/fs/cgroup/memory.max"), "2147483648\n")
	if got := e.memTotalMB(); got != 2048 {
		t.Errorf("memTotalMB() with a 2 GB container limit = %d, want 2048", got)
	}
	mustWrite(t, e.path("/sys/fs/cgroup/memory.max"), "max\n")
	if got := e.memTotalMB(); got != 15625 {
		t.Errorf("memTotalMB() without a limit = %d, want 15625", got)
	}
}

// fakeWazuhAPI is a tiny stand-in for the manager API.
func fakeWazuhAPI(t *testing.T, e *AppEnv) *[]string {
	t.Helper()
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
		if r.URL.Path == "/security/user/authenticate" {
			u, p, _ := r.BasicAuth()
			if u != "wazuh" || (p != "wazuh" && p != "api-pass") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"data":{"token":"tok"},"error":0}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/security/users":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"id":1,"username":"wazuh"},{"id":2,"username":"wazuh-wui"}]},"error":0}`))
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/security/users/"):
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			if len(b["password"]) != 32 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"data":{},"error":0}`))
		case r.Method == http.MethodGet && r.URL.Path == "/agents/summary/status":
			_, _ = w.Write([]byte(`{"data":{"connection":{"active":2,"disconnected":1,"never_connected":0,"pending":0,"total":3}},"error":0}`))
		case r.Method == http.MethodGet && r.URL.Path == "/agents":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[
				{"id":"000","name":"wazuh-01","status":"active"},
				{"id":"001","name":"OFFICE-PC3","ip":"198.51.100.4","os":{"name":"Microsoft Windows 11 Pro","version":"10.0.22631","platform":"windows"},"group":["windows-desktop"],"status":"active","lastKeepAlive":"2026-11-19T10:00:00Z","version":"Wazuh v4.14.10"},
				{"id":"002","name":"web-01","ip":"203.0.113.9","os":{"name":"Ubuntu","version":"24.04","platform":"ubuntu"},"group":["linux-web"],"status":"weird","version":"Wazuh v4.14.10"},
				{"id":"../x","name":"bad"}
			],"total_affected_items":4},"error":0}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/agents":
			id := r.URL.Query().Get("agents_list")
			if id == "009" {
				_, _ = w.Write([]byte(`{"data":{"affected_items":[]},"error":1}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{"affected_items":["` + id + `"]},"error":0}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	e.WazuhAPI, e.WazuhAPIURL = srv.Client(), srv.URL
	return &calls
}

func TestWazuhAPISetPasswordsAndMachines(t *testing.T) {
	_, e := newFakeSys(t, false, false)
	calls := fakeWazuhAPI(t, e)
	s, err := wazuhNewSecrets()
	if err != nil {
		t.Fatal(err)
	}
	s.API = "api-pass" + strings.Repeat("x", 24)
	if err := e.wazuhAPISetPasswords(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(e.path(wazuhAPILoginFile)); err != nil || string(b) != s.API {
		t.Fatalf("API password file = %q, %v", b, err)
	}
	if st, _ := os.Stat(e.path(wazuhAPILoginFile)); st.Mode().Perm() != 0o600 {
		t.Errorf("API password file mode = %v, want 0600", st.Mode().Perm())
	}
	// wazuh-wui first: changing the signed-in user's own password ends the session.
	joined := strings.Join(*calls, "\n")
	if i, j := strings.Index(joined, "PUT /security/users/2"), strings.Index(joined, "PUT /security/users/1"); i < 0 || j < 0 || i > j {
		t.Errorf("API passwords set in the wrong order or not at all: %v", *calls)
	}
	// The fake only knows "api-pass" as the new password; the real one is longer.
	mustWrite(t, e.path(wazuhAPILoginFile), "api-pass")
	got, total, err := e.wazuhMachines(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(got) != 2 {
		t.Fatalf("wazuhMachines() = %d machines, total %d: %+v", len(got), total, got)
	}
	want := wazuhMachine{ID: "001", Name: "OFFICE-PC3", IP: "198.51.100.4", OS: "Microsoft Windows 11 Pro 10.0.22631", Platform: "windows",
		Groups: []string{"windows-desktop"}, Status: "active", LastSeen: "2026-11-19T10:00:00Z", Version: "Wazuh v4.14.10"}
	if !reflect.DeepEqual(got[0], want) {
		t.Errorf("wazuhMachines()[0] = %+v, want %+v", got[0], want)
	}
	if got[1].Status != "unknown" {
		t.Errorf("unknown status kept as %q", got[1].Status)
	}
	counts, err := e.wazuhMachineCounts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]int{"active": 1, "disconnected": 1, "pending": 0, "never_connected": 0, "total": 2}; !reflect.DeepEqual(counts, want) {
		t.Errorf("wazuhMachineCounts() = %v, want %v (without the manager itself)", counts, want)
	}
}

func TestWazuhAgentRemove(t *testing.T) {
	_, e := newFakeSys(t, false, false)
	fakeWazuhAPI(t, e)
	mustWrite(t, e.path(wazuhAPILoginFile), "api-pass")
	run := func(id string) error {
		_, err := e.wazuhAgentRemove(context.Background(), &ops.Operation{Payload: []byte(`{"id":"` + id + `"}`)})
		return err
	}
	for _, bad := range []string{"000", "1", "abc", "001&status=x", "../1"} {
		if err := run(bad); err == nil {
			t.Errorf("wazuhAgentRemove(%q) accepted", bad)
		}
	}
	if err := run("001"); err == nil || !strings.Contains(err.Error(), "not a Wazuh server") {
		t.Errorf("not a server: %v", err)
	}
	mustWrite(t, e.path(wazuhAnalysisd), "")
	if err := run("001"); err != nil {
		t.Errorf("wazuhAgentRemove(001) = %v", err)
	}
	if err := run("009"); err == nil {
		t.Error("removing a machine the server doesn't know was reported as done")
	}
}

func TestWazuhEnrolRotate(t *testing.T) {
	f, e := newFakeSys(t, false, false)
	f.users["root"], f.users["wazuh"] = true, true
	pub, priv, err := box.GenerateKey(strings.NewReader(strings.Repeat("r", 64)))
	if err != nil {
		t.Fatal(err)
	}
	op := &ops.Operation{Payload: []byte(`{"reveal_key":"` + base64.StdEncoding.EncodeToString(pub[:]) + `"}`)}
	if _, err := e.wazuhEnrolRotate(context.Background(), op); err == nil {
		t.Fatal("rotated on a server that is not a Wazuh server")
	}
	mustWrite(t, e.path(wazuhAnalysisd), "")
	mustWrite(t, e.path(wazuhPassFile), "old\n")
	f.fail = "systemctl restart wazuh-manager"
	if _, err := e.wazuhEnrolRotate(context.Background(), op); err == nil {
		t.Fatal("a failed restart was reported as done")
	}
	if b, _ := os.ReadFile(e.path(wazuhPassFile)); string(b) != "old\n" {
		t.Errorf("after a failed restart the password file = %q, want the old one back", b)
	}
	f.fail = ""
	res, err := e.wazuhEnrolRotate(context.Background(), op)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := base64.StdEncoding.DecodeString(res.(map[string]any)["sealed_password"].(string))
	plain, ok := box.OpenAnonymous(nil, sealed, pub, priv)
	var v map[string]string
	if !ok || json.Unmarshal(plain, &v) != nil || len(v["enrolment"]) != 32 {
		t.Fatalf("sealed result = %q", plain)
	}
	if b, _ := os.ReadFile(e.path(wazuhPassFile)); strings.TrimSpace(string(b)) != v["enrolment"] {
		t.Error("the password file does not hold the new password")
	}
	for _, c := range f.calls {
		if strings.Contains(c, v["enrolment"]) {
			t.Errorf("the password appeared in a command line: %q", c)
		}
	}
}

func TestFirewallOpensWazuhDashboardOnlyWhenListed(t *testing.T) {
	cfg := fwConfig{Enabled: true}
	if r := fwRulesetWith(cfg, []int{22}, fwServices{Wazuh: true}); strings.Contains(r, "8443") {
		t.Errorf("dashboard port opened without a list:\n%s", r)
	}
	if r := fwRulesetWith(cfg, []int{22}, fwServices{Wazuh: true, WazuhDashboard: true}); !strings.Contains(r, "tcp dport 8443 accept") {
		t.Errorf("dashboard port not opened with a list:\n%s", r)
	}
}

func TestWazuhGroupsSync(t *testing.T) {
	f, e := newFakeSys(t, false, false)
	f.users["wazuh"] = true
	if err := e.wazuhGroupsSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	// agent_groups is faked, so the folders don't exist yet and every group is added.
	adds := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, wazuhAgentGroups+" -a -g ") {
			adds++
		}
	}
	if adds != len(wazuhGroups) {
		t.Errorf("agent_groups -a called %d times, want %d: %v", adds, len(wazuhGroups), f.calls)
	}
	for _, g := range wazuhGroups {
		b, err := os.ReadFile(filepath.Join(e.Root, wazuhSharedDir, g.Name, "agent.conf"))
		if err != nil || string(b) != g.Conf {
			t.Errorf("group %s not written: %v", g.Name, err)
		}
	}
	// A file Wazuh refuses is put back as it was.
	g := wazuhGroups[0]
	conf := filepath.Join(e.Root, wazuhSharedDir, g.Name, "agent.conf")
	mustWrite(t, conf, "<agent_config>old</agent_config>")
	f.fail = wazuhVerifyAgentConf
	if err := e.wazuhGroupsSync(context.Background()); err == nil {
		t.Fatal("a refused group file was reported as fine")
	}
	if b, _ := os.ReadFile(conf); string(b) != "<agent_config>old</agent_config>" {
		t.Errorf("refused file not put back: %q", b)
	}
	if got := e.wazuhGroupsPresent(); len(got) != len(wazuhGroups) {
		t.Errorf("wazuhGroupsPresent() = %v", got)
	}
}

func TestWazuhWaitPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	e := &AppEnv{}
	if err := e.wazuhWaitPort(context.Background(), port, 5*time.Second, "x"); err != nil {
		t.Fatalf("open port not seen: %v", err)
	}
	_ = ln.Close()
	if err := e.wazuhWaitPort(context.Background(), port, time.Second, "The test part"); err == nil || !strings.Contains(err.Error(), "not answering") {
		t.Fatalf("closed port: %v", err)
	}
}
