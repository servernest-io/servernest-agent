// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

// fwSys is a fake server with nft installed. ufw and the listening sockets can be set per test.
type fwSys struct {
	*fakeSys
	env     *AppEnv
	ufw     bool
	tables  string // `nft list tables` output
	current string // `nft list table inet servernest` output
	sshdT   string
	ss      string
	failOn  map[string]bool // exact commands that fail
}

func newFwSys(t *testing.T) *fwSys {
	t.Helper()
	f, env := newFakeSys(t, true, true)
	s := &fwSys{fakeSys: f, env: env, failOn: map[string]bool{},
		sshdT: "port 22\naddressfamily any\n",
		ss: "tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=10,fd=6))\n" +
			"tcp LISTEN 0 128 [::]:22 [::]:* users:((\"sshd\",pid=1,fd=4))\n" +
			"tcp LISTEN 0 80 127.0.0.1:3306 0.0.0.0:* users:((\"mariadbd\",pid=5,fd=20))\n"}
	_ = os.MkdirAll(filepath.Join(f.root, "/usr/sbin"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, nftBin), nil, 0o755)
	run := func(_ context.Context, name string, args ...string) (string, error) {
		c := strings.TrimSpace(name + " " + strings.Join(args, " "))
		f.calls = append(f.calls, c)
		if s.failOn[c] {
			return "Error: test failure", errors.New("exit 1")
		}
		switch {
		case c == "ufw status":
			if s.ufw {
				return "Status: active\n", nil
			}
			return "Status: inactive\n", nil
		case c == "systemctl is-active firewalld":
			return "inactive\n", errors.New("exit 3")
		case c == "nft list tables":
			return s.tables, nil
		case c == "nft list table inet servernest":
			return s.current, nil
		case c == "sshd -T":
			return s.sshdT, nil
		case c == "ss -Hlntup":
			return s.ss, nil
		}
		return "", nil
	}
	env.Run, env.RunLarge = run, run
	env.Self = "/usr/bin/servernest-agent"
	return s
}

func (s *fwSys) index(prefix string) int {
	return slices.IndexFunc(s.calls, func(c string) bool { return strings.HasPrefix(c, prefix) })
}

func fwOp(payload string) *ops.Operation {
	return &ops.Operation{ID: "op_fw1", Type: "firewall.apply", Payload: json.RawMessage(payload)}
}

func TestFirewallValidation(t *testing.T) {
	good, err := fwValidate(fwConfig{Enabled: true, Rules: []fwRule{
		{From: 80, Protocol: "tcp", Label: "Web"},
		{From: 8000, To: 8010, Protocol: "udp", Sources: []string{"10.1.2.3/8", "203.0.113.5", " 2001:db8::1/32 ", "203.0.113.5/32"}, Label: "Büro (VPN) #2"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if r := good.Rules[0]; r.To != 80 || len(r.Sources) != 0 || r.Sources == nil {
		t.Errorf("single port: %+v", r)
	}
	if got := good.Rules[1].Sources; !slices.Equal(got, []string{"10.0.0.0/8", "203.0.113.5/32", "2001:db8::/32"}) {
		t.Errorf("sources normalised to %v", got)
	}

	long := strings.Repeat("a", fwMaxLabel+1)
	many := make([]string, fwMaxSources+1)
	for i := range many {
		many[i] = "10.0.0.1"
	}
	bad := []fwRule{
		{From: 0, Protocol: "tcp"}, {From: 70000, Protocol: "tcp"}, {From: 90, To: 80, Protocol: "tcp"}, {From: 80, To: 65536, Protocol: "tcp"},
		{From: 80, Protocol: "icmp"}, {From: 80, Protocol: "TCP"}, {From: 80, Protocol: ""},
		{From: 80, Protocol: "tcp", Sources: []string{"example.com"}},
		{From: 80, Protocol: "tcp", Sources: []string{"10.0.0.1; drop"}},
		{From: 80, Protocol: "tcp", Sources: []string{"10.0.0.1 } accept"}},
		{From: 80, Protocol: "tcp", Sources: []string{"fe80::1%eth0"}},
		{From: 80, Protocol: "tcp", Sources: []string{"::ffff:10.0.0.1"}},
		{From: 80, Protocol: "tcp", Sources: []string{"10.0.0.0/33"}},
		{From: 80, Protocol: "tcp", Sources: []string{""}},
		{From: 80, Protocol: "tcp", Sources: many},
		{From: 80, Protocol: "tcp", Label: "a\nb"},
		{From: 80, Protocol: "tcp", Label: `say "hi"`},
		{From: 80, Protocol: "tcp", Label: `back\slash`},
		{From: 80, Protocol: "tcp", Label: "tab\there"},
		{From: 80, Protocol: "tcp", Label: "x; flush ruleset"},
		{From: 80, Protocol: "tcp", Label: long},
	}
	for _, r := range bad {
		if _, err := fwValidate(fwConfig{Enabled: true, Rules: []fwRule{r}}); err == nil {
			t.Errorf("accepted %+v", r)
		}
	}
	tooMany := make([]fwRule, fwMaxRules+1)
	for i := range tooMany {
		tooMany[i] = fwRule{From: 1000 + i, Protocol: "tcp"}
	}
	if _, err := fwValidate(fwConfig{Rules: tooMany}); err == nil {
		t.Error("accepted too many rules")
	}
}

func TestFirewallRulesetNeverLocksOut(t *testing.T) {
	configs := []fwConfig{
		{Enabled: true},
		{Enabled: true, Rules: []fwRule{{From: 22, To: 22, Protocol: "tcp", Sources: []string{"10.0.0.0/8"}}}}, // tries to limit SSH
		{Enabled: true, Rules: []fwRule{{From: 1, To: 65535, Protocol: "udp", Sources: []string{"2001:db8::/32"}, Label: "all udp"}}},
	}
	for _, c := range configs {
		v, err := fwValidate(c)
		if err != nil {
			t.Fatal(err)
		}
		rs := fwRuleset(v, []int{22, 2222})
		must := []string{
			"table inet servernest {}\ndelete table inet servernest\n",
			"type filter hook input priority filter; policy drop;",
			"ct state established,related accept",
			"iif \"lo\" accept",
			"meta l4proto icmp accept",
			"meta l4proto ipv6-icmp accept",
			"udp sport 67 udp dport 68 accept",
			"tcp dport { 22, 2222 } accept comment \"SSH (always open)\"",
		}
		for _, m := range must {
			if !strings.Contains(rs, m) {
				t.Errorf("ruleset misses %q:\n%s", m, rs)
			}
		}
		// Outgoing traffic (the agent's connection) and forwarding are never filtered.
		for _, never := range []string{"hook output", "hook forward", "flush ruleset", "policy drop;\n\t}"} {
			if strings.Contains(rs, never) {
				t.Errorf("ruleset has %q", never)
			}
		}
		// SSH and replies come before any customer rule.
		for _, r := range v.Rules {
			if strings.Index(rs, "SSH (always open)") > strings.Index(rs, "\t\t"+r.Protocol+" dport "+fwPorts(r.From, r.To)) {
				t.Error("customer rule before SSH")
			}
		}
	}
	off := fwRuleset(fwConfig{Enabled: false}, []int{22})
	if strings.Contains(off, "policy drop") || !strings.Contains(off, "delete table inet servernest") {
		t.Errorf("off ruleset:\n%s", off)
	}
	mixed, _ := fwValidate(fwConfig{Enabled: true, Rules: []fwRule{{From: 5432, Protocol: "tcp", Sources: []string{"198.51.100.7", "2001:db8::7"}, Label: "DB"}}})
	rs := fwRuleset(mixed, []int{22})
	for _, m := range []string{"tcp dport 5432 ip saddr { 198.51.100.7/32 } accept comment \"DB\"", "tcp dport 5432 ip6 saddr { 2001:db8::7/128 } accept comment \"DB\""} {
		if !strings.Contains(rs, m) {
			t.Errorf("missing %q in\n%s", m, rs)
		}
	}
}

// The generated rules are checked by the real nft parser when this machine can (user namespace, no root).
func TestFirewallRulesetParsesWithNft(t *testing.T) {
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("no unshare")
	}
	if _, err := os.Stat("/usr/sbin/nft"); err != nil {
		t.Skip("no nft")
	}
	dir := t.TempDir()
	probe := filepath.Join(dir, "probe.nft")
	_ = os.WriteFile(probe, []byte(fwReset), 0o600)
	if out, err := exec.Command("unshare", "-rn", "/usr/sbin/nft", "-c", "-f", probe).CombinedOutput(); err != nil {
		t.Skipf("nft check not possible here: %s", out)
	}
	v, err := fwValidate(fwConfig{Enabled: true, Rules: []fwRule{
		{From: 80, Protocol: "tcp", Label: "Web"}, {From: 443, Protocol: "tcp", Label: "Web (HTTPS)"},
		{From: 8000, To: 8100, Protocol: "udp", Sources: []string{"10.0.0.0/8", "2001:db8::/32", "203.0.113.9"}, Label: "Büro: VPN, #2 & co."},
		{From: 3306, Protocol: "tcp", Sources: []string{"2001:db8::5"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for i, rs := range []string{fwRuleset(v, []int{22, 2222}), fwRuleset(fwConfig{}, []int{22}), fwRulesetWith(v, []int{22}, fwServices{Wazuh: true})} {
		p := filepath.Join(dir, "r.nft")
		_ = os.WriteFile(p, []byte(rs), 0o600)
		if out, err := exec.Command("unshare", "-rn", "/usr/sbin/nft", "-c", "-f", p).CombinedOutput(); err != nil {
			t.Fatalf("ruleset %d rejected by nft: %s\n%s", i, out, rs)
		}
	}
	// The undo file is the live table as nft lists it, after the reset. Load, list, wrap and load it back in a private network namespace.
	rules := filepath.Join(dir, "rules.nft")
	_ = os.WriteFile(rules, []byte(fwRuleset(v, []int{22})), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "head.nft"), []byte("# undo\n"+fwReset), 0o600)
	script := `set -e; cd "$1"; /usr/sbin/nft -f rules.nft; /usr/sbin/nft list table inet servernest > cur.nft; cat head.nft cur.nft > undo.nft; /usr/sbin/nft -f undo.nft; /usr/sbin/nft list table inet servernest`
	out, err := exec.Command("unshare", "-rn", "sh", "-c", script, "sh", dir).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "policy drop") || !strings.Contains(string(out), "Büro") {
		t.Fatalf("undo round trip: %v\n%s", err, out)
	}
}

func TestFirewallSSHPorts(t *testing.T) {
	s := newFwSys(t)
	s.sshdT = "port 2222\nport 22\n"
	_ = os.MkdirAll(filepath.Join(s.root, "/etc/ssh/sshd_config.d"), 0o755)
	_ = os.WriteFile(filepath.Join(s.root, "/etc/ssh/sshd_config"), []byte("# Port 99\nPort 2200\n"), 0o644)
	_ = os.WriteFile(filepath.Join(s.root, "/etc/ssh/sshd_config.d/x.conf"), []byte("  port 2201\n"), 0o644)
	got := s.env.fwSSHPorts(context.Background(), []fwListen{{Protocol: "tcp", Port: 2300, Process: "sshd"}, {Protocol: "tcp", Port: 80, Process: "nginx"}})
	if !slices.Equal(got, []int{22, 2200, 2201, 2222, 2300}) {
		t.Errorf("ports %v", got)
	}
	// sshd -T fails and nothing is configured: 22.
	s2 := newFwSys(t)
	s2.failOn["sshd -T"] = true
	if got := s2.env.fwSSHPorts(context.Background(), nil); !slices.Equal(got, []int{22}) {
		t.Errorf("fallback %v", got)
	}
}

func TestFirewallParseListening(t *testing.T) {
	out := "tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=1,fd=6),(\"nginx\",pid=2,fd=6))\n" +
		"tcp LISTEN 0 511 [::]:80 [::]:* users:((\"nginx\",pid=1,fd=7))\n" +
		"tcp LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=3,fd=1))\n" +
		"tcp LISTEN 0 80 127.0.0.1:3306 0.0.0.0:*\n" +
		"tcp LISTEN 0 80 [::1]:6379 [::]:*\n" +
		"udp UNCONN 0 0 0.0.0.0:68 0.0.0.0:* users:((\"dhclient\",pid=9,fd=7))\n" +
		"tcp LISTEN 0 4096 *:9100 *:* users:((\"node_exporter\",pid=4,fd=3))\n" +
		"udp UNCONN 0 0 [fe80::1]%eth0:5353 [::]:* users:((\"avahi-daemon\",pid=8,fd=12))\n" +
		"tcp LISTEN 0 128 10.0.0.5:2222 0.0.0.0:* users:((\"evil\\\"name\",pid=8,fd=12))\n" +
		"garbage\n"
	got := fwParseListening(out)
	want := []fwListen{{"tcp", 80, "nginx"}, {"tcp", 2222, ""}, {"udp", 5353, "avahi-daemon"}, {"tcp", 9100, "node_exporter"}}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v", got)
	}
}

func TestFirewallApplyArmsUndoThenConfirmKeeps(t *testing.T) {
	s := newFwSys(t)
	ctx := context.Background()
	h := FirewallActions(s.env)
	out, err := h["firewall.apply"](ctx, fwOp(`{"enabled":true,"rules":[{"from":80,"to":0,"protocol":"tcp","sources":[],"label":"Web"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	token, _ := m["confirm_token"].(string)
	if len(token) != 64 || m["changed"] != true {
		t.Fatalf("output %v", m)
	}
	check := s.index("nft -c -f")
	arm := s.index("systemd-run --unit=servernest-firewall-undo")
	load := slices.Index(s.calls, "nft -f "+s.env.fwNewFile())
	if check < 0 || arm < 0 || load < 0 || !(check < arm && arm < load) {
		t.Fatalf("order check=%d arm=%d load=%d\n%s", check, arm, load, strings.Join(s.calls, "\n"))
	}
	armCall := s.calls[arm]
	for _, want := range []string{"--on-active=90", "/usr/bin/servernest-agent firewall-undo -state-dir " + s.env.StateDir} {
		if !strings.Contains(armCall, want) {
			t.Errorf("timer call %q misses %q", armCall, want)
		}
	}
	// Nothing is saved for the next boot before the check.
	if s.exists(fwConfFile) || s.exists(filepath.Join(unitDir, fwUnit)) {
		t.Fatal("persisted before confirmation")
	}
	if st := s.env.fwStatus(ctx); st["pending"] != true {
		t.Error("status should show the pending check")
	}
	// A second change waits for the first.
	if _, err := h["firewall.apply"](ctx, fwOp(`{"enabled":false,"rules":[]}`)); err == nil {
		t.Error("second change accepted while one is pending")
	}
	// Wrong token or operation is refused and keeps the undo armed.
	if _, err := s.env.FirewallConfirm(ctx, "op_fw1", strings.Repeat("0", 64)); err == nil {
		t.Error("wrong token accepted")
	}
	if _, err := s.env.FirewallConfirm(ctx, "op_other", token); err == nil {
		t.Error("wrong operation accepted")
	}
	if !s.exists(strings.TrimPrefix(s.env.fwPlanFile(), s.root)) {
		t.Fatal("plan gone after a refused confirmation")
	}
	if _, err := s.env.FirewallConfirm(ctx, "op_fw1", token); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.calls, "systemctl stop servernest-firewall-undo.timer") || !slices.Contains(s.calls, "systemctl enable "+fwUnit) {
		t.Errorf("calls:\n%s", strings.Join(s.calls, "\n"))
	}
	conf := s.read(t, fwConfFile)
	if !strings.Contains(conf, "tcp dport 80 accept comment \"Web\"") || !strings.Contains(conf, "tcp dport { 22 }") {
		t.Errorf("saved rules:\n%s", conf)
	}
	if unit := s.read(t, filepath.Join(unitDir, fwUnit)); strings.Contains(unit, "ExecStop") || !strings.Contains(unit, "ExecStart=/usr/sbin/nft -f /etc/servernest/firewall.nft") {
		t.Errorf("unit:\n%s", unit)
	}
	if saved := s.env.fwSaved(); !saved.Enabled || len(saved.Rules) != 1 {
		t.Errorf("state %+v", saved)
	}
	// Confirming twice, or the timer firing afterwards, changes nothing.
	if _, err := s.env.FirewallConfirm(ctx, "op_fw1", token); err == nil {
		t.Error("second confirmation accepted")
	}
	n := len(s.calls)
	if err := s.env.FirewallUndo(ctx, "late timer"); err != nil || len(s.calls) != n {
		t.Errorf("late undo acted: %v %v", err, s.calls[n:])
	}
}

func TestFirewallUndoWithoutConfirmation(t *testing.T) {
	s := newFwSys(t)
	ctx := context.Background()
	s.tables = "table inet servernest\ntable ip filter\n"
	s.current = "table inet servernest {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}"
	out, err := FirewallActions(s.env)["firewall.apply"](ctx, fwOp(`{"enabled":true,"rules":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	undo := s.read(t, strings.TrimPrefix(s.env.fwUndoFile(), s.root))
	if !strings.HasPrefix(strings.SplitN(undo, "\n", 2)[1], fwReset) || !strings.Contains(undo, s.current) {
		t.Errorf("undo file:\n%s", undo)
	}
	// The timer fires: the old rules come back, nothing is saved for boot, and a late confirmation fails.
	if err := s.env.FirewallUndo(ctx, "no contact"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.calls, "nft -f "+s.env.fwUndoFile()) {
		t.Error("old rules not loaded")
	}
	if s.exists(fwConfFile) {
		t.Error("unconfirmed rules saved for boot")
	}
	if _, err := s.env.FirewallConfirm(ctx, "op_fw1", out.(map[string]any)["confirm_token"].(string)); err == nil || !strings.Contains(err.Error(), "too late") {
		t.Errorf("late confirm: %v", err)
	}
	if st := s.env.fwStatus(ctx); st["pending"] != false || st["last_undo"] == nil {
		t.Errorf("status %v", st)
	}
	// A broken undo file still opens up rather than locking out.
	s2 := newFwSys(t)
	if _, err := FirewallActions(s2.env)["firewall.apply"](ctx, fwOp(`{"enabled":true,"rules":[]}`)); err != nil {
		t.Fatal(err)
	}
	s2.failOn["nft -f "+s2.env.fwUndoFile()] = true
	if err := s2.env.FirewallUndo(ctx, "x"); err == nil {
		t.Error("undo failure not reported")
	}
	if !slices.Contains(s2.calls, "nft delete table inet servernest") {
		t.Error("no fail-open after a failed undo")
	}
}

func TestFirewallFailuresChangeNothing(t *testing.T) {
	ctx := context.Background()
	// The undo timer can't be armed: no rules are loaded.
	s := newFwSys(t)
	s.failOn["systemd-run --unit=servernest-firewall-undo --description=ServerNest: undo the last firewall change unless it was confirmed --on-active=90 --timer-property=AccuracySec=1s --property=Type=oneshot /usr/bin/servernest-agent firewall-undo -state-dir "+s.env.StateDir] = true
	if _, err := FirewallActions(s.env)["firewall.apply"](ctx, fwOp(`{"enabled":true,"rules":[]}`)); err == nil {
		t.Fatal("apply without an undo timer")
	}
	if slices.Contains(s.calls, "nft -f "+s.env.fwNewFile()) {
		t.Error("rules loaded without an undo timer")
	}
	if p, _ := s.env.fwPlan(); p != nil {
		t.Error("plan left behind")
	}
	// nft rejects the rules in the check: nothing is armed or loaded.
	s2 := newFwSys(t)
	s2.failOn["nft -c -f "+s2.env.fwNewFile()] = true
	if _, err := FirewallActions(s2.env)["firewall.apply"](ctx, fwOp(`{"enabled":true,"rules":[]}`)); err == nil {
		t.Fatal("bad rules accepted")
	}
	if s2.index("systemd-run") >= 0 || slices.Contains(s2.calls, "nft -f "+s2.env.fwNewFile()) {
		t.Error("acted after a failed check")
	}
	// Loading fails: the undo runs at once.
	s3 := newFwSys(t)
	s3.failOn["nft -f "+s3.env.fwNewFile()] = true
	if _, err := FirewallActions(s3.env)["firewall.apply"](ctx, fwOp(`{"enabled":true,"rules":[]}`)); err == nil {
		t.Fatal("load failure not reported")
	}
	if !slices.Contains(s3.calls, "nft -f "+s3.env.fwUndoFile()) {
		t.Error("no immediate undo")
	}
	if p, _ := s3.env.fwPlan(); p != nil {
		t.Error("plan left behind")
	}
	// Unknown fields are refused.
	if _, err := FirewallActions(newFwSys(t).env)["firewall.apply"](ctx, fwOp(`{"enabled":true,"rules":[],"raw":"flush ruleset"}`)); err == nil {
		t.Error("unknown field accepted")
	}
}

func TestFirewallReplacesUfwOnlyWhenConfirmed(t *testing.T) {
	ctx := context.Background()
	s := newFwSys(t)
	s.ufw = true
	_ = os.WriteFile(filepath.Join(s.root, ufwBin), nil, 0o755)
	h := FirewallActions(s.env)
	if _, err := h["firewall.apply"](ctx, fwOp(`{"enabled":true,"rules":[]}`)); err == nil || !strings.Contains(err.Error(), "ufw is turned on") {
		t.Fatalf("no warning: %v", err)
	}
	if s.index("ufw disable") >= 0 || s.index("systemd-run") >= 0 {
		t.Fatal("acted without confirmation")
	}
	if _, err := h["firewall.apply"](ctx, fwOp(`{"enabled":true,"rules":[],"replace_other":true}`)); err != nil {
		t.Fatal(err)
	}
	if s.index("ufw disable") < s.index("systemd-run") {
		t.Error("ufw turned off before the undo was armed")
	}
	if err := s.env.FirewallUndo(ctx, "x"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.calls, "ufw --force enable") {
		t.Error("undo did not turn ufw back on")
	}
}

func TestFirewallInstallsNftOnlyWhenTurningOn(t *testing.T) {
	ctx := context.Background()
	s := newFwSys(t)
	_ = os.Remove(filepath.Join(s.root, nftBin))
	if _, err := FirewallActions(s.env)["firewall.apply"](ctx, fwOp(`{"enabled":false,"rules":[]}`)); err != nil {
		t.Fatal(err)
	}
	if s.index("apt-get") >= 0 {
		t.Error("installed nftables to turn the firewall off")
	}
	inner := s.env.Run
	s.env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "apt-get" && args[0] == "install" {
			_ = os.WriteFile(filepath.Join(s.root, nftBin), nil, 0o755)
		}
		return inner(ctx, name, args...)
	}
	if _, err := FirewallActions(s.env)["firewall.apply"](ctx, fwOp(`{"enabled":true,"rules":[]}`)); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.calls, "apt-get install -y --no-install-recommends nftables") {
		t.Error("nftables not installed")
	}
}

func TestFirewallStatus(t *testing.T) {
	s := newFwSys(t)
	s.tables = "table inet servernest\ntable ip filter\ntable ip nat\n"
	st := FirewallActions(s.env)
	out, err := st["firewall.status"](context.Background(), &ops.Operation{ID: "op_s", Type: "firewall.status", Payload: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	o := m["others"].(fwOthers)
	if m["active"] != true || m["web_server"] != "nginx" || !slices.Equal(o.Tables, []string{"ip filter", "ip nat"}) || !slices.Equal(m["ssh_ports"].([]int), []int{22}) {
		t.Errorf("status %v", m)
	}
	if l := m["listening"].([]fwListen); len(l) != 2 || l[0].Port != 22 || l[1].Port != 80 {
		t.Errorf("listening %v", l)
	}
}

// The helper's socket accepts a confirmation only with the right token, and never runs anything else for it.
func TestHelperConfirmOverSocket(t *testing.T) {
	s := newFwSys(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out, err := FirewallActions(s.env)["firewall.apply"](ctx, fwOp(`{"enabled":true,"rules":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	token := out.(map[string]any)["confirm_token"].(string)
	dir := t.TempDir()
	srv := &Server{Socket: filepath.Join(dir, "h.sock"), AgentUID: os.Getuid(), AgentGID: os.Getgid(),
		Verifier: &ops.Verifier{Now: time.Now, Known: func(string) bool { return false }}, Handlers: map[string]ops.Handler{},
		Confirm: s.env.FirewallConfirm, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), listening: make(chan struct{})}
	go func() { _ = srv.Serve(ctx) }()
	<-srv.listening
	if err := ConfirmCall(ctx, srv.Socket, "op_fw1", strings.Repeat("a", 64)); err == nil {
		t.Error("wrong token accepted")
	}
	if err := ConfirmCall(ctx, srv.Socket, "op_fw1", "short"); err == nil {
		t.Error("malformed token accepted")
	}
	if err := ConfirmCall(ctx, srv.Socket, "op_fw1", token); err != nil {
		t.Fatal(err)
	}
	if !s.exists(fwConfFile) {
		t.Error("not saved after confirmation")
	}
}

// nft talks to the kernel over netlink: without this every real change fails its check.
func TestHelperUnitAllowsNetlink(t *testing.T) {
	b, err := os.ReadFile("../../packaging/servernest-helper.service")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "AF_NETLINK") {
		t.Error("the helper unit must allow AF_NETLINK")
	}
}

// A Wazuh server behind ServerNest's firewall opens 1514 and 1515 for agents, without the
// confirm step (it only adds an accept rule), and closes them again once Wazuh is gone (servernest.io#203).
func TestFirewallRefreshOpensWazuhPorts(t *testing.T) {
	s := newFwSys(t)
	e := s.env
	// Firewall off: nothing happens.
	if err := e.fwRefresh(context.Background()); err != nil || s.index("nft -f") >= 0 {
		t.Fatalf("firewall off: %v %v", err, s.calls)
	}
	cfg, _ := fwValidate(fwConfig{Enabled: true, Rules: []fwRule{{From: 80, Protocol: "tcp", Label: "Web"}}})
	if err := e.fwSaveState(cfg); err != nil {
		t.Fatal(err)
	}
	s.tables = "table inet servernest\n"
	_ = os.MkdirAll(filepath.Dir(e.path(wazuhAnalysisd)), 0o755)
	_ = os.WriteFile(e.path(wazuhAnalysisd), nil, 0o755)
	if err := e.fwRefresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile(e.path(fwConfFile))
	if err != nil || !strings.Contains(string(conf), "tcp dport { 1514, 1515 } accept") ||
		!strings.Contains(string(conf), "tcp dport 80 accept") || !strings.Contains(string(conf), "tcp dport { 22 } accept") {
		t.Fatalf("rules after install: %v\n%s", err, conf)
	}
	if s.index("nft -c -f") < 0 || s.index("nft -c -f") > s.index("nft -f") || s.index("systemd-run") >= 0 {
		t.Fatalf("checked first, loaded, no undo timer: %v", s.calls)
	}
	// Wazuh removed: the rule goes.
	_ = os.Remove(e.path(wazuhAnalysisd))
	if err := e.fwRefresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if conf, _ := os.ReadFile(e.path(fwConfFile)); strings.Contains(string(conf), "1514") || !strings.Contains(string(conf), "dport 80") {
		t.Fatalf("rules after removal:\n%s", conf)
	}
	// A change still being checked: refused, nothing loaded.
	s.calls = nil
	if err := e.fwWritePlan(fwPlan{Operation: "op", Deadline: "2099-01-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	if err := e.fwRefresh(context.Background()); err == nil || s.index("nft -f") >= 0 {
		t.Fatalf("pending change: %v %v", err, s.calls)
	}
}

// The status check of a Wazuh server set up before servernest.io#203 adds the missing rule once.
func TestWazuhStatusOpensMissingPorts(t *testing.T) {
	s := newFwSys(t)
	e := s.env
	cfg, _ := fwValidate(fwConfig{Enabled: true, Rules: []fwRule{}})
	_ = e.fwSaveState(cfg)
	s.tables = "table inet servernest\n"
	s.current = "table inet servernest {\n chain input {\n tcp dport { 22 } accept\n }\n}\n"
	_ = os.MkdirAll(filepath.Dir(e.path(wazuhAnalysisd)), 0o755)
	_ = os.WriteFile(e.path(wazuhAnalysisd), nil, 0o755)
	if err := e.wazuhServerPorts(context.Background()); err != nil {
		t.Fatal(err)
	}
	if conf, _ := os.ReadFile(e.path(fwConfFile)); !strings.Contains(string(conf), "1514, 1515") {
		t.Fatalf("missing rule not added:\n%s", conf)
	}
	s.calls = nil
	s.current = "table inet servernest {\n chain input {\n tcp dport { 1514, 1515 } accept\n }\n}\n"
	if err := e.wazuhServerPorts(context.Background()); err != nil || s.index("nft -f") >= 0 {
		t.Fatalf("already open: reload anyway: %v %v", err, s.calls)
	}
}

// A normal firewall change on a Wazuh server keeps the agents' ports.
func TestFirewallApplyKeepsWazuhPorts(t *testing.T) {
	s := newFwSys(t)
	e := s.env
	_ = os.MkdirAll(filepath.Dir(e.path(wazuhAnalysisd)), 0o755)
	_ = os.WriteFile(e.path(wazuhAnalysisd), nil, 0o755)
	if _, err := e.fwApply(context.Background(), fwOp(`{"enabled":true,"rules":[]}`)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(e.fwNewFile()); !strings.Contains(string(b), "1514, 1515") {
		t.Fatalf("new rules:\n%s", b)
	}
}
