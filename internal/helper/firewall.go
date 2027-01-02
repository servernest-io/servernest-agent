// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"servernest.io/agent/internal/ops"
)

// Firewall for the whole server.
//
// Backend: nftables, in a table of our own (inet servernest). nftables is the
// kernel's packet filter on Debian 13 and Ubuntu 24.04 (iptables there is a
// layer over it), so it needs no extra service, keeps IPv4 and IPv6 in one
// rule list, and lets us replace our rules in one atomic step without touching
// rules other tools made (Docker, fail2ban, the customer's own). ufw and
// firewalld are managers on top of the same filter; a packet dropped by any of
// them stays dropped, so ServerNest refuses to run next to them unless the
// owner confirms that ServerNest should turn them off (and undoes that too if
// the check fails).
//
// Never lock out:
//   - SSH ports (read from sshd itself) are always open, from anywhere.
//   - Replies to connections the server opened are always allowed, and
//     outgoing traffic is never filtered, so the agent can always reach the
//     gateway. Loopback, ICMP (ping, path MTU, IPv6 neighbour discovery) and
//     DHCP replies are always allowed too.
//   - Every change is undone automatically unless the agent confirms, within
//     fwConfirmSeconds, that it can still open a new connection to the
//     gateway. The undo runs from a root systemd timer, so it works even when
//     the agent and this helper can't do anything any more.
//   - The new rules are written to disk (and loaded at boot) only after that
//     confirmation. A restart during the check boots the old rules.

const (
	fwTable          = "inet servernest"
	fwUnit           = "servernest-firewall.service"
	fwUndoUnit       = "servernest-firewall-undo"
	fwConfFile       = "/etc/servernest/firewall.nft"
	fwConfirmSeconds = 90
	fwMaxRules       = 50
	fwMaxSources     = 20
	fwMaxLabel       = 60
	fwMaxLabelBytes  = 128
	nftBin           = "/usr/sbin/nft"
	ufwBin           = "/usr/sbin/ufw"
)

// FirewallUndoArg is the agent subcommand the undo timer runs.
const FirewallUndoArg = "firewall-undo"

type fwRule struct {
	From     int      `json:"from"`
	To       int      `json:"to"`
	Protocol string   `json:"protocol"`
	Sources  []string `json:"sources"`
	Label    string   `json:"label"`
}

type fwConfig struct {
	Enabled bool     `json:"enabled"`
	Rules   []fwRule `json:"rules"`
}

// fwPlan is what the undo needs; it exists only while a change waits for its check.
type fwPlan struct {
	Operation         string   `json:"operation"`
	TokenHash         string   `json:"token_hash"`
	Config            fwConfig `json:"config"`
	ReenableUFW       bool     `json:"reenable_ufw"`
	ReenableFirewalld bool     `json:"reenable_firewalld"`
	Deadline          string   `json:"deadline"`
}

func (e *AppEnv) fwDir() string               { return filepath.Join(e.StateDir, "firewall") }
func (e *AppEnv) fwStateFile() string         { return filepath.Join(e.fwDir(), "state.json") }
func (e *AppEnv) fwPlanFile() string          { return filepath.Join(e.fwDir(), "pending.json") }
func (e *AppEnv) fwNewFile() string           { return filepath.Join(e.fwDir(), "new.nft") }
func (e *AppEnv) fwUndoFile() string          { return filepath.Join(e.fwDir(), "undo.nft") }
func (e *AppEnv) fwReplacedUFW() string       { return filepath.Join(e.fwDir(), "replaced-ufw") }
func (e *AppEnv) fwReplacedFirewalld() string { return filepath.Join(e.fwDir(), "replaced-firewalld") }
func (e *AppEnv) fwLastUndo() string          { return filepath.Join(e.fwDir(), "last-undo.json") }

// FirewallActions returns the firewall handlers.
func FirewallActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"firewall.status": func(ctx context.Context, op *ops.Operation) (any, error) {
			if err := emptyPayload(op); err != nil {
				return nil, err
			}
			return e.fwStatus(ctx), nil
		},
		"firewall.apply": e.fwApply,
	}
}

// --- validation -----------------------------------------------------------

// fwSource parses one address or network. Hostnames, zones and IPv4-in-IPv6 forms are refused.
func fwSource(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	bad := fmt.Errorf("%q is not an IP address or network (like 203.0.113.5 or 203.0.113.0/24)", truncate(s, 60))
	if s == "" || len(s) > 50 {
		return netip.Prefix{}, bad
	}
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return netip.Prefix{}, bad
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, bad
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Zone() != "" || p.Addr().Is4In6() {
		return netip.Prefix{}, bad
	}
	return p.Masked(), nil
}

func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// fwLabelOK allows letters, digits, spaces and a little punctuation. No quotes, backslashes or control characters,
// because the label becomes an nftables comment.
func fwLabelOK(s string) bool {
	// nft refuses comments over 128 bytes, which 60 letters outside ASCII can reach.
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > fwMaxLabel || len(s) > fwMaxLabelBytes {
		return false
	}
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ' || strings.ContainsRune(".,:_-()/+#&@!?", r) {
			continue
		}
		return false
	}
	return true
}

// fwValidate checks and normalises the rules. The result is the only thing the ruleset is built from.
func fwValidate(c fwConfig) (fwConfig, error) {
	if len(c.Rules) > fwMaxRules {
		return c, fmt.Errorf("at most %d rules", fwMaxRules)
	}
	out := fwConfig{Enabled: c.Enabled, Rules: []fwRule{}}
	for i, r := range c.Rules {
		n := i + 1
		if r.To == 0 {
			r.To = r.From
		}
		if r.From < 1 || r.From > 65535 || r.To < r.From || r.To > 65535 {
			return c, fmt.Errorf("rule %d: ports must be between 1 and 65535", n)
		}
		if r.Protocol != "tcp" && r.Protocol != "udp" {
			return c, fmt.Errorf("rule %d: choose TCP or UDP", n)
		}
		if len(r.Sources) > fwMaxSources {
			return c, fmt.Errorf("rule %d: at most %d addresses", n, fwMaxSources)
		}
		r.Label = strings.TrimSpace(r.Label)
		if !fwLabelOK(r.Label) {
			return c, fmt.Errorf("rule %d: the name may have up to %d letters, digits, spaces and simple punctuation", n, fwMaxLabel)
		}
		var srcs []string
		for _, s := range r.Sources {
			p, err := fwSource(s)
			if err != nil {
				return c, fmt.Errorf("rule %d: %v", n, err)
			}
			if !slices.Contains(srcs, p.String()) {
				srcs = append(srcs, p.String())
			}
		}
		r.Sources = srcs
		if r.Sources == nil {
			r.Sources = []string{}
		}
		out.Rules = append(out.Rules, r)
	}
	return out, nil
}

// --- ruleset --------------------------------------------------------------

// fwReset creates our table if it is missing and then deletes it, so the following definition replaces it in one step.
const fwReset = "table " + fwTable + " {}\ndelete table " + fwTable + "\n"

func fwPorts(from, to int) string {
	if from == to {
		return strconv.Itoa(from)
	}
	return strconv.Itoa(from) + "-" + strconv.Itoa(to)
}

// fwServices are ports that ServerNest features on this server need open, on top of the owner's rules.
type fwServices struct {
	Wazuh          bool // a Wazuh server: agents connect on 1514 (reports) and 1515 (joining)
	WazuhDashboard bool // its dashboard is open to listed addresses (servernest.io#266)
}

// fwServices: who may actually connect to the Wazuh ports is decided by the Wazuh guard table
// (wazuh_access.go); this firewall only lets the ports through.
func (e *AppEnv) fwServices() fwServices {
	if !e.wazuhIsServer() {
		return fwServices{}
	}
	a, _ := e.wazuhAccessSaved()
	return fwServices{Wazuh: true, WazuhDashboard: len(a.Dashboard) > 0}
}

// fwRuleset builds the nftables script from validated data only.
func fwRuleset(c fwConfig, sshPorts []int) string { return fwRulesetWith(c, sshPorts, fwServices{}) }

// fwRulesetWith is fwRuleset plus the ports of ServerNest features on this server.
func fwRulesetWith(c fwConfig, sshPorts []int, svc fwServices) string {
	var b strings.Builder
	b.WriteString("# Managed by ServerNest. Changes here are overwritten.\n")
	b.WriteString(fwReset)
	if !c.Enabled {
		return b.String()
	}
	ssh := make([]string, 0, len(sshPorts))
	for _, p := range sshPorts {
		ssh = append(ssh, strconv.Itoa(p))
	}
	b.WriteString("table " + fwTable + " {\n")
	b.WriteString("\tchain input {\n")
	b.WriteString("\t\ttype filter hook input priority filter; policy drop;\n")
	// No output or forward chain: outgoing traffic (the agent's connection to ServerNest) and containers are never filtered here.
	b.WriteString("\t\tct state established,related accept comment \"replies to connections this server opened\"\n")
	b.WriteString("\t\tct state invalid drop\n")
	b.WriteString("\t\tiif \"lo\" accept\n")
	b.WriteString("\t\tmeta l4proto icmp accept\n")
	b.WriteString("\t\tmeta l4proto ipv6-icmp accept\n")
	b.WriteString("\t\tudp sport 67 udp dport 68 accept comment \"DHCP\"\n")
	b.WriteString("\t\tudp sport 547 udp dport 546 accept comment \"DHCPv6\"\n")
	b.WriteString("\t\ttcp dport { " + strings.Join(ssh, ", ") + " } accept comment \"SSH (always open)\"\n")
	if svc.Wazuh {
		b.WriteString("\t\ttcp dport { 1514, 1515 } accept comment \"Wazuh agents (this is a Wazuh server)\"\n")
	}
	if svc.WazuhDashboard {
		b.WriteString("\t\ttcp dport " + strconv.Itoa(wazuhDashPort) + " accept comment \"Wazuh dashboard (listed addresses only)\"\n")
	}
	for _, r := range c.Rules {
		head := "\t\t" + r.Protocol + " dport " + fwPorts(r.From, r.To)
		tail := " accept"
		if r.Label != "" {
			tail += " comment \"" + r.Label + "\""
		}
		tail += "\n"
		if len(r.Sources) == 0 {
			b.WriteString(head + tail)
			continue
		}
		var v4, v6 []string
		for _, s := range r.Sources {
			if netip.MustParsePrefix(s).Addr().Is4() {
				v4 = append(v4, s)
			} else {
				v6 = append(v6, s)
			}
		}
		if len(v4) > 0 {
			b.WriteString(head + " ip saddr { " + strings.Join(v4, ", ") + " }" + tail)
		}
		if len(v6) > 0 {
			b.WriteString(head + " ip6 saddr { " + strings.Join(v6, ", ") + " }" + tail)
		}
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// --- what is on the server ------------------------------------------------

var sshPortLine = regexp.MustCompile(`(?im)^\s*port\s+(\d{1,5})\s*$`)

// fwSSHPorts returns every port SSH may listen on: sshd's own view, its config files, and running sshd sockets.
// More is safer than fewer here: a missed port would lock people out.
func (e *AppEnv) fwSSHPorts(ctx context.Context, listening []fwListen) []int {
	var ports []int
	add := func(s string) {
		if n, err := strconv.Atoi(s); err == nil && n > 0 && n < 65536 && !slices.Contains(ports, n) {
			ports = append(ports, n)
		}
	}
	if out, err := e.runLarge(ctx, "sshd", "-T"); err == nil {
		for _, m := range sshPortLine.FindAllStringSubmatch(out, -1) {
			add(m[1])
		}
	}
	files := []string{e.path("/etc/ssh/sshd_config")}
	if more, _ := filepath.Glob(e.path("/etc/ssh/sshd_config.d/*.conf")); more != nil {
		files = append(files, more...)
	}
	for _, f := range files {
		if b, err := os.ReadFile(f); err == nil && len(b) < 1<<20 {
			for _, m := range sshPortLine.FindAllStringSubmatch(string(b), -1) {
				add(m[1])
			}
		}
	}
	for _, l := range listening {
		if l.Protocol == "tcp" && (l.Process == "sshd" || l.Process == "sshd-session") {
			add(strconv.Itoa(l.Port))
		}
	}
	if len(ports) == 0 {
		ports = []int{22}
	}
	slices.Sort(ports)
	return ports
}

type fwListen struct {
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Process  string `json:"process,omitempty"`
}

var (
	ssProcRe = regexp.MustCompile(`users:\(\("([A-Za-z0-9._:+-]{1,32})"`)
	tableRe  = regexp.MustCompile(`^table (ip|ip6|inet|arp|bridge|netdev) ([A-Za-z0-9_.-]{1,64})$`)
)

// fwParseListening reads `ss -Hlntup`: ports reachable from outside (not loopback only).
func fwParseListening(out string) []fwListen {
	var res []fwListen
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || (f[0] != "tcp" && f[0] != "udp") {
			continue
		}
		local := f[4]
		i := strings.LastIndex(local, ":")
		if i < 0 {
			continue
		}
		host, portS := local[:i], local[i+1:]
		port, err := strconv.Atoi(portS)
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		if strings.HasSuffix(host, "%lo") {
			continue
		}
		if j := strings.Index(host, "%"); j >= 0 {
			host = host[:j]
		}
		host = strings.Trim(host, "[]")
		if a, err := netip.ParseAddr(host); err == nil && a.IsLoopback() {
			continue
		}
		if f[0] == "udp" && (port == 68 || port == 546) { // DHCP replies are always allowed
			continue
		}
		key := f[0] + "/" + portS
		if seen[key] {
			continue
		}
		seen[key] = true
		l := fwListen{Protocol: f[0], Port: port}
		if m := ssProcRe.FindStringSubmatch(line); m != nil {
			l.Process = m[1]
		}
		res = append(res, l)
		if len(res) >= 100 {
			break
		}
	}
	slices.SortFunc(res, func(a, b fwListen) int {
		if a.Port != b.Port {
			return a.Port - b.Port
		}
		return strings.Compare(a.Protocol, b.Protocol)
	})
	return res
}

type fwOthers struct {
	UFW            bool     `json:"ufw"`
	Firewalld      bool     `json:"firewalld"`
	Tables         []string `json:"tables"`
	IptablesLegacy int      `json:"iptables_legacy_rules"`
}

func (e *AppEnv) fwHasNft() bool { _, err := os.Stat(e.path(nftBin)); return err == nil }

func (e *AppEnv) fwDetect(ctx context.Context) (others fwOthers, ours bool) {
	others.Tables = []string{}
	if _, err := os.Stat(e.path(ufwBin)); err == nil {
		out, _ := e.Run(ctx, "ufw", "status")
		others.UFW = strings.Contains(out, "Status: active")
	}
	if out, _ := e.Run(ctx, "systemctl", "is-active", "firewalld"); strings.TrimSpace(out) == "active" {
		others.Firewalld = true
	}
	if e.fwHasNft() {
		out, _ := e.Run(ctx, "nft", "list", "tables")
		for _, l := range strings.Split(out, "\n") {
			m := tableRe.FindStringSubmatch(strings.TrimSpace(l))
			if m == nil {
				continue
			}
			if m[1]+" "+m[2] == fwTable {
				ours = true
			} else if len(others.Tables) < 20 {
				others.Tables = append(others.Tables, m[1]+" "+m[2])
			}
		}
	}
	if _, err := os.Stat(e.path("/usr/sbin/iptables-legacy-save")); err == nil {
		out, _ := e.runLarge(ctx, "iptables-legacy-save")
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "-A ") {
				others.IptablesLegacy++
			}
		}
	}
	return others, ours
}

func (e *AppEnv) fwSaved() fwConfig {
	c := fwConfig{Rules: []fwRule{}}
	if b, err := os.ReadFile(e.fwStateFile()); err == nil {
		var s fwConfig
		if json.Unmarshal(b, &s) == nil {
			if v, err := fwValidate(s); err == nil {
				c = v
			}
		}
	}
	return c
}

func (e *AppEnv) fwPlan() (*fwPlan, error) {
	b, err := os.ReadFile(e.fwPlanFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p fwPlan
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (e *AppEnv) fwWebServer() string {
	_, ng := os.Stat(e.path(nginxBin))
	_, ap := os.Stat(e.path(apacheBin))
	switch {
	case ng == nil && ap == nil:
		return "nginx-apache"
	case ng == nil:
		return "nginx"
	case ap == nil:
		return "apache"
	}
	return ""
}

func (e *AppEnv) fwStatus(ctx context.Context) map[string]any {
	out, _ := e.runLarge(ctx, "ss", "-Hlntup")
	listening := fwParseListening(out)
	others, ours := e.fwDetect(ctx)
	saved := e.fwSaved()
	res := map[string]any{
		"installed":  e.fwHasNft(),
		"enabled":    saved.Enabled,
		"active":     ours,
		"rules":      saved.Rules,
		"ssh_ports":  e.fwSSHPorts(ctx, listening),
		"web_server": e.fwWebServer(),
		"others":     others,
		"listening":  listening,
		"pending":    false,
		// Forge and Ploi edit ufw from their firewall tabs: the dashboard warns before ServerNest's
		// firewall replaces it (servernest.io#569).
		"panel": e.otherPanel(),
	}
	if p, err := e.fwPlan(); err == nil && p != nil {
		res["pending"] = true
	}
	if b, err := os.ReadFile(e.fwLastUndo()); err == nil {
		var u map[string]string
		if json.Unmarshal(b, &u) == nil {
			res["last_undo"] = map[string]string{"at": u["at"], "reason": u["reason"]}
		}
	}
	return res
}

// --- apply, confirm, undo ---------------------------------------------------

func (e *AppEnv) fwApply(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Enabled      bool     `json:"enabled"`
		Rules        []fwRule `json:"rules"`
		ReplaceOther bool     `json:"replace_other"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	cfg, err := fwValidate(fwConfig{Enabled: p.Enabled, Rules: p.Rules})
	if err != nil {
		return nil, err
	}
	unlock, err := e.fwLock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	if pl, err := e.fwPlan(); err != nil || pl != nil {
		return nil, errors.New("the last firewall change is still being checked. Try again in two minutes")
	}
	if !e.fwHasNft() {
		if !cfg.Enabled {
			if err := e.fwSaveState(cfg); err != nil {
				return nil, err
			}
			return map[string]any{"changed": false, "status": e.fwStatus(ctx)}, nil
		}
		if err := aptInstall(ctx, e.Run, "nftables"); err != nil {
			return nil, err
		}
		if !e.fwHasNft() {
			return nil, errors.New("nftables could not be installed")
		}
		// The package's own service loads /etc/nftables.conf, which starts by clearing every rule. Leave it as it was (off).
	}
	others, ours := e.fwDetect(ctx)
	replaceUFW := cfg.Enabled && others.UFW
	replaceFirewalld := cfg.Enabled && others.Firewalld
	if (replaceUFW || replaceFirewalld) && !p.ReplaceOther {
		name := "ufw"
		if replaceFirewalld {
			name = "firewalld"
		}
		return nil, fmt.Errorf("%s is turned on. Two firewalls at once block traffic in ways that are hard to follow. Confirm that ServerNest should turn %s off and take over", name, name)
	}
	listenOut, _ := e.runLarge(ctx, "ss", "-Hlntup")
	sshPorts := e.fwSSHPorts(ctx, fwParseListening(listenOut))

	// The undo puts back exactly what is loaded now.
	undo := "# ServerNest: the firewall rules before the last change.\n" + fwReset
	if ours {
		cur, err := e.runLarge(ctx, "nft", "list", "table", "inet", "servernest")
		if err != nil {
			return nil, fmt.Errorf("could not read the current firewall rules: %s", lastLine(cur, err))
		}
		undo += cur + "\n"
	}
	newRules := fwRulesetWith(cfg, sshPorts, e.fwServices())
	if err := os.MkdirAll(e.fwDir(), 0o700); err != nil {
		return nil, err
	}
	for f, body := range map[string]string{e.fwNewFile(): newRules, e.fwUndoFile(): undo} {
		if err := writeAtomic(f, body, 0o600); err != nil {
			return nil, err
		}
		if out, err := e.Run(ctx, "nft", "-c", "-f", f); err != nil {
			return nil, fmt.Errorf("the firewall rules did not pass the check, nothing was changed: %s", lastLine(out, err))
		}
	}

	token, hash, err := fwToken()
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(fwConfirmSeconds * time.Second).UTC()
	plan := fwPlan{Operation: op.ID, TokenHash: hash, Config: cfg, ReenableUFW: replaceUFW, ReenableFirewalld: replaceFirewalld,
		Deadline: deadline.Format(time.RFC3339)}
	if err := e.fwWritePlan(plan); err != nil {
		return nil, err
	}
	// Arm the undo before changing anything. If it can't be armed, nothing changes.
	_, _ = e.Run(ctx, "systemctl", "stop", fwUndoUnit+".timer")
	_, _ = e.Run(ctx, "systemctl", "reset-failed", fwUndoUnit+".service", fwUndoUnit+".timer")
	if out, err := e.Run(ctx, "systemd-run", "--unit="+fwUndoUnit, "--description=ServerNest: undo the last firewall change unless it was confirmed",
		"--on-active="+strconv.Itoa(fwConfirmSeconds), "--timer-property=AccuracySec=1s", "--property=Type=oneshot",
		e.self(), FirewallUndoArg, "-state-dir", e.StateDir); err != nil {
		_ = os.Remove(e.fwPlanFile())
		return nil, fmt.Errorf("could not set up the automatic undo, so nothing was changed: %s", lastLine(out, err))
	}
	fail := func(what string, out string, err error) (any, error) {
		_ = e.fwUndoLocked(context.WithoutCancel(ctx), "the change could not be applied")
		return nil, fmt.Errorf("%s, so the previous firewall was put back: %s", what, lastLine(out, err))
	}
	if replaceUFW {
		if out, err := e.Run(ctx, "ufw", "disable"); err != nil {
			return fail("ufw could not be turned off", out, err)
		}
	}
	if replaceFirewalld {
		// Some fail2ban packages stop along with firewalld. Keep it running.
		f2b, _ := e.Run(ctx, "systemctl", "is-active", "fail2ban")
		if out, err := e.Run(ctx, "systemctl", "disable", "--now", "firewalld"); err != nil {
			return fail("firewalld could not be turned off", out, err)
		}
		if strings.TrimSpace(f2b) == "active" {
			if out, err := e.Run(ctx, "systemctl", "start", "fail2ban"); err != nil {
				return fail("fail2ban could not be started again", out, err)
			}
		}
	}
	if out, err := e.Run(ctx, "nft", "-f", e.fwNewFile()); err != nil {
		return fail("the new rules could not be loaded", out, err)
	}
	return map[string]any{"changed": true, "enabled": cfg.Enabled, "rules": cfg.Rules, "ssh_ports": sshPorts,
		"replaced_ufw": replaceUFW, "replaced_firewalld": replaceFirewalld,
		"confirm_token": token, "confirm_by": plan.Deadline}, nil
}

// fwRefresh reloads ServerNest's firewall with the saved rules after a feature that needs its own
// ports (a Wazuh server) was added or removed. Only those feature rules change: SSH stays open and
// the owner's rules stay as they are, so this can't lock anyone out and skips the confirm-or-undo
// step. Does nothing when ServerNest's firewall is off.
func (e *AppEnv) fwRefresh(ctx context.Context) error {
	if !e.fwHasNft() {
		return nil
	}
	unlock, err := e.fwLock()
	if err != nil {
		return err
	}
	defer unlock()
	if pl, err := e.fwPlan(); err != nil || pl != nil {
		return errors.New("a firewall change is still being checked. Save the firewall again in two minutes")
	}
	cfg := e.fwSaved()
	if !cfg.Enabled {
		return nil
	}
	if _, ours := e.fwDetect(ctx); !ours {
		return nil
	}
	listenOut, _ := e.runLarge(ctx, "ss", "-Hlntup")
	rules := fwRulesetWith(cfg, e.fwSSHPorts(ctx, fwParseListening(listenOut)), e.fwServices())
	if err := os.MkdirAll(e.fwDir(), 0o700); err != nil {
		return err
	}
	f := filepath.Join(e.fwDir(), "refresh.nft")
	if err := writeAtomic(f, rules, 0o600); err != nil {
		return err
	}
	if out, err := e.Run(ctx, "nft", "-c", "-f", f); err != nil {
		return fmt.Errorf("the firewall rules did not pass the check, nothing was changed: %s", lastLine(out, err))
	}
	if out, err := e.Run(ctx, "nft", "-f", f); err != nil {
		return fmt.Errorf("the firewall rules could not be loaded: %s", lastLine(out, err))
	}
	// Loaded at boot by servernest-firewall.service.
	return writeAtomic(e.path(fwConfFile), rules, 0o600)
}

// FirewallConfirm keeps a change: called by the agent after it reached the gateway on a new connection.
func (e *AppEnv) FirewallConfirm(ctx context.Context, opID, token string) (any, error) {
	unlock, err := e.fwLock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	p, err := e.fwPlan()
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errors.New("too late: the change was already undone")
	}
	sum := sha256.Sum256([]byte(token))
	if p.Operation != opID || subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(p.TokenHash)) != 1 {
		return nil, errors.New("this confirmation does not match the pending change")
	}
	if out, err := e.Run(ctx, "systemctl", "stop", fwUndoUnit+".timer"); err != nil {
		return nil, fmt.Errorf("could not stop the automatic undo: %s", lastLine(out, err))
	}
	if p.ReenableFirewalld {
		_ = writeAtomic(e.fwReplacedFirewalld(), "1\n", 0o600)
	}
	if p.ReenableUFW {
		_ = writeAtomic(e.fwReplacedUFW(), "1\n", 0o600)
	}
	if err := e.fwPersist(ctx, p.Config); err != nil {
		// The live rules work; only the copy for the next boot failed. Keep the change, report it.
		_ = os.Remove(e.fwPlanFile())
		return nil, fmt.Errorf("the firewall works, but could not be saved for the next restart: %v", err)
	}
	_ = os.Remove(e.fwPlanFile())
	_ = os.Remove(e.fwLastUndo())
	return map[string]any{"confirmed": true}, nil
}

// fwPersist makes the confirmed rules survive a restart.
func (e *AppEnv) fwPersist(ctx context.Context, c fwConfig) error {
	if c.Enabled {
		b, err := os.ReadFile(e.fwNewFile())
		if err != nil {
			return err
		}
		if err := writeAtomic(e.path(fwConfFile), string(b), 0o600); err != nil {
			return err
		}
		if err := writeAtomic(e.path(filepath.Join(unitDir, fwUnit)), fwUnitFile, 0o644); err != nil {
			return err
		}
		if out, err := e.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return errors.New(lastLine(out, err))
		}
		if out, err := e.Run(ctx, "systemctl", "enable", fwUnit); err != nil {
			return errors.New(lastLine(out, err))
		}
	} else {
		if _, err := os.Stat(e.path(filepath.Join(unitDir, fwUnit))); err == nil {
			if out, err := e.Run(ctx, "systemctl", "disable", fwUnit); err != nil {
				return errors.New(lastLine(out, err))
			}
		}
		if err := os.Remove(e.path(fwConfFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		// ServerNest's firewall replaced firewalld earlier: don't leave the server with none.
		if _, err := os.Stat(e.fwReplacedFirewalld()); err == nil {
			if out, err := e.Run(ctx, "systemctl", "enable", "--now", "firewalld"); err != nil {
				return fmt.Errorf("firewalld could not be turned back on: %s", lastLine(out, err))
			}
			_ = os.Remove(e.fwReplacedFirewalld())
		}
		if _, err := os.Stat(e.fwReplacedUFW()); err == nil {
			if out, err := e.Run(ctx, "ufw", "--force", "enable"); err != nil {
				return fmt.Errorf("ufw could not be turned back on: %s", lastLine(out, err))
			}
			_ = os.Remove(e.fwReplacedUFW())
		}
	}
	return e.fwSaveState(c)
}

// No ExecStop: stopping the unit must never open the firewall by surprise.
const fwUnitFile = `# Managed by ServerNest. Changes here are overwritten.
[Unit]
Description=ServerNest firewall rules
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target shutdown.target
After=nftables.service
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/servernest/firewall.nft

[Install]
WantedBy=multi-user.target
`

func (e *AppEnv) fwSaveState(c fwConfig) error {
	if err := os.MkdirAll(e.fwDir(), 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(c)
	return writeAtomic(e.fwStateFile(), string(b), 0o600)
}

func (e *AppEnv) fwWritePlan(p fwPlan) error {
	b, _ := json.Marshal(p)
	return writeAtomic(e.fwPlanFile(), string(b), 0o600)
}

func fwToken() (token, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	token = hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(sum[:]), nil
}

func (e *AppEnv) self() string {
	if e.Self != "" {
		return e.Self
	}
	if p, err := os.Executable(); err == nil {
		return p
	}
	return "/usr/bin/servernest-agent"
}

// fwLock serialises apply, confirm and undo, which may run in different processes (the undo runs from a timer).
func (e *AppEnv) fwLock() (func(), error) {
	if err := os.MkdirAll(e.fwDir(), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(e.fwDir(), "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

// FirewallUndo puts the previous rules back if a change is still unconfirmed. Safe to call any time:
// with nothing pending it does nothing. The timer runs it; the helper runs it at start-up, because a
// pending change that outlived the helper (or a restart) was never confirmed.
func (e *AppEnv) FirewallUndo(ctx context.Context, reason string) error {
	unlock, err := e.fwLock()
	if err != nil {
		return err
	}
	defer unlock()
	return e.fwUndoLocked(ctx, reason)
}

func (e *AppEnv) fwUndoLocked(ctx context.Context, reason string) error {
	p, err := e.fwPlan()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		// Unreadable plan: still restore the old rules, it is the safe side.
		p = &fwPlan{}
	}
	if p == nil {
		return nil
	}
	var errs []string
	// Harmless when the timer itself runs this; needed when the helper undoes early.
	_, _ = e.Run(ctx, "systemctl", "stop", fwUndoUnit+".timer")
	if out, err := e.Run(ctx, "nft", "-f", e.fwUndoFile()); err != nil {
		errs = append(errs, "old rules: "+lastLine(out, err))
		// Last resort: open up rather than lock everyone out.
		_, _ = e.Run(ctx, "nft", "delete", "table", "inet", "servernest")
	}
	if p.ReenableUFW {
		if out, err := e.Run(ctx, "ufw", "--force", "enable"); err != nil {
			errs = append(errs, "ufw: "+lastLine(out, err))
		}
	}
	if p.ReenableFirewalld {
		if out, err := e.Run(ctx, "systemctl", "enable", "--now", "firewalld"); err != nil {
			errs = append(errs, "firewalld: "+lastLine(out, err))
		}
	}
	b, _ := json.Marshal(map[string]string{"at": time.Now().UTC().Format(time.RFC3339), "reason": reason, "operation": p.Operation})
	_ = writeAtomic(e.fwLastUndo(), string(b), 0o600)
	if err := os.Remove(e.fwPlanFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}
