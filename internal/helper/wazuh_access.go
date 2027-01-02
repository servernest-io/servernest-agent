// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"servernest.io/agent/internal/ops"
)

// Who may reach a Wazuh server (servernest.io#266). Machines connect to it on 1514 (events) and
// 1515 (joining); that is the one exception to "no open ports", so by default only the addresses
// the customer lists get through. "Open to all" is a separate, explicit choice. The Wazuh
// dashboard listens on 127.0.0.1 (reach it through an SSH tunnel) unless the customer lists
// addresses for it too.
//
// A small nftables table of our own enforces the lists. It only ever drops traffic to these
// ports, never anything else, so it works the same with ServerNest's firewall on or off, next to
// firewalld, and can't lock anyone out of SSH.

const (
	wazuhAccessFile   = "/etc/servernest/wazuh-access.json"
	wazuhGuardFile    = "/etc/servernest/wazuh-guard.nft"
	wazuhGuardUnit    = "/etc/systemd/system/servernest-wazuh-guard.service"
	wazuhGuardTable   = "inet servernest_wazuh"
	wazuhDashPort     = 8443
	wazuhAccessMax    = 100
	wazuhGuardSvcName = "servernest-wazuh-guard.service"
)

// wazuhAccess is what the customer chose. Allow and Dashboard hold normalized prefixes.
type wazuhAccess struct {
	Allow     []string `json:"allow"`
	OpenAll   bool     `json:"open_all"`
	Dashboard []string `json:"dashboard_allow"`
	// Enrol lets machines join with the enrolment password on port 1515 (servernest.io#438). Servers in
	// ServerNest join without it (#434), so new Wazuh servers keep it closed. nil means "as before":
	// open, for files saved before this setting and for requests that don't mention it.
	Enrol *bool `json:"enrol_open,omitempty"`
}

// enrolOpen reports whether port 1515 is open to the listed addresses.
func (a wazuhAccess) enrolOpen() bool { return a.Enrol == nil || *a.Enrol }

// wazuhPrefixes checks a list of addresses or ranges and returns them in one form ("203.0.113.7/32").
// "Everywhere" (0.0.0.0/0, ::/0) is refused here: that is what OpenAll is for.
func wazuhPrefixes(list []string, what string) ([]string, error) {
	if len(list) > wazuhAccessMax {
		return nil, fmt.Errorf("list at most %d addresses or ranges for %s", wazuhAccessMax, what)
	}
	out := make([]string, 0, len(list))
	for _, s := range list {
		s = strings.TrimSpace(s)
		var p netip.Prefix
		var err error
		if strings.Contains(s, "/") {
			p, err = netip.ParsePrefix(s)
		} else {
			var a netip.Addr
			if a, err = netip.ParseAddr(s); err == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err != nil || len(s) > 49 || strings.Contains(s, "%") || !p.IsValid() {
			return nil, fmt.Errorf("%q is not an IP address or range (like 203.0.113.7 or 198.51.100.0/24)", clip(s, 60))
		}
		p = p.Masked()
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("%q: write IPv4 addresses the usual way, like 203.0.113.7", clip(s, 60))
		}
		if p.Bits() == 0 {
			return nil, errors.New("to let every address connect, choose \"Open to all\" instead of 0.0.0.0/0")
		}
		if !slices.Contains(out, p.String()) {
			out = append(out, p.String())
		}
	}
	return out, nil
}

func (a wazuhAccess) normalized() (wazuhAccess, error) {
	allow, err := wazuhPrefixes(a.Allow, "your machines")
	if err != nil {
		return wazuhAccess{}, err
	}
	dash, err := wazuhPrefixes(a.Dashboard, "the dashboard")
	if err != nil {
		return wazuhAccess{}, err
	}
	if a.OpenAll {
		allow = []string{} // the list doesn't matter then; keep it empty so nothing looks restricted
	}
	return wazuhAccess{Allow: allow, OpenAll: a.OpenAll, Dashboard: dash, Enrol: a.Enrol}, nil
}

// wazuhGuardRuleset builds the nftables script from checked prefixes only.
func wazuhGuardRuleset(a wazuhAccess) string {
	var b strings.Builder
	b.WriteString("# Managed by ServerNest: who may reach this Wazuh server. Changes here are overwritten.\n")
	b.WriteString("table " + wazuhGuardTable + " {}\ndelete table " + wazuhGuardTable + "\n")
	b.WriteString("table " + wazuhGuardTable + " {\n")
	// The short-lived dashboard door (servernest.io#436): addresses expire in the kernel itself.
	b.WriteString("\tset door4 {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t}\n")
	b.WriteString("\tset door6 {\n\t\ttype ipv6_addr\n\t\tflags timeout\n\t}\n")
	b.WriteString("\tchain input {\n")
	// Before ServerNest's firewall (priority 0). Accept here only ends this chain; a drop is final.
	b.WriteString("\t\ttype filter hook input priority -10; policy accept;\n")
	b.WriteString("\t\tiif \"lo\" accept\n")
	rules := func(ports, label string, list []string, open bool) {
		if open {
			return
		}
		var v4, v6 []string
		for _, s := range list {
			if netip.MustParsePrefix(s).Addr().Is4() {
				v4 = append(v4, s)
			} else {
				v6 = append(v6, s)
			}
		}
		if len(v4) > 0 {
			b.WriteString("\t\ttcp dport " + ports + " ip saddr { " + strings.Join(v4, ", ") + " } accept\n")
		}
		if len(v6) > 0 {
			b.WriteString("\t\ttcp dport " + ports + " ip6 saddr { " + strings.Join(v6, ", ") + " } accept\n")
		}
		b.WriteString("\t\ttcp dport " + ports + " drop comment \"" + label + "\"\n")
	}
	if !a.enrolOpen() {
		// Joining with the password is off: nobody reaches 1515, listed or not, even "open to all".
		b.WriteString("\t\ttcp dport 1515 drop comment \"Wazuh joining with the password: off\"\n")
	}
	rules("{ 1514, 1515 }", "Wazuh agents: only listed addresses", a.Allow, a.OpenAll)
	b.WriteString("\t\ttcp dport " + strconv.Itoa(wazuhDashPort) + " ip saddr @door4 accept\n")
	b.WriteString("\t\ttcp dport " + strconv.Itoa(wazuhDashPort) + " ip6 saddr @door6 accept\n")
	rules(strconv.Itoa(wazuhDashPort), "Wazuh dashboard: only listed addresses", a.Dashboard, false)
	b.WriteString("\t}\n}\n")
	return b.String()
}

const wazuhGuardUnitFile = `# Managed by ServerNest. Changes here are overwritten.
[Unit]
Description=ServerNest: who may reach the Wazuh server
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target shutdown.target
After=nftables.service
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/servernest/wazuh-guard.nft

[Install]
WantedBy=multi-user.target
`

// wazuhAccessSaved returns the saved choice. A Wazuh server set up before servernest.io#266 has no
// file: its ports stay open to all, as they were, until the customer saves a list.
func (e *AppEnv) wazuhAccessSaved() (wazuhAccess, bool) {
	b, err := os.ReadFile(e.path(wazuhAccessFile))
	if err != nil {
		return wazuhAccess{Allow: []string{}, OpenAll: true, Dashboard: []string{}}, false
	}
	var a wazuhAccess
	if json.Unmarshal(b, &a) != nil {
		return wazuhAccess{Allow: []string{}, Dashboard: []string{}, Enrol: new(bool)}, true // unreadable: closed
	}
	n, err := a.normalized()
	if err != nil {
		return wazuhAccess{Allow: []string{}, Dashboard: []string{}, Enrol: new(bool)}, true
	}
	if n.Enrol == nil {
		open := true // saved before servernest.io#438: it was open, keep it so
		n.Enrol = &open
	}
	return n, true
}

// wazuhGuardApply saves the choice, loads the rules and keeps them for the next boot. The rules are
// checked with nft first; on any error nothing is changed.
func (e *AppEnv) wazuhGuardApply(ctx context.Context, a wazuhAccess) error {
	if !e.fwHasNft() {
		if err := aptInstall(ctx, e.Run, "nftables"); err != nil {
			return fmt.Errorf("nftables is needed to limit who can connect: %w", err)
		}
	}
	rules := wazuhGuardRuleset(a)
	if err := writeAtomic(e.path(wazuhGuardFile)+".new", rules, 0o600); err != nil {
		return err
	}
	defer os.Remove(e.path(wazuhGuardFile) + ".new")
	if out, err := e.Run(ctx, "nft", "-c", "-f", e.path(wazuhGuardFile)+".new"); err != nil {
		return fmt.Errorf("the connection rules did not pass the check, nothing was changed: %s", lastLine(out, err))
	}
	if out, err := e.Run(ctx, "nft", "-f", e.path(wazuhGuardFile)+".new"); err != nil {
		return fmt.Errorf("the connection rules could not be loaded: %s", lastLine(out, err))
	}
	e.wazuhDoorRestore(ctx) // loading the table empties its sets
	if err := writeAtomic(e.path(wazuhGuardFile), rules, 0o600); err != nil {
		return err
	}
	b, _ := json.Marshal(a)
	if err := writeAtomic(e.path(wazuhAccessFile), string(b), 0o600); err != nil {
		return err
	}
	if err := writeAtomic(e.path(wazuhGuardUnit), wazuhGuardUnitFile, 0o644); err != nil {
		return err
	}
	_, _ = e.Run(ctx, "systemctl", "daemon-reload")
	if out, err := e.Run(ctx, "systemctl", "enable", wazuhGuardSvcName); err != nil {
		return fmt.Errorf("the connection rules work, but could not be saved for the next restart: %s", lastLine(out, err))
	}
	return nil
}

// wazuhGuardCheck puts the rules back when something (a firewalld reload, a person) removed them.
// Returns a plain error for the status page.
func (e *AppEnv) wazuhGuardCheck(ctx context.Context) error {
	a, saved := e.wazuhAccessSaved()
	if !saved || !e.fwHasNft() {
		return nil
	}
	if _, err := os.Stat(e.path(wazuhDoorFile)); err == nil && e.wazuhDoorNow() == nil {
		e.wazuhDoorShut(ctx) // its time is up but it is still marked open (a restart missed the timer)
	}
	if _, err := e.Run(ctx, "nft", "list", "table", "inet", "servernest_wazuh"); err == nil {
		return nil
	}
	if err := e.wazuhGuardApply(ctx, a); err != nil {
		return errors.New("The rules that limit who can connect to this Wazuh server are missing and could not be loaded again. " + err.Error())
	}
	return nil
}

// wazuhGuardRemove drops the rules once the Wazuh server is gone.
func (e *AppEnv) wazuhGuardRemove(ctx context.Context) {
	e.wazuhDoorShut(ctx)
	_ = os.Remove(e.path(wazuhDoorUnit))
	_ = os.Remove(e.path(wazuhDoorTimer))
	_ = os.Remove(e.path(wazuhDashLocalYML))
	_, _ = e.Run(ctx, "systemctl", "disable", wazuhGuardSvcName)
	_ = os.Remove(e.path(wazuhGuardUnit))
	_, _ = e.Run(ctx, "systemctl", "daemon-reload")
	if e.fwHasNft() {
		_, _ = e.Run(ctx, "nft", "delete", "table", "inet", "servernest_wazuh")
	}
	_ = os.Remove(e.path(wazuhGuardFile))
	_ = os.Remove(e.path(wazuhAccessFile))
}

// wazuhAccessSet changes who may connect, and where the dashboard listens.
func (e *AppEnv) wazuhAccessSet(ctx context.Context, op *ops.Operation) (any, error) {
	var p wazuhAccess
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	a, err := p.normalized()
	if err != nil {
		return nil, err
	}
	if a.Enrol == nil {
		// Not mentioned (older API, or a change of the lists only): keep what is saved.
		saved, _ := e.wazuhAccessSaved()
		a.Enrol = saved.Enrol
	}
	if !e.wazuhIsServer() {
		return nil, errors.New("this server is not a Wazuh server")
	}
	// A new choice closes an open dashboard door first, so the door's closing step can't undo it.
	if e.wazuhDoorNow() != nil {
		e.wazuhDoorShut(ctx)
	}
	old, _ := e.wazuhAccessSaved()
	if err := e.wazuhGuardApply(ctx, a); err != nil {
		return nil, err
	}
	if (len(old.Dashboard) > 0) != (len(a.Dashboard) > 0) && e.wazuhHasDashboard() {
		if err := e.wazuhDashboardListen(ctx, len(a.Dashboard) > 0); err != nil {
			return nil, err
		}
	}
	if err := e.wazuhOpenPorts(ctx); err != nil {
		res := e.wazuhStatus(ctx)
		res["ports_error"] = "The list was saved, but the firewall could not be updated. " + err.Error()
		return res, nil
	}
	return e.wazuhStatus(ctx), nil
}

// wazuhOpenPorts lets the Wazuh ports through ServerNest's firewall or firewalld. The guard table
// above decides who actually gets in.
func (e *AppEnv) wazuhOpenPorts(ctx context.Context) error {
	if out, _ := e.Run(ctx, "systemctl", "is-active", "firewalld"); strings.TrimSpace(out) == "active" {
		a, _ := e.wazuhAccessSaved()
		dash := strconv.Itoa(wazuhDashPort) + "/tcp"
		for _, port := range []string{"1514/tcp", "1515/tcp"} {
			if out, err := e.Run(ctx, "firewall-cmd", "--permanent", "--add-port="+port); err != nil {
				return fmt.Errorf("could not open the Wazuh ports: %s", lastLine(out, err))
			}
		}
		flag := "--remove-port="
		if len(a.Dashboard) > 0 {
			flag = "--add-port="
		}
		_, _ = e.Run(ctx, "firewall-cmd", "--permanent", flag+dash)
		if out, err := e.Run(ctx, "firewall-cmd", "--reload"); err != nil {
			return fmt.Errorf("could not open the Wazuh ports: %s", lastLine(out, err))
		}
	}
	return e.fwRefresh(ctx)
}
