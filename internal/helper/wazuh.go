// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"
	"servernest.io/agent/internal/ops"
)

// The Wazuh agent: sends this server's security events to the customer's own
// Wazuh server. It only connects out. The join password arrives sealed to this
// helper's key, so the API and the logs never hold it in the clear.

//go:embed keys/wazuh.asc
var wazuhKey []byte

const (
	wazuhDir            = "/var/ossec"
	wazuhControl        = wazuhDir + "/bin/wazuh-control"
	wazuhConf           = wazuhDir + "/etc/ossec.conf"
	wazuhAlertsFile     = wazuhDir + "/logs/alerts/alerts.json"
	wazuhAlertsTail     = 4 << 20
	wazuhAlertsMax      = 100
	wazuhAlertsMinLevel = 7 // Wazuh's own scale: 7 and up are the ones to look at
	wazuhPassFile       = wazuhDir + "/etc/authd.pass"
	wazuhClientKey      = wazuhDir + "/etc/client.keys"
	wazuhState          = wazuhDir + "/var/run/wazuh-agentd.state"
	wazuhAptKey         = "/usr/share/keyrings/servernest-wazuh.asc"
	wazuhAptSource      = "/etc/apt/sources.list.d/servernest-wazuh.sources"
	wazuhRpmKey         = "/etc/pki/rpm-gpg/RPM-GPG-KEY-servernest-wazuh"
)

var (
	wazuhHostRe    = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.:-]{0,251}[a-zA-Z0-9])?$`)
	wazuhAddressRe = regexp.MustCompile(`<address>[^<]*</address>`)
	wazuhCurrentRe = regexp.MustCompile(`<address>([^<]*)</address>`)
)

// WazuhActions returns the Wazuh handlers.
func WazuhActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"wazuh.status": func(ctx context.Context, op *ops.Operation) (any, error) {
			if err := emptyPayload(op); err != nil {
				return nil, err
			}
			return e.wazuhStatus(ctx), nil
		},
		"wazuh.agent.install":  e.wazuhInstall,
		"wazuh.websites.set":   e.wazuhWebSet,
		"wazuh.server.install": e.wazuhServerInstall,
		"wazuh.server.remove": func(ctx context.Context, op *ops.Operation) (any, error) {
			if err := emptyPayload(op); err != nil {
				return nil, err
			}
			if !e.wazuhIsServer() {
				return nil, errors.New("this server is not a Wazuh server")
			}
			e.wazuhServerPurge(ctx)
			if e.wazuhIsServer() {
				return nil, errors.New("could not remove Wazuh")
			}
			return e.wazuhStatus(ctx), nil
		},
		"wazuh.server.enrol.rotate":     e.wazuhEnrolRotate,
		"wazuh.server.access.set":       e.wazuhAccessSet,
		"wazuh.server.dashboard.open":   e.wazuhDoorOpen,
		"wazuh.server.dashboard.close":  e.wazuhDoorClose,
		"wazuh.server.agent.remove":     e.wazuhAgentRemove,
		"wazuh.server.agent.add":        e.wazuhServerAgentAdd,
		"wazuh.server.agent.group":      e.wazuhServerAgentGroup,
		"wazuh.server.harden":           e.wazuhServerHarden,
		"wazuh.server.update":           e.wazuhServerUpdate,
		"wazuh.server.retention.set":    e.wazuhRetentionSet,
		"wazuh.server.group.extras.set": e.wazuhGroupExtrasSet,
		"wazuh.server.mail.set":         e.wazuhMailSet,
		"wazuh.server.mail.off":         e.wazuhMailOff,
		"wazuh.server.machines": func(ctx context.Context, op *ops.Operation) (any, error) {
			if err := emptyPayload(op); err != nil {
				return nil, err
			}
			if !e.wazuhIsServer() {
				return nil, errors.New("this server is not a Wazuh server")
			}
			list, total, err := e.wazuhMachines(ctx)
			if err != nil {
				return nil, err
			}
			return map[string]any{"machines": list, "total": total}, nil
		},
		"wazuh.agent.remove": func(ctx context.Context, op *ops.Operation) (any, error) {
			if err := emptyPayload(op); err != nil {
				return nil, err
			}
			if err := e.wazuhRemove(ctx); err != nil {
				return nil, err
			}
			_ = e.webScanSync(ctx) // the website check stops with the agent
			return e.wazuhStatus(ctx), nil
		},
	}
}

func (e *AppEnv) wazuhInstalled() bool {
	_, err := os.Stat(e.path(wazuhControl))
	return err == nil
}

func (e *AppEnv) wazuhManager() string {
	b, err := os.ReadFile(e.path(wazuhConf))
	if err != nil {
		return ""
	}
	m := wazuhCurrentRe.FindSubmatch(b)
	if m == nil || string(m[1]) == "MANAGER_IP" {
		return ""
	}
	return string(m[1])
}

func (e *AppEnv) wazuhStatus(ctx context.Context) map[string]any {
	// can_sealed_key: this agent takes a machine key from the customer's Wazuh server (servernest.io#434).
	res := map[string]any{"installed": e.wazuhInstalled(), "running": false, "connected": false, "manager": "", "version": "", "can_sealed_key": true}
	res["roles"] = e.wazuhRoles() // servernest.io#440: which Wazuh group fits this server
	if pub, _, err := e.boxKey(); err == nil {
		res["public_key"] = base64.StdEncoding.EncodeToString(pub[:])
	}
	if !e.wazuhInstalled() {
		return res
	}
	out, _ := e.Run(ctx, "systemctl", "is-active", "wazuh-agent")
	res["running"] = strings.TrimSpace(out) == "active"
	res["manager"] = e.wazuhManager()
	if b, err := os.ReadFile(e.path(wazuhState)); err == nil {
		res["connected"] = strings.Contains(string(b), "status='connected'")
	}
	if v, err := e.Run(ctx, wazuhControl, "info", "-v"); err == nil {
		res["version"] = strings.TrimSpace(v)
	}
	if !e.wazuhIsServer() {
		res["websites"] = e.wazuhWebStatus(ctx)
	}
	if e.wazuhIsServer() {
		alerts, ok := e.wazuhAlerts()
		if !ok { // no alerts written yet
			alerts = []wazuhAlert{}
		}
		out, _ := e.Run(ctx, "systemctl", "is-active", "wazuh-manager")
		res["is_server"], res["running"], res["alerts"] = true, strings.TrimSpace(out) == "active", alerts
		if err := e.wazuhServerPorts(ctx); err != nil {
			res["ports_error"] = "Your servers can't reach this Wazuh server: ports 1514 and 1515 could not be opened in the firewall. " + err.Error()
		}
		if err := e.wazuhGuardCheck(ctx); err != nil {
			res["ports_error"] = err.Error()
		}
		res["server"] = e.wazuhServerHealth(ctx)
	}
	return res
}

// wazuhServerHealth is the summary for the dashboard: its parts, room, machines and access.
func (e *AppEnv) wazuhServerHealth(ctx context.Context) map[string]any {
	parts := map[string]any{}
	units := map[string]bool{"manager": true, "indexer": e.wazuhHasIndexer(), "filebeat": e.wazuhHasIndexer(), "dashboard": e.wazuhHasDashboard()}
	names := map[string]string{"manager": "wazuh-manager", "indexer": "wazuh-indexer", "filebeat": "filebeat", "dashboard": "wazuh-dashboard"}
	for k, installed := range units {
		if !installed {
			parts[k] = "missing"
			continue
		}
		out, _ := e.Run(ctx, "systemctl", "is-active", names[k])
		if strings.TrimSpace(out) == "active" {
			parts[k] = "running"
		} else {
			parts[k] = "stopped"
		}
	}
	access, saved := e.wazuhAccessSaved()
	h := map[string]any{"full": e.wazuhHasIndexer(), "parts": parts, "access": access, "access_saved": saved,
		"dashboard_port": 0, "groups": e.wazuhGroupsPresent(), "group_choices": WazuhGroupNames()}
	if e.wazuhHasDashboard() {
		h["dashboard_port"] = wazuhDashPort
	}
	h["can_door"] = true // the agent can open a short-lived dashboard door (servernest.io#436)
	if d := e.wazuhDoorNow(); d != nil {
		h["door"] = map[string]any{"addr": d.Addr, "until": time.Unix(d.Until, 0).UTC().Format(time.RFC3339)}
	}
	h["hardening"] = e.wazuhHardening() // servernest.io#438
	// The version this agent installs and updates to (tested with it), servernest.io#438 step 6.
	h["install_version"] = wazuhServerVersion
	h["can_update"] = true
	h["parts_version"] = e.wazuhOldestPart(ctx)
	h["retention"] = e.wazuhRetentionStatus() // servernest.io#426: how long alerts are kept
	h["group_extras"] = e.wazuhExtrasLoad()   // servernest.io#437: the customer's additions per group
	h["mail"] = e.wazuhMailStatus(ctx)        // servernest.io#439: emails through the customer's mail server
	h["can_mail"] = true
	h["yesterday"] = e.wazuhYesterday() // servernest.io#427: yesterday's alerts by level, for the daily summary
	if gb, err := e.varFreeGB(); err == nil {
		h["disk_free_gb"] = gb
	}
	if st, err := os.Stat(e.path(wazuhAlertsFile)); err == nil {
		h["last_event"] = st.ModTime().UTC().Format(time.RFC3339)
	}
	if counts, err := e.wazuhMachineCounts(ctx); err == nil {
		h["machines"] = counts
	} else {
		h["machines_error"] = err.Error()
	}
	return h
}

// wazuhServerPorts makes sure ServerNest's firewall, when it is on, lets agents reach this Wazuh
// server on 1514 and 1515 (firewalld is handled when the server is set up). Wazuh servers set up
// before servernest.io#203 lack the rule; the next status check adds it.
func (e *AppEnv) wazuhServerPorts(ctx context.Context) error {
	if !e.fwHasNft() || !e.fwSaved().Enabled {
		return nil
	}
	cur, err := e.runLarge(ctx, "nft", "list", "table", "inet", "servernest")
	if err != nil || strings.Contains(cur, "1514") {
		return nil // not loaded (nothing to open), or already open
	}
	return e.fwRefresh(ctx)
}

type wazuhAlert struct {
	At    string `json:"at"`
	Level int    `json:"level"`
	Rule  string `json:"rule"`
	Text  string `json:"text"`
	Agent string `json:"agent"`
}

// wazuhAlerts reads the newest important alerts on a Wazuh server, newest first.
// ok is false on a server that is only an agent. Raw log lines stay on the
// server, because they can hold passwords or customer data.
func (e *AppEnv) wazuhAlerts() (alerts []wazuhAlert, ok bool) {
	f, err := os.Open(e.path(wazuhAlertsFile))
	if err != nil {
		return nil, false
	}
	defer f.Close()
	alerts = []wazuhAlert{}
	st, err := f.Stat()
	if err != nil {
		return alerts, true
	}
	offset := st.Size() - wazuhAlertsTail
	if offset < 0 {
		offset = 0
	}
	b := make([]byte, st.Size()-offset)
	if _, err := f.ReadAt(b, offset); err != nil && !errors.Is(err, io.EOF) {
		return alerts, true
	}
	lines := strings.Split(string(b), "\n")
	for i := len(lines) - 1; i >= 0 && len(alerts) < wazuhAlertsMax; i-- {
		var v struct {
			Timestamp string `json:"timestamp"`
			Rule      struct {
				Level       int      `json:"level"`
				ID          string   `json:"id"`
				Description string   `json:"description"`
				Groups      []string `json:"groups"`
			} `json:"rule"`
			Agent struct {
				Name string `json:"name"`
			} `json:"agent"`
		}
		if json.Unmarshal([]byte(lines[i]), &v) != nil || v.Rule.Level < wazuhAlertsMinLevel {
			continue // the first line of the tail can be cut off
		}
		// Wazuh's built-in settings check (SCA, a CIS benchmark) makes a hundred or more level 7 alerts
		// when an agent first starts. They are advice, not attacks, and would push real alerts off the
		// page and into emails (servernest.io#203).
		if slices.Contains(v.Rule.Groups, "sca") {
			continue
		}
		alerts = append(alerts, wazuhAlert{At: clip(v.Timestamp, 40), Level: v.Rule.Level, Rule: clip(v.Rule.ID, 12),
			Text: clip(v.Rule.Description, 200), Agent: clip(v.Agent.Name, 64)})
	}
	return alerts, true
}

func (e *AppEnv) wazuhInstall(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Manager      string `json:"manager"`
		SealedSecret string `json:"sealed_secret"`
		// A machine key made and sealed by the customer's own Wazuh server (servernest.io#434), in place of the password.
		SealedKey string `json:"sealed_key"`
		// Managed is set by the API, and signed with the operation, only when the manager is this
		// organization's own ServerNest Wazuh server (servernest.io#519). Then the agent keeps taking
		// the group settings from it (#424). Without it the agent takes no settings from the manager.
		Managed bool `json:"managed"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !wazuhHostRe.MatchString(p.Manager) || strings.Contains(p.Manager, "..") {
		return nil, errors.New("enter the address of your Wazuh server")
	}
	if p.SealedKey != "" && p.SealedSecret != "" {
		return nil, errors.New("send either a machine key or a join password, not both")
	}
	var password []byte
	if p.SealedKey == "" {
		var err error
		if password, err = e.wazuhOpenPassword(p.SealedSecret); err != nil {
			return nil, err
		}
	}
	if !e.wazuhInstalled() {
		if err := e.wazuhInstallPackage(ctx, "wazuh-agent"); err != nil {
			return nil, err
		}
	}
	if p.SealedKey != "" {
		if err := e.wazuhInstallKey(p.Manager, p.SealedKey); err != nil {
			return nil, err
		}
	} else if err := e.wazuhConfigure(p.Manager, password); err != nil {
		return nil, err
	}
	// wazuhConfigure locked the agent down (fail closed); only a ServerNest-managed manager may send
	// group settings again.
	if p.Managed {
		if err := e.wazuhLocalOptionsWrite(true); err != nil {
			return nil, err
		}
	}
	if out, err := e.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return nil, fmt.Errorf("could not start the Wazuh agent: %s", lastLine(out, err))
	}
	if out, err := e.Run(ctx, "systemctl", "enable", "wazuh-agent"); err != nil {
		return nil, fmt.Errorf("could not start the Wazuh agent: %s", lastLine(out, err))
	}
	if out, err := e.Run(ctx, "systemctl", "restart", "wazuh-agent"); err != nil {
		return nil, fmt.Errorf("could not start the Wazuh agent: %s", lastLine(out, err))
	}
	// Website watching is on by default. A problem here doesn't undo the install; the page shows it.
	res := e.wazuhStatus(ctx)
	if err := e.wazuhWebSync(ctx); err != nil {
		res["websites_error"] = err.Error()
	} else if err := e.webScanSync(ctx); err != nil {
		res["websites_error"] = err.Error()
	} else {
		res = e.wazuhStatus(ctx)
	}
	return res, nil
}

func (e *AppEnv) wazuhOpenPassword(sealed string) ([]byte, error) {
	if sealed == "" {
		return nil, nil
	}
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return nil, errors.New("invalid sealed secret")
	}
	pub, priv, err := e.boxKey()
	if err != nil {
		return nil, err
	}
	secret, ok := box.OpenAnonymous(nil, raw, pub, priv)
	if !ok || len(secret) < 8 || len(secret) > 256 || strings.ContainsAny(string(secret), "\r\n\x00") {
		return nil, errors.New("the join password could not be opened on this server")
	}
	return secret, nil
}

// wazuhConfigure sets the server address. A different server means joining
// again, so the old join key goes.
func (e *AppEnv) wazuhConfigure(manager string, password []byte) error {
	// No-follow read of a regular file only (servernest.io#517), like wazuhWebSync.
	b, err := readRegularNoFollow(e.path(wazuhConf), wazuhConfMax)
	if err != nil {
		return errors.New("the Wazuh agent settings file is missing")
	}
	if !wazuhAddressRe.Match(b) {
		return errors.New("the Wazuh agent settings file has no server address to set")
	}
	if e.wazuhManager() != manager {
		if err := os.Remove(e.path(wazuhClientKey)); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := e.wazuhWriteRootWazuh(wazuhClientKey, "", 0o640); err != nil {
			return err
		}
	}
	done := false
	out := wazuhAddressRe.ReplaceAllFunc(b, func(m []byte) []byte {
		if done {
			return m
		}
		done = true
		return []byte("<address>" + manager + "</address>")
	})
	if out, err = wazuhNoActiveResponse(out); err != nil {
		return err
	}
	// root:wazuh 0660 as Wazuh installs it: a root-owned ossec.conf stops wazuh-agentd from reading it
	// (error 1226). writeAtomic alone left it root:root after a join (servernest.io#522).
	if err := e.wazuhWriteRootWazuh(wazuhConf, string(out), wazuhConfMode); err != nil {
		return err
	}
	if err := e.wazuhNoRemoteCommands(); err != nil {
		return err
	}
	if len(password) == 0 {
		if err := os.Remove(e.path(wazuhPassFile)); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return e.wazuhWriteRootWazuh(wazuhPassFile, string(password)+"\n", 0o640)
}

// wazuhOwn gives a file to root and the wazuh group, so Wazuh can read it. It uses Lchown so a
// symlink planted at the path is chowned itself, not followed to a root file (servernest.io#501).
func (e *AppEnv) wazuhOwn(file string) error {
	uid, gid, err := e.wazuhRootWazuhIDs()
	if err != nil {
		return err
	}
	return os.Lchown(e.path(file), uid, gid)
}

// wazuhRootWazuhIDs returns the root uid and the wazuh group id.
func (e *AppEnv) wazuhRootWazuhIDs() (uid, gid int, err error) {
	uid, _, err = e.wazuhLookup("root")
	if err != nil {
		return 0, 0, err
	}
	_, gid, err = e.wazuhLookup("wazuh")
	if err != nil {
		return 0, 0, errors.New("the wazuh group is missing")
	}
	return uid, gid, nil
}

// wazuhWriteRootWazuh writes a file owned by root and the wazuh group without ever following a
// symlink at the path (servernest.io#501).
func (e *AppEnv) wazuhWriteRootWazuh(file, content string, mode os.FileMode) error {
	uid, gid, err := e.wazuhRootWazuhIDs()
	if err != nil {
		return err
	}
	return writeAtomicOwned(e.path(file), content, mode, uid, gid)
}

// wazuhLookup finds a user and its group (tests use a fake).
func (e *AppEnv) wazuhLookup(name string) (uid, gid int, err error) {
	if e.Lookup != nil {
		return e.Lookup(name)
	}
	return LookupUser(name)
}

func (e *AppEnv) wazuhInstallPackage(ctx context.Context, pkg string) error {
	if rhelLayout {
		return e.wazuhInstallRPM(ctx, pkg)
	}
	if err := writeAtomic(e.path(wazuhAptKey), string(wazuhKey), 0o644); err != nil {
		return err
	}
	src := "# Managed by ServerNest: Wazuh agent. The signing key is pinned in the agent.\n" +
		"Types: deb\nURIs: https://packages.wazuh.com/4.x/apt/\nSuites: stable\nComponents: main\nSigned-By: " + wazuhAptKey + "\n"
	if err := writeAtomic(e.path(wazuhAptSource), src, 0o644); err != nil {
		return err
	}
	if out, err := e.Run(ctx, "apt-get", "update"); err != nil {
		_ = os.Remove(e.path(wazuhAptSource))
		return fmt.Errorf("package lists could not be updated: %s", lastLine(out, err))
	}
	if err := aptInstall(ctx, e.Run, pkg); err != nil {
		return err
	}
	// An agent newer than its server stops working, so updates are the customer's choice.
	if out, err := e.Run(ctx, "apt-mark", "hold", pkg); err != nil {
		return fmt.Errorf("could not hold the Wazuh agent version: %s", lastLine(out, err))
	}
	return nil
}

// wazuhRpmRepo is the repository file; UseSUSELayout changes it for zypper.
var wazuhRpmRepo = "/etc/yum.repos.d/servernest-wazuh.repo"

func wazuhRepo(enabled string) string {
	return "# Managed by ServerNest: Wazuh agent.\n[servernest-wazuh]\nname=Wazuh\nbaseurl=https://packages.wazuh.com/4.x/yum/\n" +
		"gpgcheck=1\ngpgkey=file://" + wazuhRpmKey + "\nenabled=" + enabled + "\n"
}

func (e *AppEnv) wazuhInstallRPM(ctx context.Context, pkg string) error {
	if err := writeAtomic(e.path(wazuhRpmKey), string(wazuhKey), 0o644); err != nil {
		return err
	}
	if suseLayout {
		// zypper only trusts a new repository's key once rpm has it.
		if out, err := e.Run(ctx, "rpm", "--import", wazuhRpmKey); err != nil {
			return fmt.Errorf("could not add the Wazuh signing key: %s", lastLine(out, err))
		}
	}
	if err := writeAtomic(e.path(wazuhRpmRepo), wazuhRepo("1"), 0o644); err != nil {
		return err
	}
	if err := dnfInstall(ctx, e.Run, pkg); err != nil {
		return err
	}
	// Left off afterwards: an agent newer than its server stops working.
	return writeAtomic(e.path(wazuhRpmRepo), wazuhRepo("0"), 0o644)
}

func (e *AppEnv) wazuhRemove(ctx context.Context) error {
	return e.wazuhRemovePackage(ctx, "wazuh-agent")
}

func (e *AppEnv) wazuhRemovePackage(ctx context.Context, pkg string) error {
	if !e.wazuhInstalled() {
		return nil
	}
	_, _ = e.Run(ctx, "systemctl", "disable", "--now", pkg)
	if rhelLayout {
		remove := []string{"--wait", "--collect", "--quiet", "--", "dnf", "remove", "-y", pkg}
		if suseLayout {
			remove = []string{"--wait", "--collect", "--quiet", "--", "zypper", "--non-interactive", "remove", pkg}
		}
		if out, err := e.Run(ctx, "systemd-run", remove...); err != nil {
			return fmt.Errorf("could not remove Wazuh: %s", lastLine(out, err))
		}
		_ = os.Remove(e.path(wazuhRpmRepo))
		_ = os.Remove(e.path(wazuhRpmKey))
	} else {
		_, _ = e.Run(ctx, "apt-mark", "unhold", pkg)
		if out, err := e.Run(ctx, "apt-get", "purge", "-y", pkg); err != nil {
			return fmt.Errorf("could not remove Wazuh: %s", lastLine(out, err))
		}
		_ = os.Remove(e.path(wazuhAptSource))
		_ = os.Remove(e.path(wazuhAptKey))
	}
	// The package leaves its folder behind, including the join password and key.
	return os.RemoveAll(e.path(wazuhDir))
}

// wazuhClosePorts closes the ports a Wazuh server opened, once Wazuh is gone.
func (e *AppEnv) wazuhClosePorts(ctx context.Context) {
	_ = e.fwRefresh(ctx) // no Wazuh server any more: ServerNest's firewall drops the 1514/1515 rule
	if out, _ := e.Run(ctx, "systemctl", "is-active", "firewalld"); strings.TrimSpace(out) != "active" {
		return
	}
	for _, port := range []string{"1514/tcp", "1515/tcp"} {
		_, _ = e.Run(ctx, "firewall-cmd", "--permanent", "--remove-port="+port)
	}
	_, _ = e.Run(ctx, "firewall-cmd", "--reload")
}

// wazuhLocalOptions is the agent's own options file; package updates leave it alone.
const wazuhLocalOptions = wazuhDir + "/etc/local_internal_options.conf"

// wazuhRemoteCommandOptions must stay 0: with 1, anyone who can change group settings on the Wazuh
// server could make every machine in the group run commands as root (servernest.io#438; the lab
// showed the Wazuh API accepts such group settings, and only these options stop them).
var wazuhRemoteCommandOptions = []string{"logcollector.remote_commands", "wazuh_command.remote_commands", "sca.remote_commands"}

// wazuhRemoteConfOption at 0 makes the agent ignore the shared agent.conf the manager sends
// (servernest.io#519). A Wazuh server ServerNest doesn't manage could otherwise make the root agent
// read any file (a localfile on /etc/shadow, syscheck report_changes) and ship it to itself.
const wazuhRemoteConfOption = "agent.remote_conf"

const (
	wazuhNoCommandsNote   = "# ServerNest: machines never run commands sent by the Wazuh server."
	wazuhNoRemoteConfNote = "# ServerNest: this Wazuh server is not managed by ServerNest, so it can't change this machine's settings."
)

// wazuhNoRemoteCommands writes the three options as 0 into the agent's own options file, and
// agent.remote_conf=0, replacing any other value and keeping the rest of the file. It is the fail
// closed default for every install; wazuhInstall turns remote settings back on only for a manager
// the API marked as managed.
func (e *AppEnv) wazuhNoRemoteCommands() error {
	return e.wazuhLocalOptionsWrite(false)
}

// wazuhLocalOptionsWrite writes the remote command options as 0 and, unless remoteConf, also
// agent.remote_conf=0. With remoteConf the line is left out, so Wazuh's default (on) applies.
func (e *AppEnv) wazuhLocalOptionsWrite(remoteConf bool) error {
	old, err := e.readSmall(wazuhLocalOptions)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var keep []string
	for _, line := range strings.Split(old, "\n") {
		t := strings.TrimSpace(line)
		drop := t == wazuhNoCommandsNote || t == wazuhNoRemoteConfNote
		for _, k := range append(slices.Clone(wazuhRemoteCommandOptions), wazuhRemoteConfOption) {
			if strings.HasPrefix(strings.ReplaceAll(t, " ", ""), k+"=") {
				drop = true
			}
		}
		if !drop && (t != "" || len(keep) > 0) {
			keep = append(keep, line)
		}
	}
	for len(keep) > 0 && strings.TrimSpace(keep[len(keep)-1]) == "" {
		keep = keep[:len(keep)-1]
	}
	keep = append(keep, wazuhNoCommandsNote)
	for _, k := range wazuhRemoteCommandOptions {
		keep = append(keep, k+"=0")
	}
	if !remoteConf {
		keep = append(keep, wazuhNoRemoteConfNote, wazuhRemoteConfOption+"=0")
	}
	if err := writeAtomic(e.path(wazuhLocalOptions), strings.Join(keep, "\n")+"\n", 0o640); err != nil {
		return err
	}
	return e.wazuhOwn(wazuhLocalOptions)
}

// wazuhRoleUnits are service files that show what a server runs, for choosing its Wazuh group
// (servernest.io#440). Only these yes/no answers are sent, never a package or service list.
var wazuhRoleUnits = map[string][]string{
	"database": {"mysql.service", "mysqld.service", "mariadb.service", "postgresql.service"},
	"docker":   {"docker.service"},
}

var wazuhUnitDirs = []string{"/lib/systemd/system", "/usr/lib/systemd/system", "/etc/systemd/system"}

// wazuhRoles says whether a database engine or Docker is installed. PostgreSQL on the RHEL family
// may name its unit by version (postgresql-16.service), so that pattern counts too.
func (e *AppEnv) wazuhRoles() map[string]bool {
	out := map[string]bool{}
	for role, units := range wazuhRoleUnits {
		out[role] = false // always both keys, so the API can tell "no" from "an older agent"
		for _, d := range wazuhUnitDirs {
			for _, u := range units {
				if _, err := os.Stat(e.path(filepath.Join(d, u))); err == nil {
					out[role] = true
				}
			}
			if role == "database" && !out[role] {
				if m, _ := filepath.Glob(e.path(filepath.Join(d, "postgresql-[0-9]*.service"))); len(m) > 0 {
					out[role] = true
				}
			}
		}
	}
	return out
}

var (
	wazuhARBlockRe    = regexp.MustCompile(`(?s)<active-response>.*?</active-response>`)
	wazuhARDisabledRe = regexp.MustCompile(`<disabled>[^<]*</disabled>`)
)

// wazuhNoActiveResponse turns the agent's active response off in its ossec.conf (servernest.io#519):
// with it on, the Wazuh server can make the machine run response scripts as root (firewall-drop,
// disable-account). ServerNest uses none. Blocks with a <command> are a manager's response rules,
// not the agent's switch, and are left alone. With no switch at all, one is added before the last
// </ossec_config>.
func wazuhNoActiveResponse(conf []byte) ([]byte, error) {
	found := false
	out := wazuhARBlockRe.ReplaceAllFunc(conf, func(m []byte) []byte {
		if bytes.Contains(m, []byte("<command>")) {
			return m
		}
		found = true
		if wazuhARDisabledRe.Match(m) {
			return wazuhARDisabledRe.ReplaceAllLiteral(m, []byte("<disabled>yes</disabled>"))
		}
		return bytes.Replace(m, []byte("<active-response>"), []byte("<active-response>\n    <disabled>yes</disabled>"), 1)
	})
	if found {
		return out, nil
	}
	i := bytes.LastIndex(out, []byte("</ossec_config>"))
	if i < 0 {
		return nil, errors.New("the Wazuh agent settings file is not complete")
	}
	block := "  <!-- ServerNest: no response scripts from the Wazuh server (servernest.io#519). -->\n  <active-response>\n    <disabled>yes</disabled>\n  </active-response>\n"
	res := make([]byte, 0, len(out)+len(block))
	res = append(res, out[:i]...)
	res = append(res, block...)
	return append(res, out[i:]...), nil
}
