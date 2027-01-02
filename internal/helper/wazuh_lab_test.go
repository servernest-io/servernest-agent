// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build labwazuh

package helper

// Lab-only test for servernest.io#266: installs a full Wazuh server (manager, search database,
// Filebeat, dashboard) with the agent's own code on the system it runs on, then checks each
// step. It changes that system, so it only builds with -tags labwazuh and only runs with
// SN_LAB_WAZUH=1. Throwaway containers or VMs with 8 GB of memory only, never a customer server:
//
//	go test -c -tags labwazuh -o wazuhtry ./internal/helper
//	SN_LAB_WAZUH=1 SN_WZ_STEP=install SN_WZ_ALLOW=10.88.0.0/16 ./wazuhtry -test.run TestLabWazuh -test.v -test.timeout 70m
//
// Steps (SN_WZ_STEP): install, status, machines, rotate, access, remove-agent (SN_WZ_AGENT=001), remove,
// door-open (SN_WZ_DOOR=<address> SN_WZ_MINUTES=1), door-close.
//
// Website watching on a joined box (servernest.io#428), with apps under SN_WZ_STATE/apps:
//
//	SN_WZ_STATE=/root/sn-state SN_WZ_STEP=websites SN_WZ_WHO=1   (who-data; SN_WZ_WHO=0 goes back to real-time)
//
// Connecting a server (servernest.io#434), on a manager-only lab box (the wazuh-manager package, whose
// API has its own certificate: SN_WZ_INSECURE=1 skips the CA check in the lab only):
//
//	joining box:  SN_WZ_STATE=/root/sn-state SN_WZ_STEP=box-key  -> prints its public box key
//	Wazuh box:    SN_WZ_STEP=groups; then SN_WZ_STEP=add-agent SN_WZ_NAME=web1 SN_WZ_GROUP=linux-web SN_WZ_BOX=<key>
//	              -> writes the sealed key to /root/sn-wazuh-key.txt (sealed: only the joining box opens it)
//	joining box:  SN_WZ_STATE=/root/sn-state SN_WZ_STEP=join SN_WZ_MANAGER=<address> (reads /root/sn-wazuh-key.txt)
//
// The one-time passwords are written to /root/sn-wazuh-lab.json (0600) for the next lab step and
// are never printed.

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
	"servernest.io/agent/internal/ops"
)

func TestLabWazuh(t *testing.T) {
	if os.Getenv("SN_LAB_WAZUH") != "1" {
		t.Skip("lab only")
	}
	if HasZypper("/") {
		UseSUSELayout()
	} else if !HasAPT("/") {
		UseRHELLayout()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Minute)
	defer cancel()
	state := t.TempDir()
	if d := os.Getenv("SN_WZ_STATE"); d != "" {
		state = d // the joining box keeps its box key between steps
	}
	env := &AppEnv{Run: SystemExec, RunInput: SystemExecInput, RunEnv: SystemExecEnv, RunLarge: SystemExecLarge,
		StateDir: state, Lookup: LookupUser}
	if os.Getenv("SN_WZ_INSECURE") == "1" {
		env.WazuhAPI = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec G402 -- lab only, manager-only box
		env.WazuhAPIURL = wazuhAPIBase
	}
	h := WazuhActions(env)
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(pub[:])
	allow := []string{}
	if a := os.Getenv("SN_WZ_ALLOW"); a != "" {
		allow = strings.Split(a, ",")
	}
	dash := []string{}
	if a := os.Getenv("SN_WZ_DASH"); a != "" {
		dash = strings.Split(a, ",")
	}
	run := func(typ string, payload any) map[string]any {
		b, _ := json.Marshal(payload)
		start := time.Now()
		res, err := h[typ](ctx, &ops.Operation{ID: "op_lab", Type: typ, Payload: b})
		if err != nil {
			t.Fatalf("FAIL %s after %s: %v", typ, time.Since(start).Round(time.Second), err)
		}
		m := res.(map[string]any)
		if s, ok := m["sealed_key"].(string); ok {
			if err := os.WriteFile("/root/sn-wazuh-key.txt", []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
			m["sealed_key"] = "(sealed, written to /root/sn-wazuh-key.txt)"
		}
		if s, ok := m["sealed_password"].(string); ok {
			raw, _ := base64.StdEncoding.DecodeString(s)
			plain, ok := box.OpenAnonymous(nil, raw, pub, priv)
			if !ok {
				t.Fatal("FAIL the sealed result could not be opened")
			}
			var v map[string]string
			if err := json.Unmarshal(plain, &v); err != nil {
				t.Fatal(err)
			}
			old := map[string]string{}
			if b, err := os.ReadFile("/root/sn-wazuh-lab.json"); err == nil {
				_ = json.Unmarshal(b, &old)
			}
			for k, x := range v {
				old[k] = x
				t.Logf("got a %d-character %s password (not shown)", len(x), k)
			}
			b, _ := json.Marshal(old)
			if err := os.WriteFile("/root/sn-wazuh-lab.json", b, 0o600); err != nil {
				t.Fatal(err)
			}
			m["sealed_password"] = "(sealed)"
		}
		delete(m, "public_key")
		delete(m, "alerts")
		out, _ := json.MarshalIndent(m, "", "  ")
		t.Logf("ok   %s in %s\n%s", typ, time.Since(start).Round(time.Second), out)
		return m
	}
	switch os.Getenv("SN_WZ_STEP") {
	case "install":
		run("wazuh.server.install", map[string]any{"allow": allow, "open_all": false, "dashboard_allow": dash, "reveal_key": key})
	case "status":
		run("wazuh.status", map[string]any{})
	case "rotate":
		run("wazuh.server.enrol.rotate", map[string]any{"reveal_key": key})
	case "access":
		pl := map[string]any{"allow": allow, "open_all": os.Getenv("SN_WZ_OPEN") == "1", "dashboard_allow": dash}
		if v := os.Getenv("SN_WZ_ENROL"); v != "" { // servernest.io#438: 0 or 1
			pl["enrol_open"] = v == "1"
		}
		run("wazuh.server.access.set", pl)
	case "machines":
		run("wazuh.server.machines", map[string]any{})
	case "set-group": // servernest.io#437: SN_WZ_AGENT=002 SN_WZ_GROUP=linux-server
		run("wazuh.server.agent.group", map[string]any{"id": os.Getenv("SN_WZ_AGENT"), "group": os.Getenv("SN_WZ_GROUP")})
	case "extras": // servernest.io#437 step 2: SN_WZ_GROUP, SN_WZ_EXTRAS (JSON with logs/watch/ignore)
		x := map[string]any{}
		_ = json.Unmarshal([]byte(os.Getenv("SN_WZ_EXTRAS")), &x)
		x["group"] = os.Getenv("SN_WZ_GROUP")
		run("wazuh.server.group.extras.set", x)
	case "mail": // servernest.io#439: SN_WZ_RELAY=host:port SN_WZ_TO=a@x,b@y; sets up sending mail (#179) first
		for k, v := range MailActions(env) {
			h[k] = v
		}
		host, port, _ := strings.Cut(os.Getenv("SN_WZ_RELAY"), ":")
		pn, _ := strconv.Atoi(port)
		bpub, _, err := env.boxKey()
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := box.SealAnonymous(nil, []byte("lab-password-not-real"), bpub, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if !env.mailLoad().Managed {
			run("mail.install", map[string]any{})
		}
		run("mail.configure", map[string]any{"mode": "relay", "relay_host": host, "relay_port": pn, "relay_user": "lab@example.com",
			"sender_domain": "", "sealed_secret": base64.StdEncoding.EncodeToString(sealed)})
		run("wazuh.server.mail.set", map[string]any{"from": "wazuh-lab@example.com", "to": strings.Split(os.Getenv("SN_WZ_TO"), ","), "level": 3})
	case "mail-off":
		run("wazuh.server.mail.off", map[string]any{})
	case "retention": // servernest.io#426: SN_WZ_DAYS=90 (0 keeps everything)
		d, _ := strconv.Atoi(os.Getenv("SN_WZ_DAYS"))
		run("wazuh.server.retention.set", map[string]any{"days": d})
	case "update": // servernest.io#438 step 6: to this agent's version
		run("wazuh.server.update", map[string]any{})
	case "harden": // servernest.io#438
		run("wazuh.server.harden", map[string]any{})
	case "remove-agent":
		run("wazuh.server.agent.remove", map[string]any{"id": os.Getenv("SN_WZ_AGENT")})
	case "remove":
		run("wazuh.server.remove", map[string]any{})
	case "door-open": // servernest.io#436: SN_WZ_DOOR=<address> SN_WZ_MINUTES=1
		m, _ := strconv.Atoi(os.Getenv("SN_WZ_MINUTES"))
		run("wazuh.server.dashboard.open", map[string]any{"addr": os.Getenv("SN_WZ_DOOR"), "minutes": m})
	case "door-close":
		run("wazuh.server.dashboard.close", map[string]any{})
	case "groups":
		if err := env.wazuhGroupsSync(ctx); err != nil {
			t.Fatalf("FAIL groups: %v", err)
		}
		t.Logf("ok   groups %v", env.wazuhGroupsPresent())
	case "box-key":
		pub, _, err := env.boxKey()
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("BOXKEY=%s", base64.StdEncoding.EncodeToString(pub[:]))
	case "add-agent":
		run("wazuh.server.agent.add", map[string]any{"name": os.Getenv("SN_WZ_NAME"), "group": os.Getenv("SN_WZ_GROUP"), "box_key": os.Getenv("SN_WZ_BOX")})
	case "websites": // servernest.io#428: watch every app; SN_WZ_WHO=1 also shows who changed each file
		run("wazuh.websites.set", map[string]any{"enabled": true, "off": []string{}, "who": os.Getenv("SN_WZ_WHO") == "1"})
	case "join":
		sealed, err := os.ReadFile("/root/sn-wazuh-key.txt")
		if err != nil {
			t.Fatal(err)
		}
		run("wazuh.agent.install", map[string]any{"manager": os.Getenv("SN_WZ_MANAGER"), "sealed_key": strings.TrimSpace(string(sealed))})
	default:
		t.Fatal("set SN_WZ_STEP")
	}
}
