// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"servernest.io/agent/internal/ops"
)

// wazuhAgentDefaultConf is the shape of a fresh agent ossec.conf (Wazuh 4.x packages): the active
// response switch is on.
const wazuhAgentDefaultConf = `<ossec_config>
  <client>
    <server>
      <address>MANAGER_IP</address>
    </server>
  </client>
  <!-- Active response -->
  <active-response>
    <disabled>no</disabled>
    <ca_store>etc/wpk_root.pem</ca_store>
    <ca_verification>yes</ca_verification>
  </active-response>
</ossec_config>
`

// installForTrust runs the whole wazuh.agent.install op with a machine key and the given extra
// payload fields, and answers the agent's options file and ossec.conf.
func installForTrust(t *testing.T, extra map[string]any) (opts, conf string) {
	t.Helper()
	f, e := newFakeSys(t, false, false)
	f.users["root"], f.users["wazuh"] = true, true
	mustWrite(t, e.path(wazuhControl), "#!/bin/sh\n")
	mustWrite(t, e.path(wazuhConf), wazuhAgentDefaultConf)
	pub, _, err := e.boxKey()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealPassword(testKeyLine, pub)
	if err != nil {
		t.Fatal(err)
	}
	p := map[string]any{"manager": "203.0.113.10", "sealed_key": sealed}
	for k, v := range extra {
		p[k] = v
	}
	b, _ := json.Marshal(p)
	if _, err := e.wazuhInstall(context.Background(), &ops.Operation{Payload: b}); err != nil {
		t.Fatal(err)
	}
	o, _ := os.ReadFile(e.path(wazuhLocalOptions))
	c, _ := os.ReadFile(e.path(wazuhConf))
	return string(o), string(c)
}

// A Wazuh server ServerNest doesn't manage (no "managed" flag, the fail-closed default) can't send
// settings or response scripts to the machine (servernest.io#519).
func TestWazuhInstallLocksDownAManagerServerNestDoesntManage(t *testing.T) {
	for name, extra := range map[string]map[string]any{"no flag": nil, "managed false": {"managed": false}} {
		opts, conf := installForTrust(t, extra)
		if strings.Count(opts, "\nagent.remote_conf=0\n") != 1 {
			t.Errorf("%s: agent.remote_conf=0 missing:\n%s", name, opts)
		}
		if !strings.Contains(opts, "logcollector.remote_commands=0") {
			t.Errorf("%s: remote commands not off:\n%s", name, opts)
		}
		if !strings.Contains(conf, "<disabled>yes</disabled>") || strings.Contains(conf, "<disabled>no</disabled>") {
			t.Errorf("%s: active response still on:\n%s", name, conf)
		}
	}
}

// The organization's own ServerNest Wazuh server keeps sending group settings (#424), but active
// response is off there too: nothing in ServerNest uses it.
func TestWazuhInstallKeepsGroupSettingsForAManagedManager(t *testing.T) {
	opts, conf := installForTrust(t, map[string]any{"managed": true})
	if strings.Contains(opts, "agent.remote_conf") {
		t.Errorf("remote settings were turned off for a managed server:\n%s", opts)
	}
	if !strings.Contains(opts, "logcollector.remote_commands=0") {
		t.Errorf("remote commands not off:\n%s", opts)
	}
	if !strings.Contains(conf, "<disabled>yes</disabled>") || strings.Contains(conf, "<disabled>no</disabled>") {
		t.Errorf("active response still on:\n%s", conf)
	}
}

func TestWazuhLocalOptionsSwitchBothWaysWithoutDuplicates(t *testing.T) {
	f, e := newFakeSys(t, false, false)
	f.users["root"], f.users["wazuh"] = true, true
	mustWrite(t, e.path(wazuhLocalOptions), "# mine\nagent.debug=1\nagent.remote_conf = 1\n")
	for _, remote := range []bool{false, false, true, false} {
		if err := e.wazuhLocalOptionsWrite(remote); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(e.path(wazuhLocalOptions))
	got := string(b)
	for _, want := range []string{"# mine\n", "agent.debug=1\n", "agent.remote_conf=0\n", wazuhNoRemoteConfNote + "\n", wazuhNoCommandsNote + "\n"} {
		if strings.Count(got, want) != 1 {
			t.Errorf("want %q once in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "remote_conf = 1") || strings.Contains(got, "remote_conf=1") {
		t.Errorf("remote settings still on:\n%s", got)
	}
	if err := e.wazuhLocalOptionsWrite(true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(e.path(wazuhLocalOptions)); strings.Contains(string(b), "remote_conf") || strings.Contains(string(b), wazuhNoRemoteConfNote) {
		t.Errorf("managed again, the lock stayed:\n%s", b)
	}
}

func TestWazuhNoActiveResponse(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"switch on": {wazuhAgentDefaultConf, "<disabled>yes</disabled>\n    <ca_store>"},
		"no disabled tag": {"<ossec_config>\n  <active-response>\n    <ca_store>x</ca_store>\n  </active-response>\n</ossec_config>\n",
			"<active-response>\n    <disabled>yes</disabled>\n    <ca_store>"},
		"no block":    {"<ossec_config><client/></ossec_config>\n", "  <active-response>\n    <disabled>yes</disabled>\n  </active-response>\n</ossec_config>"},
		"two configs": {"<ossec_config>a</ossec_config>\n<ossec_config>b</ossec_config>\n", "b  <!-- ServerNest"},
	} {
		got, err := wazuhNoActiveResponse([]byte(tc.in))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !strings.Contains(string(got), tc.want) || strings.Contains(string(got), "<disabled>no</disabled>") {
			t.Errorf("%s: got\n%s", name, got)
		}
		again, _ := wazuhNoActiveResponse(got)
		if string(again) != string(got) {
			t.Errorf("%s: not stable on a second run:\n%s", name, again)
		}
	}
	// A manager's response rule (with a <command>) is not the agent's switch and is left alone.
	rule := "<ossec_config>\n  <active-response>\n    <disabled>no</disabled>\n    <command>firewall-drop</command>\n  </active-response>\n</ossec_config>\n"
	got, _ := wazuhNoActiveResponse([]byte(rule))
	if !strings.Contains(string(got), "<command>firewall-drop</command>\n  </active-response>") || strings.Count(string(got), "<active-response>") != 2 {
		t.Errorf("manager rule changed or no agent switch added:\n%s", got)
	}
	if _, err := wazuhNoActiveResponse([]byte("<ossec_config>")); err == nil {
		t.Error("a cut-off file was accepted")
	}
}

// Joining a Wazuh server keeps ossec.conf as Wazuh installs it (root:wazuh 0660). Agent 0.52.0
// wrote a new root:root file there and wazuh-agentd could no longer read it (servernest.io#522).
func TestWazuhInstallKeepsOssecConfModeAndOwnerWriter(t *testing.T) {
	t.Run("mode", func(t *testing.T) {
		f, e := newFakeSys(t, false, false)
		f.users["root"], f.users["wazuh"] = true, true
		mustWrite(t, e.path(wazuhConf), wazuhAgentDefaultConf)
		if err := os.Chmod(e.path(wazuhConf), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := e.wazuhConfigure("203.0.113.10", nil); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Lstat(e.path(wazuhConf))
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != wazuhConfMode {
			t.Fatalf("ossec.conf after a join: %v %v, want a regular %v file", fi.Mode(), err, wazuhConfMode)
		}
	})
	// Every write of ossec.conf goes through the root:wazuh writer, never writeAtomic or os.WriteFile
	// (those leave root:root and Wazuh stops).
	t.Run("writer", func(t *testing.T) {
		files, _ := filepath.Glob("*.go")
		bad := regexp.MustCompile(`(writeAtomic|os\.WriteFile)\(\s*e\.path\(wazuhConf\)`)
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			b, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if loc := bad.FindIndex(b); loc != nil {
				t.Errorf("%s writes ossec.conf without the root:wazuh owner: %s", name, b[loc[0]:loc[1]])
			}
		}
	})
}
