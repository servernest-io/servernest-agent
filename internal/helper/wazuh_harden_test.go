// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"os"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

func TestWazuhAPIYMLIsHardened(t *testing.T) {
	for _, want := range []string{"host: ['127.0.0.1']", "max_login_attempts: 20", "block_time: 300",
		"localfile:\n      allow: no", "wodle_command:\n      allow: no", "ssl_protocol: auto"} {
		if !strings.Contains(wazuhAPIYMLText, want) {
			t.Errorf("api.yaml is missing %q", want)
		}
	}
	for _, bad := range []string{"0.0.0.0", "tlsv1\n", "tlsv1.1", "cors", "run_as: true"} {
		if strings.Contains(wazuhAPIYMLText, bad) {
			t.Errorf("api.yaml has %q", bad)
		}
	}
}

func hardenServer(t *testing.T, apiYML string) (*fakeSys, *AppEnv) {
	t.Helper()
	api := &fakeConnectAPI{}
	e := connectServer(t, api)
	f := &fakeSys{}
	run := e.Run
	e.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		f.calls = append(f.calls, name+" "+strings.Join(args, " "))
		if f.fail != "" && strings.HasPrefix(name+" "+strings.Join(args, " "), f.fail) {
			return "failed", os.ErrInvalid
		}
		return run(ctx, name, args...)
	}
	e.Lookup = func(string) (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	if apiYML != "" {
		mustWrite(t, e.path(wazuhAPIConf), apiYML)
	}
	mustWrite(t, e.path(wazuhIndexerYML), wazuhIndexerYMLText)
	mustWrite(t, e.path(wazuhDashYML), wazuhDashYMLText(false))
	mustWrite(t, e.path(wazuhConf), wazuhSelfWatch("<ossec_config>\n</ossec_config>\n"))
	return f, e
}

func TestWazuhServerHardenUpdatesOnce(t *testing.T) {
	old := "host: ['127.0.0.1']\nport: 55000\n"
	f, e := hardenServer(t, old)
	if e.wazuhHardening()["api_limits"] {
		t.Fatal("old settings count as current")
	}
	if _, err := e.wazuhServerHarden(context.Background(), &ops.Operation{Payload: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(e.path(wazuhAPIConf)); string(b) != wazuhAPIYMLText || !e.wazuhHardening()["api_limits"] {
		t.Fatalf("api.yaml = %s", b)
	}
	if !ranCmd(f.calls, "systemctl restart wazuh-manager") {
		t.Fatalf("not restarted: %q", f.calls)
	}
	// Already current: no restart (it would disconnect every machine for nothing).
	f.calls = nil
	if _, err := e.wazuhServerHarden(context.Background(), &ops.Operation{Payload: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if ranCmd(f.calls, "systemctl restart wazuh-manager") {
		t.Fatalf("restarted although nothing changed: %q", f.calls)
	}
}

func TestWazuhServerHardenPutsTheOldFileBack(t *testing.T) {
	old := "host: ['127.0.0.1']\nport: 55000\n"
	f, e := hardenServer(t, old)
	f.fail = "systemctl restart wazuh-manager"
	if _, err := e.wazuhServerHarden(context.Background(), &ops.Operation{Payload: json.RawMessage(`{}`)}); err == nil || !strings.Contains(err.Error(), "old ones are back") {
		t.Fatalf("got %v", err)
	}
	if b, _ := os.ReadFile(e.path(wazuhAPIConf)); string(b) != old {
		t.Fatalf("api.yaml not put back: %s", b)
	}
	if _, err := e.wazuhServerHarden(context.Background(), &ops.Operation{Payload: json.RawMessage(`{"x":1}`)}); err == nil {
		t.Fatal("a payload was accepted")
	}
}

func ranCmd(calls []string, prefix string) bool {
	for _, c := range calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func TestWazuhNoRemoteCommands(t *testing.T) {
	f, e := newFakeSys(t, false, false)
	f.users["root"], f.users["wazuh"] = true, true
	mustWrite(t, e.path(wazuhLocalOptions), "# mine\nagent.debug=1\nlogcollector.remote_commands=1\nsca.remote_commands = 1\n")
	for i := 0; i < 2; i++ { // twice: the same file, no duplicates
		if err := e.wazuhNoRemoteCommands(); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(e.path(wazuhLocalOptions))
	got := string(b)
	for _, want := range []string{"# mine\n", "agent.debug=1\n", "logcollector.remote_commands=0\n", "wazuh_command.remote_commands=0\n", "sca.remote_commands=0\n"} {
		if strings.Count(got, want) != 1 {
			t.Errorf("want %q once in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "=1\nlog") || strings.Contains(got, "remote_commands=1") || strings.Contains(got, "remote_commands = 1") {
		t.Errorf("a remote command option is still on:\n%s", got)
	}
	// Written by wazuhConfigure on every agent install, with or without a password.
	_ = os.Remove(e.path(wazuhLocalOptions))
	mustWrite(t, e.path(wazuhConf), "<ossec_config><client><server><address>MANAGER_IP</address></server></client></ossec_config>")
	if err := e.wazuhConfigure("203.0.113.10", nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(e.path(wazuhLocalOptions)); !strings.Contains(string(b), "logcollector.remote_commands=0") {
		t.Fatalf("install did not write the options:\n%s", b)
	}
}

func TestWazuhTLSSettings(t *testing.T) {
	for name, text := range map[string]string{"indexer": wazuhIndexerYMLText, "dashboard": wazuhDashYMLText(true), "api": wazuhAPIYMLText} {
		for _, bad := range []string{"-SHA\"", "-SHA:", "-SHA,", "CBC", ":DHE-", "\"DHE-", "_WITH_AES_128_CBC", "TLSv1.1", "TLSv1\""} {
			if strings.Contains(text, bad) {
				t.Errorf("%s settings allow %q", name, bad)
			}
		}
		if !strings.Contains(text, "GCM") {
			t.Errorf("%s settings name no modern cipher", name)
		}
	}
	if !strings.Contains(wazuhDashYMLText(false), "\nserver.host: 127.0.0.1\n") || !strings.Contains(wazuhDashYMLText(true), "\nserver.host: 0.0.0.0\n") {
		t.Fatal("the dashboard address line changed: wazuhHardItems looks for it")
	}
}

func TestWazuhServerHardenTLSKeepsTheDashboardAddressAndRollsBack(t *testing.T) {
	old := wazuhAPIComeback
	wazuhAPIComeback = 10 * time.Millisecond
	t.Cleanup(func() { wazuhAPIComeback = old })
	_, e := hardenServer(t, wazuhAPIYMLText)
	// A dashboard reachable from the listed addresses, from before the cipher settings.
	pub := strings.Replace(wazuhDashYMLText(true), "server.ssl.supportedProtocols", "x.old", 1)
	mustWrite(t, e.path(wazuhDashYML), pub)
	if h := e.wazuhHardening(); h["tls"] || !h["api_limits"] {
		t.Fatalf("hardening = %v", h)
	}
	if want := wazuhHardItems()["tls"][1].want(pub); want != wazuhDashYMLText(true) {
		t.Fatal("the update would move the dashboard back to the SSH tunnel")
	}
	// Nothing listens on the dashboard port in a test: the old file must come back.
	if _, err := e.wazuhServerHarden(context.Background(), &ops.Operation{Payload: json.RawMessage(`{}`)}); err == nil || !strings.Contains(err.Error(), "old ones are back") {
		t.Fatalf("got %v", err)
	}
	if b, _ := os.ReadFile(e.path(wazuhDashYML)); string(b) != pub {
		t.Fatalf("dashboard settings not put back:\n%s", b)
	}
}

func TestWazuhSelfWatch(t *testing.T) {
	base := "<ossec_config>\n  <global/>\n</ossec_config>\n"
	once := wazuhSelfWatch(base)
	if !strings.HasPrefix(once, base) || strings.Count(once, wazuhSelfWatchStart) != 1 {
		t.Fatalf("block not added once:\n%s", once)
	}
	if again := wazuhSelfWatch(once); again != once {
		t.Fatalf("not stable:\n%s", again)
	}
	// An older block is replaced, text after it kept.
	old := base + "\n" + wazuhSelfWatchStart + "\n<ossec_config>old</ossec_config>\n" + wazuhSelfWatchEnd + "\n<!-- mine -->\n"
	got := wazuhSelfWatch(old)
	if strings.Contains(got, "old</ossec_config>") || !strings.Contains(got, "<!-- mine -->") || strings.Count(got, wazuhSelfWatchStart) != 1 {
		t.Fatalf("old block not replaced:\n%s", got)
	}
	for _, want := range []string{"/var/ossec/etc/ossec.conf", "/var/ossec/etc/client.keys", "/var/ossec/api/configuration", "/etc/wazuh-indexer", `realtime="yes"`, `report_changes="no"`} {
		if !strings.Contains(once, want) {
			t.Errorf("missing %q", want)
		}
	}
	// Well-formed when wrapped (Wazuh reads the file as several top-level blocks).
	d := xml.NewDecoder(strings.NewReader("<root>" + once + "</root>"))
	for {
		if _, err := d.Token(); err != nil {
			if err.Error() != "EOF" {
				t.Fatalf("not well-formed: %v", err)
			}
			break
		}
	}
	// Part of the security settings: an ossec.conf without it is out of date.
	_, e := hardenServer(t, wazuhAPIYMLText)
	mustWrite(t, e.path(wazuhConf), base)
	if e.wazuhHardening()["self_watch"] {
		t.Fatal("no block counts as current")
	}
	mustWrite(t, e.path(wazuhConf), once)
	if h := e.wazuhHardening(); !h["self_watch"] || !h["tls"] || !h["api_limits"] {
		t.Fatalf("hardening = %v", h)
	}
}
