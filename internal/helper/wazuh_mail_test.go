// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"servernest.io/agent/internal/ops"
)

// mailServer is a Wazuh server whose sending mail (servernest.io#179) goes through a provider.
func mailServer(t *testing.T, relay bool) (*fakeSys, *AppEnv, *bool) {
	t.Helper()
	f, e := hardenServer(t, wazuhAPIYMLText)
	active := true
	run := e.Run
	e.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "systemctl" && strings.Join(args, " ") == "is-active postfix" {
			if active {
				return "active\n", nil
			}
			return "inactive\n", os.ErrInvalid
		}
		return run(ctx, name, args...)
	}
	mustWrite(t, e.path(postfixBin), "")
	st := mailState{Managed: true, Settings: mailSettings{Mode: "direct"}}
	if relay {
		st = mailState{Managed: true, HasPassword: true, Settings: mailSettings{Mode: "relay", RelayHost: "smtp.example.com", RelayPort: 587, RelayUser: "alerts@example.com"}}
	}
	b, _ := json.Marshal(st)
	mustWrite(t, e.mailStateFile(), string(b))
	return f, e, &active
}

// wazuhDefaultGlobal is the email part of Wazuh's own ossec.conf as the package ships it.
const wazuhDefaultGlobal = `<ossec_config>
  <global>
    <jsonout_output>yes</jsonout_output>
    <email_notification>no</email_notification>
    <smtp_server>smtp.example.wazuh.com</smtp_server>
    <email_from>wazuh@example.wazuh.com</email_from>
    <email_to>recipient@example.wazuh.com</email_to>
    <email_maxperhour>12</email_maxperhour>
    <email_log_source>alerts.log</email_log_source>
  </global>
  <alerts>
    <log_alert_level>3</log_alert_level>
    <email_alert_level>12</email_alert_level>
  </alerts>
  <email_alerts>
    <email_to>team@example.com</email_to>
    <level>10</level>
  </email_alerts>
</ossec_config>
`

func TestWazuhMailHidesWazuhsOwnEmailLinesAndPutsThemBack(t *testing.T) {
	orig := wazuhSelfWatch(wazuhDefaultGlobal)
	on := wazuhMailConfText(orig, wazuhMailBlock(wazuhMail{From: "w@example.com", To: []string{"a@example.com"}, Level: 10}))
	head := on[:strings.Index(on, wazuhMailStart)]
	for _, gone := range []string{"<email_notification>no<", "recipient@example.wazuh.com", "smtp.example.wazuh.com", "<email_alert_level>12<", "<email_log_source>"} {
		if strings.Contains(head, gone) {
			t.Errorf("still active: %q", gone)
		}
	}
	for _, kept := range []string{"<jsonout_output>yes</jsonout_output>", "<log_alert_level>3</log_alert_level>", "<email_to>team@example.com</email_to>"} {
		if !strings.Contains(head, kept) {
			t.Errorf("lost: %q", kept)
		}
	}
	if again := wazuhMailConfText(on, wazuhMailBlock(wazuhMail{From: "w@example.com", To: []string{"a@example.com"}, Level: 10})); again != on {
		t.Fatalf("not stable:\n%s", again)
	}
	if off := wazuhMailConfText(on, ""); off != orig {
		t.Fatalf("not put back exactly:\n%s", off)
	}
	// A hidden line that was tampered with into something else is not put back.
	bad := strings.Replace(on, wazuhMailHidden, wazuhMailHidden+"PGNvbW1hbmQ+", 1)
	if strings.Contains(wazuhMailConfText(bad, ""), "<command>") {
		t.Fatal("a tampered hidden line was put back")
	}
}

func mailOp(v any) *ops.Operation {
	b, _ := json.Marshal(v)
	return &ops.Operation{Payload: b}
}

var okMail = map[string]any{"from": "wazuh@example.com", "to": []string{"a@example.com", "b@example.org"}, "level": 10}

func TestWazuhMailTurnsWazuhsEmailOnThroughTheLocalMailProgram(t *testing.T) {
	f, e, _ := mailServer(t, true)
	before := e.wazuhHardening()
	if _, err := e.wazuhMailSet(context.Background(), mailOp(okMail)); err != nil {
		t.Fatal(err)
	}
	conf, _ := os.ReadFile(e.path(wazuhConf))
	got := string(conf)
	for _, want := range []string{"<email_notification>yes</email_notification>", "<smtp_server>127.0.0.1</smtp_server>",
		"<email_from>wazuh@example.com</email_from>", "<email_to>a@example.com</email_to>", "<email_to>b@example.org</email_to>",
		"<email_maxperhour>12</email_maxperhour>", "<email_alert_level>10</email_alert_level>"} {
		if !strings.Contains(got, want) {
			t.Errorf("ossec.conf is missing %q", want)
		}
	}
	// Still valid XML (Wazuh reads several ossec_config blocks), and the self-watch stays current and last.
	d := xml.NewDecoder(strings.NewReader("<r>" + got + "</r>"))
	for {
		if _, err := d.Token(); err != nil {
			if err.Error() != "EOF" {
				t.Fatalf("not valid XML: %v", err)
			}
			break
		}
	}
	if after := e.wazuhHardening(); after["self_watch"] != before["self_watch"] || !after["self_watch"] {
		t.Fatalf("self-watch changed: %v -> %v", before, after)
	}
	if !strings.HasSuffix(strings.TrimRight(got, "\n"), wazuhSelfWatchEnd) {
		t.Fatal("the self-watch block is no longer last")
	}
	if !ranCmd(f.calls, "systemctl restart wazuh-manager") {
		t.Fatal("Wazuh was not restarted")
	}
	if fi, _ := os.Stat(e.path(wazuhMailConf)); fi == nil || fi.Mode().Perm() != 0o600 {
		t.Fatal("the settings are not kept root-only")
	}
	st := e.wazuhMailStatus(context.Background())
	if st == nil || st["failing"] != false || st["from"] != "wazuh@example.com" {
		t.Fatalf("status = %v", st)
	}
	// Saving the same again changes nothing and restarts nothing.
	f.calls = nil
	if _, err := e.wazuhMailSet(context.Background(), mailOp(okMail)); err != nil {
		t.Fatal(err)
	}
	if ranCmd(f.calls, "systemctl restart wazuh-manager") {
		t.Fatal("restarted although nothing changed")
	}
	if again, _ := os.ReadFile(e.path(wazuhConf)); string(again) != got {
		t.Fatal("saving twice changed the file")
	}
	// Turning it off gives back the file without our block, and the status is gone.
	if _, err := e.wazuhMailOff(context.Background(), mailOp(map[string]any{})); err != nil {
		t.Fatal(err)
	}
	if off, _ := os.ReadFile(e.path(wazuhConf)); strings.Contains(string(off), "email_notification") || string(off) != wazuhSelfWatch("<ossec_config>\n</ossec_config>\n") {
		t.Fatalf("not back as it was:\n%s", off)
	}
	if e.wazuhMailStatus(context.Background()) != nil {
		t.Fatal("status after turning it off")
	}
}

func TestWazuhMailNeedsTheServersSendingMailWithAProvider(t *testing.T) {
	_, e, _ := mailServer(t, false)
	if _, err := e.wazuhMailSet(context.Background(), mailOp(okMail)); err == nil || !strings.Contains(err.Error(), "email provider") {
		t.Fatalf("direct sending was accepted: %v", err)
	}
	_ = os.Remove(e.mailStateFile())
	if _, err := e.wazuhMailSet(context.Background(), mailOp(okMail)); err == nil || !strings.Contains(err.Error(), "Set up sending mail") {
		t.Fatalf("no sending mail was accepted: %v", err)
	}
	if b, _ := os.ReadFile(e.path(wazuhConf)); strings.Contains(string(b), "email_notification") {
		t.Fatal("ossec.conf changed on a refusal")
	}
}

func TestWazuhMailRefusals(t *testing.T) {
	_, e, _ := mailServer(t, true)
	for name, p := range map[string]any{
		"xml in from":    map[string]any{"from": "a<b>@example.com", "to": []string{"a@example.com"}, "level": 10},
		"xml in to":      map[string]any{"from": "w@example.com", "to": []string{"</email_to><x>@example.com"}, "level": 10},
		"no one":         map[string]any{"from": "w@example.com", "to": []string{}, "level": 10},
		"twice":          map[string]any{"from": "w@example.com", "to": []string{"a@example.com", "a@example.com"}, "level": 10},
		"level too low":  map[string]any{"from": "w@example.com", "to": []string{"a@example.com"}, "level": 1},
		"level too high": map[string]any{"from": "w@example.com", "to": []string{"a@example.com"}, "level": 16},
		"unknown field":  map[string]any{"from": "w@example.com", "to": []string{"a@example.com"}, "level": 10, "smtp_server": "evil.example"},
		"newline":        map[string]any{"from": "w@example.com\n", "to": []string{"a@example.com"}, "level": 10},
	} {
		if _, err := e.wazuhMailSet(context.Background(), mailOp(p)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	many := make([]string, wazuhMailMaxTo+1)
	for i := range many {
		many[i] = "a" + strings.Repeat("x", i) + "@example.com"
	}
	if _, err := e.wazuhMailSet(context.Background(), mailOp(map[string]any{"from": "w@example.com", "to": many, "level": 10})); err == nil {
		t.Error("too many people were accepted")
	}
}

func TestWazuhMailIsFailingWhenMailCantGoOut(t *testing.T) {
	_, e, active := mailServer(t, true)
	if _, err := e.wazuhMailSet(context.Background(), mailOp(okMail)); err != nil {
		t.Fatal(err)
	}
	// Mail waiting with an error from the provider.
	mustWrite(t, e.path(filepath.Join(postfixSpool, "defer", "A", "ABC123")), "reason=SASL authentication failed\n")
	if st := e.wazuhMailStatus(context.Background()); st["failing"] != true || !strings.Contains(st["error"].(string), "SASL authentication failed") {
		t.Fatalf("status = %v", st)
	}
	_ = os.RemoveAll(e.path(filepath.Join(postfixSpool, "defer")))
	*active = false
	if st := e.wazuhMailStatus(context.Background()); st["failing"] != true || !strings.Contains(st["error"].(string), "turned off") {
		t.Fatalf("status = %v", st)
	}
	*active = true
	// Someone changed Wazuh's email settings by hand: failing, so ServerNest emails again.
	b, _ := os.ReadFile(e.path(wazuhConf))
	mustWrite(t, e.path(wazuhConf), strings.Replace(string(b), "<email_to>b@example.org</email_to>\n", "", 1))
	if st := e.wazuhMailStatus(context.Background()); st["failing"] != true {
		t.Fatalf("status = %v", st)
	}
}

func TestWazuhMailRestartFailurePutsTheOldFileBack(t *testing.T) {
	f, e, _ := mailServer(t, true)
	before, _ := os.ReadFile(e.path(wazuhConf))
	f.fail = "systemctl restart wazuh-manager"
	if _, err := e.wazuhMailSet(context.Background(), mailOp(okMail)); err == nil {
		t.Fatal("a failed restart was reported as done")
	}
	if after, _ := os.ReadFile(e.path(wazuhConf)); string(after) != string(before) {
		t.Fatal("the old ossec.conf was not put back")
	}
	if _, err := os.Stat(e.path(wazuhMailConf)); err == nil {
		t.Fatal("settings were saved after a failure")
	}
}
