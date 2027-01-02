// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"servernest.io/agent/internal/ops"
)

// Wazuh alert emails through the customer's own mail server (servernest.io#439).
//
// Wazuh's own mailer can't log in or use TLS. The server's sending mail (servernest.io#179) already
// does: Postfix on 127.0.0.1 only, through the customer's email provider, password sealed to this
// server, TLS with a checked certificate. So Wazuh just hands its emails to that Postfix; this file
// only writes Wazuh's part, from a fixed template with checked addresses.
//
// When the sending mail stops, or mail waits in the queue with an error, the status says "failing"
// and ServerNest emails the alerts itself again until it works.

const (
	wazuhMailConf    = wazuhKeepDir + "/mail.json"
	wazuhMailStart   = "<!-- ServerNest: alert emails through your own mail server (servernest.io#439). Changes here are overwritten. -->"
	wazuhMailEnd     = "<!-- ServerNest: end of alert emails -->"
	wazuhMailMaxTo   = 20
	wazuhMailPerHour = 12
)

// wazuhMail is what is kept and reported: no password, that stays with the sending mail.
type wazuhMail struct {
	From  string   `json:"from"`
	To    []string `json:"to"`
	Level int      `json:"level"`
}

func (m wazuhMail) check() error {
	if !mailValidAddress(m.From) {
		return errors.New("the from address is not a valid email address")
	}
	if len(m.To) == 0 || len(m.To) > wazuhMailMaxTo {
		return fmt.Errorf("choose 1 to %d people to get the emails", wazuhMailMaxTo)
	}
	seen := map[string]bool{}
	for _, t := range m.To {
		if !mailValidAddress(t) {
			return fmt.Errorf("%q is not a valid email address", t)
		}
		if seen[t] {
			return fmt.Errorf("%q is listed twice", t)
		}
		seen[t] = true
	}
	if m.Level < 3 || m.Level > 15 {
		return errors.New("the alert level must be 3 to 15")
	}
	return nil
}

// wazuhMailBlock is a second ossec_config block that turns Wazuh's email on, to the local Postfix.
// Addresses passed mailValidAddress, so they hold no XML characters.
func wazuhMailBlock(m wazuhMail) string {
	var b strings.Builder
	b.WriteString(wazuhMailStart + "\n<ossec_config>\n  <global>\n    <email_notification>yes</email_notification>\n")
	b.WriteString("    <smtp_server>127.0.0.1</smtp_server>\n    <email_from>" + m.From + "</email_from>\n")
	for _, t := range m.To {
		b.WriteString("    <email_to>" + t + "</email_to>\n")
	}
	b.WriteString("    <email_maxperhour>" + strconv.Itoa(wazuhMailPerHour) + "</email_maxperhour>\n  </global>\n")
	b.WriteString("  <alerts>\n    <email_alert_level>" + strconv.Itoa(m.Level) + "</email_alert_level>\n  </alerts>\n</ossec_config>\n" + wazuhMailEnd + "\n")
	return b.String()
}

// Wazuh's own email lines elsewhere in ossec.conf. While ours are on they are hidden in a marked
// comment, because wazuh-control won't start the mailer when any "<email_notification>no<" is left,
// and every <email_to> counts: the default file sends to recipient@example.wazuh.com. Turning ours
// off puts back exactly what was there. Base64 keeps the hidden line safe inside a comment.
var wazuhMailOwnLine = regexp.MustCompile(`^\s*<(email_notification|smtp_server|email_from|email_to|email_reply_to|email_maxperhour|email_idsname|email_log_source|email_alert_level)>[^<]*</[a-z_]+>\s*$`)

const wazuhMailHidden = "<!-- ServerNest (servernest.io#439) hid: "

// wazuhMailConfText puts our block into ossec.conf ("" removes it). It goes right before the
// self-watch block when there is one, which always stays last, so the two never swap places.
func wazuhMailConfText(conf, block string) string {
	if i := strings.Index(conf, wazuhMailStart); i >= 0 {
		if j := strings.Index(conf[i:], wazuhMailEnd); j >= 0 {
			rest := strings.TrimLeft(conf[i+j+len(wazuhMailEnd):], "\n")
			conf = strings.TrimRight(conf[:i], "\n") + "\n\n" + rest
		}
	}
	lines := strings.Split(conf, "\n")
	section := ""
	for n, l := range lines {
		t := strings.TrimSpace(l)
		if v, ok := strings.CutPrefix(t, wazuhMailHidden); ok {
			if raw, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(v, " -->")); err == nil && wazuhMailOwnLine.Match(raw) {
				lines[n] = string(raw)
				l, t = lines[n], strings.TrimSpace(lines[n])
			}
		}
		switch t {
		case "<global>", "<alerts>":
			section = t
			continue
		case "</global>", "</alerts>":
			section = ""
			continue
		}
		if block != "" && section != "" && wazuhMailOwnLine.MatchString(l) {
			indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
			lines[n] = indent + wazuhMailHidden + base64.StdEncoding.EncodeToString([]byte(l)) + " -->"
		}
	}
	conf = strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"
	if block == "" {
		return conf
	}
	if i := strings.Index(conf, wazuhSelfWatchStart); i >= 0 {
		return strings.TrimRight(conf[:i], "\n") + "\n\n" + block + "\n" + conf[i:]
	}
	return conf + "\n" + block
}

// wazuhMailFile is ossec.conf with or without our block, as one managed file: written, the manager
// restarted, and the old file put back when it doesn't come up.
func wazuhMailFile(block string) wazuhHardFile {
	return wazuhHardFile{path: wazuhConf, owner: "root", mode: 0o660, service: "wazuh-manager",
		want: func(old string) string { return wazuhMailConfText(old, block) }}
}

func (e *AppEnv) wazuhMailLoad() (wazuhMail, bool) {
	var m wazuhMail
	b, err := os.ReadFile(e.path(wazuhMailConf))
	if err != nil || json.Unmarshal(b, &m) != nil || m.check() != nil {
		return wazuhMail{}, false
	}
	return m, true
}

// wazuhMailReady says why the server's sending mail can't carry Wazuh's emails, or "".
func (e *AppEnv) wazuhMailReady(ctx context.Context) string {
	st := e.mailLoad()
	switch {
	case !e.mailInstalled() || !st.Managed:
		return "Set up sending mail on this server first, with your email provider."
	case st.Settings.Mode != "relay" || !st.HasPassword:
		return "Sending mail on this server must use your email provider (its server, user name and password)."
	case !e.mailUnit(ctx, "is-active"):
		return "Sending mail on this server is turned off."
	}
	return ""
}

// wazuhMailSet sends Wazuh's alert emails through the server's sending mail, or changes who gets them.
func (e *AppEnv) wazuhMailSet(ctx context.Context, op *ops.Operation) (any, error) {
	var m wazuhMail
	if err := strictPayload(op, &m); err != nil {
		return nil, err
	}
	if err := m.check(); err != nil {
		return nil, err
	}
	if !e.wazuhIsServer() {
		return nil, errors.New("this server is not a Wazuh server")
	}
	if why := e.wazuhMailReady(ctx); why != "" {
		return nil, errors.New(why)
	}
	if err := e.wazuhHardApply(ctx, wazuhMailFile(wazuhMailBlock(m))); err != nil {
		return nil, err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(e.path(wazuhKeepDir), 0o700); err != nil {
		return nil, err
	}
	if err := writeAtomic(e.path(wazuhMailConf), string(b)+"\n", 0o600); err != nil {
		return nil, err
	}
	return e.wazuhStatus(ctx), nil
}

// wazuhMailOff turns Wazuh's own emails off again; ServerNest sends the alerts. Sending mail stays.
func (e *AppEnv) wazuhMailOff(ctx context.Context, op *ops.Operation) (any, error) {
	if err := emptyPayload(op); err != nil {
		return nil, err
	}
	if !e.wazuhIsServer() {
		return nil, errors.New("this server is not a Wazuh server")
	}
	if err := e.wazuhHardApply(ctx, wazuhMailFile("")); err != nil {
		return nil, err
	}
	if err := os.Remove(e.path(wazuhMailConf)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return e.wazuhStatus(ctx), nil
}

// wazuhMailStatus is what the card shows; nil when Wazuh's emails are off. "failing" means
// emails can't go out now, and then ServerNest sends the alerts itself.
func (e *AppEnv) wazuhMailStatus(ctx context.Context) map[string]any {
	m, ok := e.wazuhMailLoad()
	if !ok {
		return nil
	}
	st := map[string]any{"from": m.From, "to": m.To, "level": m.Level, "failing": false, "error": ""}
	if b, err := os.ReadFile(e.path(wazuhConf)); err != nil || !strings.Contains(string(b), wazuhMailBlock(m)) {
		st["failing"], st["error"] = true, "Wazuh's email settings were changed on the server. Save them again here."
		return st
	}
	if why := e.wazuhMailReady(ctx); why != "" {
		st["failing"], st["error"] = true, why
		return st
	}
	q := e.mailQueue()
	if reasons, _ := q["reasons"].([]string); len(reasons) > 0 {
		st["failing"], st["error"] = true, "Emails are waiting to be sent: "+reasons[0]
	}
	return st
}
