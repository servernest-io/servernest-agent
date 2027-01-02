// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

func TestMailValidate(t *testing.T) {
	relay := mailSettings{Mode: "relay", RelayHost: "smtp.resend.com", RelayPort: 465, RelayUser: "resend"}
	tests := []struct {
		name string
		s    mailSettings
		ok   bool
	}{
		{"direct", mailSettings{Mode: "direct"}, true},
		{"direct with domain", mailSettings{Mode: "direct", SenderDomain: "example.com"}, true},
		{"relay", relay, true},
		{"relay with email user", mailSettings{Mode: "relay", RelayHost: "smtp.gmail.com", RelayPort: 587, RelayUser: "me+x@example.com"}, true},
		{"no mode", mailSettings{}, false},
		{"other mode", mailSettings{Mode: "receive"}, false},
		{"direct with relay host", mailSettings{Mode: "direct", RelayHost: "smtp.resend.com"}, false},
		{"relay ip", mailSettings{Mode: "relay", RelayHost: "10.0.0.1", RelayPort: 587, RelayUser: "a"}, false},
		{"relay upper case", mailSettings{Mode: "relay", RelayHost: "SMTP.example.com", RelayPort: 587, RelayUser: "a"}, false},
		{"relay newline", mailSettings{Mode: "relay", RelayHost: "smtp.example.com\nrelayhost", RelayPort: 587, RelayUser: "a"}, false},
		{"relay bad port", mailSettings{Mode: "relay", RelayHost: "smtp.example.com", RelayPort: 22, RelayUser: "a"}, false},
		{"relay colon user", mailSettings{Mode: "relay", RelayHost: "smtp.example.com", RelayPort: 587, RelayUser: "a:b"}, false},
		{"relay space user", mailSettings{Mode: "relay", RelayHost: "smtp.example.com", RelayPort: 587, RelayUser: "a b"}, false},
		{"relay no user", mailSettings{Mode: "relay", RelayHost: "smtp.example.com", RelayPort: 587}, false},
		{"bad domain", mailSettings{Mode: "direct", SenderDomain: "example"}, false},
		{"domain injection", mailSettings{Mode: "direct", SenderDomain: "example.com\ninet_interfaces = all"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := mailValidate(tc.s); (err == nil) != tc.ok {
				t.Errorf("mailValidate(%+v) = %v, want ok %v", tc.s, err, tc.ok)
			}
		})
	}
}

func TestMailValidAddressAndPassword(t *testing.T) {
	for a, want := range map[string]bool{"me@example.com": true, "a.b+c@mail.example.co.uk": true, "me@localhost": false,
		"me@example.com>": false, "<me@example.com": false, ".me@example.com": false, "a..b@example.com": false,
		"me@example.com\r\nRCPT TO:<x@y.com>": false, "": false, "@example.com": false} {
		if got := mailValidAddress(a); got != want {
			t.Errorf("mailValidAddress(%q) = %v, want %v", a, got, want)
		}
	}
	for p, want := range map[string]bool{"secret pass": true, "s": true, "": false, " lead": false, "trail ": false,
		"a\nb": false, "a\x00b": false, strings.Repeat("x", 257): false} {
		if got := mailValidPassword([]byte(p)); got != want {
			t.Errorf("mailValidPassword(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestMailLocalOnly(t *testing.T) {
	for v, want := range map[string]bool{"loopback-only": true, "localhost": true, "127.0.0.1, [::1]": true, "127.0.0.1 ::1": true,
		"": false, "all": false, "$myhostname, localhost": false, "0.0.0.0": false, "localhost, 203.0.113.5": false} {
		if got := mailLocalOnly(v); got != want {
			t.Errorf("mailLocalOnly(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestMainCfParseAndSet(t *testing.T) {
	in := `# See /usr/share/postfix/main.cf.dist
smtpd_banner = $myhostname ESMTP
inet_interfaces = all
mydestination = $myhostname,
    localhost.$mydomain,
	localhost
#relayhost = [old]:25
relayhost = [old.example.com]:25
inet_interfaces = localhost
`
	m := mainCfParse(in)
	if m["inet_interfaces"] != "localhost" {
		t.Errorf("inet_interfaces = %q, want the last one, localhost", m["inet_interfaces"])
	}
	if m["mydestination"] != "$myhostname, localhost.$mydomain, localhost" {
		t.Errorf("mydestination = %q", m["mydestination"])
	}
	out := mainCfSet(in, []mailKV{{"inet_interfaces", "loopback-only"}, {"mydestination", "localhost"}, {"relayhost", ""}, {"myorigin", "example.com"}})
	want := `# See /usr/share/postfix/main.cf.dist
smtpd_banner = $myhostname ESMTP
inet_interfaces = loopback-only
mydestination = localhost
#relayhost = [old]:25
relayhost =

# Sending-only mail, managed by ServerNest.
myorigin = example.com
`
	if out != want {
		t.Errorf("mainCfSet() =\n%s\nwant\n%s", out, want)
	}
	// Setting the same values again changes nothing.
	if again := mainCfSet(out, []mailKV{{"inet_interfaces", "loopback-only"}, {"myorigin", "example.com"}}); again != out {
		t.Errorf("mainCfSet() is not stable:\n%s", again)
	}
	if got := mainCfSet("", []mailKV{{"a", "1"}}); got != "\n# Sending-only mail, managed by ServerNest.\na = 1\n" {
		t.Errorf("mainCfSet(empty) = %q", got)
	}
}

func TestMailMainSettings(t *testing.T) {
	get := func(kv []mailKV, k string) string {
		for _, p := range kv {
			if p.Key == k {
				return p.Value
			}
		}
		return "<unset>"
	}
	direct := mailMainSettings(mailSettings{Mode: "direct"}, "/ca")
	for k, want := range map[string]string{"inet_interfaces": "loopback-only", "relayhost": "", "smtp_sasl_auth_enable": "no",
		"smtp_tls_security_level": "may", "myorigin": "$myhostname", "mydestination": "localhost", "smtp_tls_CAfile": "/ca", "default_transport": "smtp"} {
		if got := get(direct, k); got != want {
			t.Errorf("direct %s = %q, want %q", k, got, want)
		}
	}
	relay := mailMainSettings(mailSettings{Mode: "relay", RelayHost: "smtp.resend.com", RelayPort: 465, RelayUser: "resend", SenderDomain: "example.com"}, "/ca")
	for k, want := range map[string]string{"inet_interfaces": "loopback-only", "relayhost": "[smtp.resend.com]:465", "smtp_sasl_auth_enable": "yes",
		"smtp_sasl_password_maps": "texthash:" + mailRelayAuthFile, "smtp_tls_security_level": "secure", "smtp_tls_wrappermode": "yes", "myorigin": "example.com"} {
		if got := get(relay, k); got != want {
			t.Errorf("relay %s = %q, want %q", k, got, want)
		}
	}
	if got := get(mailMainSettings(mailSettings{Mode: "relay", RelayHost: "smtp.resend.com", RelayPort: 587, RelayUser: "resend"}, "/ca"), "smtp_tls_wrappermode"); got != "no" {
		t.Errorf("587 wrappermode = %q, want no", got)
	}
}

func TestMailPackages(t *testing.T) {
	deb := mailParsePackages("postfix install ok installed\nexim4 deinstall ok config-files\nBad;name install ok installed\n\n", false)
	if !reflect.DeepEqual(deb, map[string]bool{"postfix": true}) {
		t.Errorf("dpkg list = %v", deb)
	}
	rpm := mailParsePackages("postfix\npostfix-lmdb\ngpg-pubkey\n$(evil)\n", true)
	if !reflect.DeepEqual(rpm, map[string]bool{"postfix": true, "postfix-lmdb": true, "gpg-pubkey": true}) {
		t.Errorf("rpm list = %v", rpm)
	}
	if got := mailNewPackages(map[string]bool{"a": true}, map[string]bool{"a": true, "postfix-lmdb": true, "postfix": true}); !reflect.DeepEqual(got, []string{"postfix", "postfix-lmdb"}) {
		t.Errorf("mailNewPackages() = %v", got)
	}
}

func TestMailHostname(t *testing.T) {
	for _, tc := range []struct{ configured, kernel, want string }{
		{"", "web1.example.com\n", ""},
		{"mail.example.com", "web1", ""},
		{"$myhostname", "x", ""},
		{"", "web1\n", "web1.localdomain"},
		{"6fd00ed3ea06.8.8.8.8", "6fd00ed3ea06", "6fd00ed3ea06.localdomain"},
		{"", "", "localhost.localdomain"},
		{"bad_name!", "", "localhost.localdomain"},
	} {
		if got := mailHostname(tc.configured, tc.kernel); got != tc.want {
			t.Errorf("mailHostname(%q, %q) = %q, want %q", tc.configured, tc.kernel, got, tc.want)
		}
	}
}

func TestMailDeferReasons(t *testing.T) {
	in := "recipient=a@example.com\noffset=1\nstatus=4.4.1\naction=delayed\nreason=connect to mx.example.com[192.0.2.1]:25: Connection timed out\n\nrecipient=b@example.com\nreason=\x1b[31mevil\n"
	got := mailDeferReasons(in)
	want := []string{"connect to mx.example.com[192.0.2.1]:25: Connection timed out", `\x1b[31mevil`}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("mailDeferReasons() = %q, want %q", got, want)
	}
}

func TestMailDeliveryFromLog(t *testing.T) {
	log := `Nov 15 10:00:00 web postfix/qmgr[1]: 4ABC123: from=<servernest-test@example.com>, size=500, nrcpt=1 (queue active)
Nov 15 10:00:01 web postfix/smtp[2]: 4ABC123: to=<me@example.com>, relay=smtp.resend.com[1.2.3.4]:465, delay=1, status=deferred (connect timed out)
Nov 15 10:00:05 web postfix/smtp[2]: 4ABC123: to=<me@example.com>, relay=smtp.resend.com[1.2.3.4]:465, delay=5, status=sent (250 Ok 0100-abc)
Nov 15 10:00:05 web postfix/smtp[3]: X4ABC123: to=<x@example.com>, relay=none, status=bounced (other message)
`
	if got, want := mailDeliveryFromLog(log, "4ABC123"), (mailDelivery{Status: "sent", Relay: "smtp.resend.com[1.2.3.4]:465", Reason: "250 Ok 0100-abc"}); got != want {
		t.Errorf("mailDeliveryFromLog() = %+v, want %+v", got, want)
	}
	if got := mailDeliveryFromLog(log, "NOPE1"); got.Status != "" {
		t.Errorf("unknown id status = %q, want empty", got.Status)
	}
	bounced := "Nov 15 web postfix/bounce[9]: QID99: to=<a@b.com>, relay=none, status=expired, returned to sender\n"
	if got := mailDeliveryFromLog(bounced, "QID99"); got.Status != "bounced" {
		t.Errorf("expired status = %q, want bounced", got.Status)
	}
}

// mailSys is a fake server for the mail handlers.
type mailSys struct {
	*fakeSys
	env      *AppEnv
	active   bool
	enabled  bool
	pkgs     map[string]bool
	removeOK bool
	journal  string
	inputs   []string
}

func newMailSys(t *testing.T) *mailSys {
	t.Helper()
	f, env := newFakeSys(t, false, false)
	s := &mailSys{fakeSys: f, env: env, pkgs: map[string]bool{}, removeOK: true}
	mk := func(p string) { _ = os.MkdirAll(filepath.Join(f.root, p), 0o755) }
	mk("/usr/sbin")
	mk("/etc/ssl/certs")
	_ = os.WriteFile(filepath.Join(f.root, "/etc/ssl/certs/ca-certificates.crt"), nil, 0o644)
	run := func(_ context.Context, name string, args ...string) (string, error) {
		c := strings.TrimSpace(name + " " + strings.Join(args, " "))
		f.calls = append(f.calls, c)
		if f.fail != "" && strings.HasPrefix(c, f.fail) {
			return "error: test failure", errors.New("exit 1")
		}
		switch {
		case strings.HasPrefix(c, "dpkg-query -W"):
			var b strings.Builder
			for p := range s.pkgs {
				b.WriteString(p + " install ok installed\n")
			}
			b.WriteString("removed-pkg deinstall ok config-files\n")
			return b.String(), nil
		case strings.HasPrefix(c, "apt-get install"):
			for _, p := range args[3:] {
				s.pkgs[p] = true
			}
			s.pkgs["ssl-cert"] = true // brought along
			if s.pkgs["postfix"] {
				mk("/etc/postfix")
				_ = os.WriteFile(filepath.Join(f.root, postfixBin), nil, 0o755)
				_ = os.WriteFile(filepath.Join(f.root, postfixMainCf), []byte("# Debian\ninet_interfaces = loopback-only\ndefault_transport = error\nrelay_transport = error\n"), 0o644)
			}
		case strings.HasPrefix(c, "dpkg --simulate"):
			if !s.removeOK {
				return "dpkg: dependency problems prevent removal of postfix", errors.New("exit 1")
			}
		case strings.HasPrefix(c, "apt-get purge"):
			for _, p := range args[2:] {
				delete(s.pkgs, p)
			}
			_ = os.Remove(filepath.Join(f.root, postfixBin))
		case c == "systemctl is-active postfix":
			if s.active {
				return "active\n", nil
			}
			return "inactive\n", errors.New("exit 3")
		case c == "systemctl is-enabled postfix":
			if s.enabled {
				return "enabled\n", nil
			}
			return "disabled\n", errors.New("exit 1")
		case c == "systemctl enable postfix":
			s.enabled = true
		case c == "systemctl restart postfix":
			s.active = true
		case c == "systemctl stop postfix":
			s.active = false
		case c == "systemctl disable postfix":
			s.enabled = false
		case c == "systemctl disable --now postfix":
			s.active, s.enabled = false, false
		case name == "journalctl":
			return s.journal, nil
		}
		return "", nil
	}
	env.Run, env.RunLarge = run, run
	env.RunInput = func(ctx context.Context, stdin, name string, args ...string) (string, error) {
		s.inputs = append(s.inputs, stdin)
		return run(ctx, name, args...)
	}
	return s
}

func (s *mailSys) op(t *testing.T, typ, payload string) (map[string]any, error) {
	t.Helper()
	h := MailActions(s.env)[typ]
	out, err := h(t.Context(), &ops.Operation{ID: "op_1", Type: typ, Payload: json.RawMessage(payload)})
	if err != nil {
		return nil, err
	}
	m, _ := out.(map[string]any)
	return m, nil
}

func (s *mailSys) mainCf(t *testing.T) map[string]string {
	t.Helper()
	return mainCfParse(s.read(t, postfixMainCf))
}

func (s *mailSys) seal(t *testing.T, secret string) string {
	t.Helper()
	pub, _, err := s.env.boxKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := box.SealAnonymous(nil, []byte(secret), pub, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestMailInstallFresh(t *testing.T) {
	s := newMailSys(t)
	st, err := s.op(t, "mail.status", "{}")
	if err != nil || st["installed"] != false || st["public_key"] == nil {
		t.Fatalf("status before install = %v, %v", st, err)
	}
	out, err := s.op(t, "mail.install", "{}")
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if out["changed"] != true {
		t.Errorf("changed = %v, want true", out["changed"])
	}
	if len(s.inputs) != 1 || !strings.Contains(s.inputs[0], "Local only") {
		t.Errorf("debconf input = %q, want Local only", s.inputs)
	}
	if !slices.Contains(s.calls, "apt-get install -y --no-install-recommends postfix libsasl2-modules") {
		t.Errorf("calls = %v, want postfix installed", s.calls)
	}
	cf := s.mainCf(t)
	if cf["inet_interfaces"] != "loopback-only" || cf["default_transport"] != "smtp" || cf["relayhost"] != "" {
		t.Errorf("main.cf = %v", cf)
	}
	if !s.active || !s.enabled {
		t.Errorf("postfix active %v enabled %v, want both", s.active, s.enabled)
	}
	status := out["status"].(map[string]any)
	if status["managed"] != true || status["local_only"] != true || status["running"] != true {
		t.Errorf("status = %v", status)
	}
	// A second install changes nothing.
	if again, err := s.op(t, "mail.install", "{}"); err != nil || again["changed"] != false {
		t.Errorf("second install = %v, %v", again, err)
	}
}

func TestMailInstallRefusesOtherProgram(t *testing.T) {
	s := newMailSys(t)
	_ = os.WriteFile(filepath.Join(s.root, "/usr/sbin/exim4"), nil, 0o755)
	if _, err := s.op(t, "mail.install", "{}"); err == nil || !strings.Contains(err.Error(), "Exim") {
		t.Fatalf("install with Exim = %v, want refused", err)
	}
	for _, c := range s.calls {
		if strings.HasPrefix(c, "apt-get") {
			t.Errorf("ran %q with another mail program present", c)
		}
	}
}

func TestMailInstallRefusesPublicPostfix(t *testing.T) {
	s := newMailSys(t)
	_ = os.MkdirAll(filepath.Join(s.root, "/etc/postfix"), 0o755)
	_ = os.WriteFile(filepath.Join(s.root, postfixBin), nil, 0o755)
	_ = os.WriteFile(filepath.Join(s.root, postfixMainCf), []byte("inet_interfaces = all\n"), 0o644)
	if _, err := s.op(t, "mail.install", "{}"); err == nil {
		t.Fatal("install over a public Postfix succeeded, want refused")
	}
	if got := s.read(t, postfixMainCf); got != "inet_interfaces = all\n" {
		t.Errorf("main.cf changed to %q", got)
	}
}

func TestMailAdoptAndRestore(t *testing.T) {
	s := newMailSys(t)
	orig := "# openSUSE\ninet_interfaces = localhost\nrelayhost = [mine.example.com]:25\n"
	_ = os.MkdirAll(filepath.Join(s.root, "/etc/postfix"), 0o755)
	_ = os.WriteFile(filepath.Join(s.root, postfixBin), nil, 0o755)
	_ = os.WriteFile(filepath.Join(s.root, postfixMainCf), []byte(orig), 0o644)
	out, err := s.op(t, "mail.install", "{}")
	if err != nil || out["adopted"] != true {
		t.Fatalf("adopt = %v, %v", out, err)
	}
	for _, c := range s.calls {
		if strings.HasPrefix(c, "apt-get") {
			t.Errorf("ran %q while taking over", c)
		}
	}
	if cf := s.mainCf(t); cf["inet_interfaces"] != "loopback-only" || cf["relayhost"] != "" {
		t.Errorf("main.cf after takeover = %v", cf)
	}
	out, err = s.op(t, "mail.uninstall", "{}")
	if err != nil || out["restored"] != true {
		t.Fatalf("uninstall = %v, %v", out, err)
	}
	if got := s.read(t, postfixMainCf); got != orig {
		t.Errorf("main.cf after removal = %q, want the original", got)
	}
	if !s.exists(postfixBin) {
		t.Error("removed a Postfix that ServerNest did not install")
	}
	if s.active || s.enabled {
		t.Errorf("postfix active %v enabled %v, want as before (off)", s.active, s.enabled)
	}
}

func TestMailConfigureRelay(t *testing.T) {
	s := newMailSys(t)
	if _, err := s.op(t, "mail.configure", `{"mode":"direct","relay_host":"","relay_port":0,"relay_user":"","sender_domain":"","sealed_secret":""}`); err == nil {
		t.Error("configure before install succeeded, want refused")
	}
	if _, err := s.op(t, "mail.install", "{}"); err != nil {
		t.Fatal(err)
	}
	relay := `{"mode":"relay","relay_host":"smtp.resend.com","relay_port":587,"relay_user":"resend","sender_domain":"example.com","sealed_secret":%q}`
	if _, err := s.op(t, "mail.configure", strings.Replace(relay, "%q", `""`, 1)); err == nil {
		t.Error("relay without a password succeeded, want refused")
	}
	if _, err := s.op(t, "mail.configure", strings.Replace(relay, "%q", `"bm90IHNlYWxlZA=="`, 1)); err == nil {
		t.Error("relay with an unsealed password succeeded, want refused")
	}
	if _, err := s.op(t, "mail.configure", strings.Replace(relay, "%q", `"`+s.seal(t, "bad\nline")+`"`, 1)); err == nil {
		t.Error("password with a newline succeeded, want refused")
	}
	if _, err := s.op(t, "mail.configure", `{"mode":"relay","relay_host":"smtp.resend.com","relay_port":587,"relay_user":"resend","sender_domain":"","sealed_secret":"","extra":1}`); err == nil {
		t.Error("unknown field accepted")
	}
	out, err := s.op(t, "mail.configure", strings.Replace(relay, "%q", `"`+s.seal(t, "re_secret")+`"`, 1))
	if err != nil {
		t.Fatalf("configure relay: %v", err)
	}
	if b, _ := json.Marshal(out); strings.Contains(string(b), "re_secret") {
		t.Error("the result contains the password")
	}
	pw := filepath.Join(s.root, mailRelayAuthFile)
	if st, err := os.Stat(pw); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("password file = %v, %v; want mode 0600", st, err)
	}
	if got := s.read(t, mailRelayAuthFile); got != "[smtp.resend.com]:587 resend:re_secret\n" {
		t.Errorf("password file = %q", got)
	}
	cf := s.mainCf(t)
	if cf["relayhost"] != "[smtp.resend.com]:587" || cf["smtp_tls_security_level"] != "secure" || cf["myorigin"] != "example.com" || cf["inet_interfaces"] != "loopback-only" {
		t.Errorf("main.cf = %v", cf)
	}
	if !slices.Contains(s.calls, "systemctl reload postfix") {
		t.Error("postfix was not reloaded")
	}
	// Same account, no new password: the saved one stays.
	if _, err := s.op(t, "mail.configure", strings.Replace(relay, "%q", `""`, 1)); err != nil {
		t.Errorf("same account without a password: %v", err)
	}
	if !s.exists(mailRelayAuthFile) {
		t.Error("the saved password was removed")
	}
	// Another account needs its own password.
	if _, err := s.op(t, "mail.configure", `{"mode":"relay","relay_host":"smtp.resend.com","relay_port":587,"relay_user":"other","sender_domain":"","sealed_secret":""}`); err == nil {
		t.Error("another account kept the old password, want refused")
	}
	// Direct sending removes the password.
	if _, err := s.op(t, "mail.configure", `{"mode":"direct","relay_host":"","relay_port":0,"relay_user":"","sender_domain":"","sealed_secret":""}`); err != nil {
		t.Fatal(err)
	}
	if s.exists(mailRelayAuthFile) {
		t.Error("the password file is still there after switching to direct")
	}
	if cf := s.mainCf(t); cf["relayhost"] != "" || cf["smtp_sasl_auth_enable"] != "no" {
		t.Errorf("main.cf after direct = %v", cf)
	}
}

func TestMailEnableDisable(t *testing.T) {
	s := newMailSys(t)
	if _, err := s.op(t, "mail.enable", "{}"); err == nil {
		t.Error("enable before install succeeded")
	}
	if _, err := s.op(t, "mail.install", "{}"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.op(t, "mail.disable", "{}"); err != nil || s.active || s.enabled {
		t.Fatalf("disable: %v, active %v enabled %v", err, s.active, s.enabled)
	}
	// Someone opened Postfix to the network meanwhile: turning on makes it local-only again.
	_ = os.WriteFile(filepath.Join(s.root, postfixMainCf), []byte("inet_interfaces = all\n"), 0o644)
	if _, err := s.op(t, "mail.enable", "{}"); err != nil || !s.active || !s.enabled {
		t.Fatalf("enable: %v, active %v enabled %v", err, s.active, s.enabled)
	}
	if cf := s.mainCf(t); cf["inet_interfaces"] != "loopback-only" {
		t.Errorf("inet_interfaces = %q after turning on", cf["inet_interfaces"])
	}
}

func TestMailUninstall(t *testing.T) {
	s := newMailSys(t)
	if _, err := s.op(t, "mail.uninstall", "{}"); err == nil {
		t.Error("uninstall when not managed succeeded")
	}
	if _, err := s.op(t, "mail.install", "{}"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.op(t, "mail.configure", `{"mode":"relay","relay_host":"smtp.resend.com","relay_port":465,"relay_user":"resend","sender_domain":"","sealed_secret":"`+s.seal(t, "pw")+`"}`); err != nil {
		t.Fatal(err)
	}
	s.removeOK = false
	if _, err := s.op(t, "mail.uninstall", "{}"); err == nil || !strings.Contains(err.Error(), "need Postfix") {
		t.Fatalf("uninstall with dependents = %v, want refused", err)
	}
	if !s.exists(mailRelayAuthFile) || !s.active {
		t.Error("a refused removal changed the server")
	}
	s.removeOK = true
	if _, err := s.op(t, "mail.uninstall", "{}"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.calls, "apt-get purge -y libsasl2-modules postfix ssl-cert") {
		t.Errorf("calls = %v, want the installed packages purged", s.calls)
	}
	if s.exists(mailRelayAuthFile) || s.exists(postfixBin) {
		t.Error("password file or Postfix still there")
	}
	if _, err := os.Stat(s.env.mailDir()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("state folder still there: %v", err)
	}
}

func TestMailUninstallKeepsPreinstalledPackages(t *testing.T) {
	s := newMailSys(t)
	s.pkgs["libsasl2-modules"] = true
	if _, err := s.op(t, "mail.install", "{}"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.op(t, "mail.uninstall", "{}"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.calls, "apt-get purge -y postfix ssl-cert") || !s.pkgs["libsasl2-modules"] {
		t.Errorf("calls = %v, want only postfix removed", s.calls)
	}
}

// fakeSMTP answers one SMTP session and records what it got.
func fakeSMTP(t *testing.T, reply string) (func(context.Context, string, string) (net.Conn, error), *[]string) {
	t.Helper()
	var got []string
	return func(_ context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != "127.0.0.1:25" {
			t.Errorf("dial %s %s, want tcp 127.0.0.1:25", network, addr)
		}
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			r := bufio.NewReader(server)
			_, _ = server.Write([]byte("220 localhost ESMTP\r\n"))
			data := false
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				l = strings.TrimRight(l, "\r\n")
				got = append(got, l)
				switch {
				case data && l == ".":
					data = false
					_, _ = server.Write([]byte(reply + "\r\n"))
				case data:
				case l == "DATA":
					data = true
					_, _ = server.Write([]byte("354 go ahead\r\n"))
				case l == "QUIT":
					_, _ = server.Write([]byte("221 bye\r\n"))
					return
				default:
					_, _ = server.Write([]byte("250 ok\r\n"))
				}
			}
		}()
		return client, nil
	}, &got
}

func TestMailTest(t *testing.T) {
	mailTestWait, mailPollEvery = 50*time.Millisecond, time.Millisecond
	s := newMailSys(t)
	if _, err := s.op(t, "mail.test", `{"to":"me@example.com"}`); err == nil {
		t.Error("test before install succeeded")
	}
	if _, err := s.op(t, "mail.install", "{}"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.op(t, "mail.test", `{"to":"me@example.com>\r\nDATA"}`); err == nil {
		t.Error("bad address accepted")
	}
	// The server's name is not a full domain and no sender domain is set.
	_ = os.MkdirAll(filepath.Join(s.root, "/proc/sys/kernel"), 0o755)
	_ = os.WriteFile(filepath.Join(s.root, "/proc/sys/kernel/hostname"), []byte("web1\n"), 0o644)
	if _, err := s.op(t, "mail.test", `{"to":"me@example.com"}`); err == nil || !strings.Contains(err.Error(), "sender domain") {
		t.Errorf("test without a domain = %v, want refused", err)
	}
	_ = os.WriteFile(filepath.Join(s.root, "/proc/sys/kernel/hostname"), []byte("web1.example.com\n"), 0o644)
	dial, got := fakeSMTP(t, "250 2.0.0 Ok: queued as 4XyZ12")
	s.env.Dial = dial
	s.journal = "Nov 15 10:00:05 web postfix/smtp[2]: 4XyZ12: to=<me@example.com>, relay=mx.example.com[192.0.2.1]:25, status=sent (250 accepted)\n"
	out, err := s.op(t, "mail.test", `{"to":"Me@Example.com"}`)
	if err != nil {
		t.Fatalf("test: %v", err)
	}
	if out["queue_id"] != "4XyZ12" || out["from"] != "servernest-test@web1.example.com" {
		t.Errorf("result = %v", out)
	}
	if d := out["delivery"].(mailDelivery); d.Status != "sent" || d.Relay != "mx.example.com[192.0.2.1]:25" {
		t.Errorf("delivery = %+v", d)
	}
	if !slices.Contains(*got, "RCPT TO:<me@example.com>") || !slices.Contains(*got, "MAIL FROM:<servernest-test@web1.example.com>") {
		t.Errorf("SMTP session = %q", *got)
	}
	// A later status check follows up on the last test.
	st, _ := s.op(t, "mail.status", "{}")
	if lt, _ := st["last_test"].(map[string]any); lt == nil || lt["queue_id"] != "4XyZ12" || lt["delivery"].(mailDelivery).Status != "sent" {
		t.Errorf("status last_test = %v", st["last_test"])
	}
	// Nothing in the log yet: reported as waiting in the queue.
	s.journal = ""
	dial, _ = fakeSMTP(t, "250 2.0.0 Ok: queued as 5AAAA1")
	s.env.Dial = dial
	out, err = s.op(t, "mail.test", `{"to":"me@example.com"}`)
	if err != nil || out["delivery"].(mailDelivery).Status != "queued" {
		t.Errorf("queued result = %v, %v", out, err)
	}
	// Turned off: refused.
	if _, err := s.op(t, "mail.disable", "{}"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.op(t, "mail.test", `{"to":"me@example.com"}`); err == nil {
		t.Error("test while turned off succeeded")
	}
}

func TestMailQueue(t *testing.T) {
	s := newMailSys(t)
	for _, p := range []string{"deferred/A/AAA1", "deferred/B/BBB2", "active/CCC3", "incoming/DDD4"} {
		full := filepath.Join(s.root, postfixSpool, p)
		_ = os.MkdirAll(filepath.Dir(full), 0o700)
		_ = os.WriteFile(full, []byte("x"), 0o600)
	}
	_ = os.MkdirAll(filepath.Join(s.root, postfixSpool, "defer/A"), 0o700)
	_ = os.WriteFile(filepath.Join(s.root, postfixSpool, "defer/A/AAA1"), []byte("recipient=a@example.com\nreason=Connection timed out\n"), 0o600)
	_ = os.WriteFile(filepath.Join(s.root, postfixSpool, "defer/A/BBB2"), []byte("recipient=b@example.com\nreason=Connection timed out\n"), 0o600)
	q := s.env.mailQueue()
	if q["total"] != 4 || q["deferred"] != 2 || !reflect.DeepEqual(q["reasons"], []string{"Connection timed out"}) {
		t.Errorf("mailQueue() = %v", q)
	}
}

var mailFuzzValueRe = regexp.MustCompile(`^[!-~]+( [!-~]+)*$`)

func FuzzMainCfSet(f *testing.F) {
	f.Add("inet_interfaces = all\nmydestination = a,\n  b\n# c\n", "localhost")
	f.Add("", "x")
	f.Add("\n\n  \t\n=\n inet_interfaces = all\n", "loopback-only")
	f.Fuzz(func(t *testing.T, text, value string) {
		if !mailFuzzValueRe.MatchString(value) && value != "" {
			return // the helper only writes validated values: printable, single spaces
		}
		out := mainCfSet(text, []mailKV{{"inet_interfaces", value}, {"relayhost", ""}})
		m := mainCfParse(out)
		if m["inet_interfaces"] != value || m["relayhost"] != "" {
			t.Errorf("after mainCfSet, inet_interfaces = %q relayhost = %q, want %q and empty", m["inet_interfaces"], m["relayhost"], value)
		}
	})
}

func FuzzMailDeliveryFromLog(f *testing.F) {
	f.Add("Nov 15 web postfix/smtp[2]: ABCDE1: to=<a@b.com>, relay=x.com[1.2.3.4]:25, status=sent (250 ok)\n", "ABCDE1")
	f.Add("ABCDE1: status=bounced (\x00\x1b)", "ABCDE1")
	f.Fuzz(func(t *testing.T, log, id string) {
		d := mailDeliveryFromLog(log, id)
		if !slices.Contains([]string{"", "sent", "bounced", "deferred"}, d.Status) {
			t.Errorf("status %q", d.Status)
		}
		if len(d.Reason) > mailMaxReason+len("…") || strings.ContainsAny(d.Reason, "\r\n\x00\x1b") {
			t.Errorf("reason %q not cleaned", d.Reason)
		}
		if d.Relay != "" && !mailRelayRe.MatchString(d.Relay) {
			t.Errorf("relay %q", d.Relay)
		}
	})
}

func FuzzMailValidate(f *testing.F) {
	f.Add("relay", "smtp.resend.com", 587, "resend", "example.com")
	f.Fuzz(func(t *testing.T, mode, host string, port int, user, domain string) {
		s := mailSettings{Mode: mode, RelayHost: host, RelayPort: port, RelayUser: user, SenderDomain: domain}
		if mailValidate(s) != nil {
			return
		}
		for _, kv := range mailMainSettings(s, "/ca") {
			if strings.ContainsAny(kv.Value, "\r\n\x00=") && kv.Key != "smtp_sasl_password_maps" {
				t.Errorf("%s = %q", kv.Key, kv.Value)
			}
		}
		if strings.ContainsAny(user, ": \t\r\n") {
			t.Errorf("user %q accepted", user)
		}
	})
}
