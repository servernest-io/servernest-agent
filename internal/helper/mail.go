// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/textproto"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

// Sending-only mail (servernest.io#179). Postfix is set up so that apps, PHP's mail() and cron
// can send email, and nothing else:
//
//   - It listens on this server only (inet_interfaces = loopback-only). No port is opened and the
//     firewall is not touched. It never receives mail from the internet.
//   - It sends directly, or through an email provider (an SMTP "relay"). The provider's password
//     arrives sealed to this helper's key, is kept in a root-only file and is never sent back.
//   - If Postfix was already on the server (openSUSE installs it by default), ServerNest only takes
//     it over when it is local-only too, and keeps a copy of its settings to put back on removal.
//     Another mail program (Exim, Sendmail...) is never replaced.
//
// The settings are written into main.cf directly: no postconf or postmap, so nothing runs that
// SELinux would need to switch labels for. The queue is read from the spool folders, and the test
// email goes to 127.0.0.1:25 over SMTP.

const (
	postfixBin        = "/usr/sbin/postfix"
	postfixMainCf     = "/etc/postfix/main.cf"
	mailRelayAuthFile = "/etc/postfix/servernest-relay-auth"
	postfixSpool      = "/var/spool/postfix"
	mailMaxQueueWalk  = 100_000
	mailMaxDefer      = 200
	mailMaxReasons    = 5
	mailMaxReason     = 300
	mailMaxMainCf     = 1 << 20
)

// Wait for a test email's result. Variables so tests can shorten them.
var (
	mailTestWait  = 30 * time.Second
	mailPollEvery = 2 * time.Second
	mailSMTPAddr  = "127.0.0.1:25"
)

var (
	// A public DNS name for the relay: TLS checks its certificate against this name.
	mailHostRe    = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	mailUserRe    = regexp.MustCompile(`^[A-Za-z0-9._@+=-]{1,128}$`)
	mailLocalRe   = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}$`)
	mailQueueIDs  = regexp.MustCompile(`queued as ([0-9A-Za-z]{5,20})`)
	mailQueueIDRe = regexp.MustCompile(`^[0-9A-Za-z]{5,20}$`)
)

// Ports a relay may use: 587 and 2525 with STARTTLS, 465 with TLS from the start, 25 as a last resort.
var mailRelayPorts = []int{25, 465, 587, 2525}

type mailSettings struct {
	Mode         string `json:"mode"` // "direct" or "relay"
	RelayHost    string `json:"relay_host"`
	RelayPort    int    `json:"relay_port"`
	RelayUser    string `json:"relay_user"`
	SenderDomain string `json:"sender_domain"` // added to addresses without a domain (myorigin); "" keeps the server's name
}

// mailState is what the helper remembers about the mail setup. Root-only, in the state dir.
type mailState struct {
	Managed     bool         `json:"managed"`
	Installed   []string     `json:"installed,omitempty"` // packages ServerNest installed and removes again
	Adopted     bool         `json:"adopted,omitempty"`   // Postfix was here before; main.cf.before has its settings
	WasEnabled  bool         `json:"was_enabled,omitempty"`
	WasActive   bool         `json:"was_active,omitempty"`
	Settings    mailSettings `json:"settings"`
	HasPassword bool         `json:"has_password,omitempty"`
	LastTestID  string       `json:"last_test_id,omitempty"` // queue ID of the last test email, followed up by status
	LastTestAt  time.Time    `json:"last_test_at,omitzero"`
}

func mailValidate(s mailSettings) error {
	if s.SenderDomain != "" && (len(s.SenderDomain) > 253 || !domainRe.MatchString(s.SenderDomain)) {
		return errors.New("the sender domain must look like example.com")
	}
	switch s.Mode {
	case "direct":
		if s.RelayHost != "" || s.RelayPort != 0 || s.RelayUser != "" {
			return errors.New("direct sending takes no email provider settings")
		}
		return nil
	case "relay":
		if len(s.RelayHost) > 253 || !mailHostRe.MatchString(s.RelayHost) {
			return errors.New("the email provider's server must be a name like smtp.example.com")
		}
		if !slices.Contains(mailRelayPorts, s.RelayPort) {
			return errors.New("the port must be 587, 465, 2525 or 25")
		}
		if !mailUserRe.MatchString(s.RelayUser) {
			return errors.New("the user name may only use letters, numbers and . _ @ + = -")
		}
		return nil
	}
	return errors.New("choose direct sending or an email provider")
}

// mailValidPassword checks an opened relay password. It goes into a one-line file.
func mailValidPassword(p []byte) bool {
	return len(p) >= 1 && len(p) <= 256 && !strings.ContainsAny(string(p), "\r\n\x00") &&
		strings.TrimSpace(string(p)) == string(p)
}

// mailValidAddress checks a recipient for the test email.
func mailValidAddress(a string) bool {
	local, domain, ok := strings.Cut(a, "@")
	return ok && len(a) <= 254 && mailLocalRe.MatchString(local) && !strings.HasPrefix(local, ".") &&
		!strings.HasSuffix(local, ".") && !strings.Contains(local, "..") && domainRe.MatchString(domain)
}

type mailKV struct{ Key, Value string }

// mailMainSettings is every main.cf value ServerNest sets. Values come from validated settings only.
func mailMainSettings(s mailSettings, caFile string) []mailKV {
	kv := []mailKV{
		// Listen on this server only: apps can send, nobody outside can connect.
		{"inet_interfaces", "loopback-only"},
		{"mynetworks", "127.0.0.0/8 [::1]/128"},
		// Only mail for "localhost" stays here. Everything else goes out, so a contact form sending
		// to info@ your own domain reaches the real mailbox instead of failing on this server.
		{"mydestination", "localhost"},
		{"myorigin", "$myhostname"},
		{"default_transport", "smtp"},
		{"relay_transport", "relay"},
		{"disable_vrfy_command", "yes"},
		{"smtp_tls_CAfile", caFile},
	}
	if s.SenderDomain != "" {
		kv[3].Value = s.SenderDomain
	}
	if s.Mode != "relay" {
		return append(kv,
			mailKV{"relayhost", ""},
			mailKV{"smtp_sasl_auth_enable", "no"},
			mailKV{"smtp_sasl_password_maps", ""},
			// Encrypt when the other side offers it. Many mail servers have no valid certificate.
			mailKV{"smtp_tls_security_level", "may"},
			mailKV{"smtp_tls_wrappermode", "no"})
	}
	wrap := "no"
	if s.RelayPort == 465 {
		wrap = "yes"
	}
	return append(kv,
		mailKV{"relayhost", fmt.Sprintf("[%s]:%d", s.RelayHost, s.RelayPort)},
		mailKV{"smtp_sasl_auth_enable", "yes"},
		// texthash needs no postmap; Postfix reads the file when it starts or reloads.
		mailKV{"smtp_sasl_password_maps", "texthash:" + mailRelayAuthFile},
		mailKV{"smtp_sasl_security_options", "noanonymous"},
		mailKV{"smtp_sasl_tls_security_options", "noanonymous"},
		// The password only ever goes over TLS to a server whose certificate matches its name.
		mailKV{"smtp_tls_security_level", "secure"},
		mailKV{"smtp_tls_wrappermode", wrap})
}

// mainCfLines splits main.cf into logical lines: a line that starts with a space or tab continues
// the one before. Comments and blank lines are their own entries.
func mainCfLines(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(l)
		cont := l != "" && (l[0] == ' ' || l[0] == '\t') && trimmed != "" && !strings.HasPrefix(trimmed, "#")
		if cont && len(out) > 0 && !mainCfComment(out[len(out)-1]) {
			out[len(out)-1] += "\n" + l
			continue
		}
		out = append(out, l)
	}
	return out
}

func mainCfComment(l string) bool {
	t := strings.TrimSpace(l)
	return t == "" || strings.HasPrefix(t, "#")
}

// mainCfKey returns the parameter a logical line sets, or "".
func mainCfKey(l string) string {
	if mainCfComment(l) || l[0] == ' ' || l[0] == '\t' {
		return ""
	}
	k, _, ok := strings.Cut(l, "=")
	if !ok {
		return ""
	}
	return strings.TrimSpace(k)
}

// mainCfParse reads main.cf the way Postfix does: the last setting of a name wins, and
// continuation lines are joined with a space.
func mainCfParse(text string) map[string]string {
	m := map[string]string{}
	for _, l := range mainCfLines(text) {
		k := mainCfKey(l)
		if k == "" {
			continue
		}
		_, v, _ := strings.Cut(l, "=")
		m[k] = strings.Join(strings.Fields(v), " ")
	}
	return m
}

// mainCfSet changes the given settings in main.cf text. The first line for a name gets the new
// value and later ones are dropped; names not there yet are added at the end. Everything else,
// including comments, stays as it was.
func mainCfSet(text string, kv []mailKV) string {
	want := map[string]string{}
	for _, p := range kv {
		want[p.Key] = p.Value
	}
	done := map[string]bool{}
	var out []string
	var lines []string
	if text = strings.TrimRight(text, "\n"); text != "" {
		lines = mainCfLines(text)
	}
	for _, l := range lines {
		k := mainCfKey(l)
		v, ours := want[k]
		switch {
		case !ours:
			out = append(out, l)
		case !done[k]:
			out = append(out, mainCfLine(k, v))
			done[k] = true
		}
	}
	added := false
	for _, p := range kv {
		if done[p.Key] {
			continue
		}
		if !added {
			out = append(out, "", "# Sending-only mail, managed by ServerNest.")
			added = true
		}
		out = append(out, mainCfLine(p.Key, p.Value))
		done[p.Key] = true
	}
	return strings.Join(out, "\n") + "\n"
}

func mainCfLine(k, v string) string {
	if v == "" {
		return k + " ="
	}
	return k + " = " + v
}

// mailLocalOnly reports whether an inet_interfaces value keeps Postfix on this server.
// Postfix's own default ("all") is not local-only.
func mailLocalOnly(v string) bool {
	f := strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	if len(f) == 0 {
		return false
	}
	for _, x := range f {
		switch x {
		case "loopback-only", "localhost", "127.0.0.1", "[::1]", "::1":
		default:
			return false
		}
	}
	return true
}

// mailDeferReasons reads the reasons from Postfix "defer" files (lines like reason=...).
func mailDeferReasons(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(l, "reason="); ok {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, mailClean(v))
			}
		}
	}
	return out
}

// mailClean makes remote server text safe to store and show.
func mailClean(s string) string {
	s = clamEscape(s)
	if len(s) > mailMaxReason {
		s = s[:mailMaxReason] + "…"
	}
	return s
}

type mailDelivery struct {
	Status string `json:"status"` // sent, bounced, deferred, or "" when the log says nothing yet
	Relay  string `json:"relay,omitempty"`
	Reason string `json:"reason,omitempty"`
}

var mailRelayRe = regexp.MustCompile(`^[A-Za-z0-9.\-]{1,253}(\[[0-9A-Fa-f.:]{2,45}\](:[0-9]{1,5})?)?$`)

// mailDeliveryFromLog finds what happened to one queued email in Postfix's log lines
// ("<id>: to=<...>, relay=..., status=sent (250 ok)"). The last status line for the id wins.
func mailDeliveryFromLog(log, id string) mailDelivery {
	var d mailDelivery
	prefix := id + ": "
	for _, l := range strings.Split(log, "\n") {
		i := strings.Index(l, prefix)
		if i < 0 || (i > 0 && l[i-1] != ' ') {
			continue
		}
		rest := l[i+len(prefix):]
		_, after, ok := strings.Cut(rest, " status=")
		if !ok {
			continue
		}
		word, reason, _ := strings.Cut(after, " ")
		word = strings.TrimSuffix(word, ",")
		switch word {
		case "sent", "bounced", "deferred", "expired":
		default:
			continue
		}
		d = mailDelivery{Status: word}
		if word == "expired" {
			d.Status = "bounced"
		}
		reason = strings.TrimSpace(reason)
		if strings.HasPrefix(reason, "(") && strings.HasSuffix(reason, ")") {
			reason = reason[1 : len(reason)-1]
		}
		if reason != "" {
			d.Reason = mailClean(reason)
		}
		for _, f := range strings.Split(rest, ", ") {
			if v, ok := strings.CutPrefix(f, "relay="); ok && mailRelayRe.MatchString(v) {
				d.Relay = v
			}
		}
	}
	return d
}

func (e *AppEnv) mailDir() string       { return filepath.Join(e.StateDir, "mail") }
func (e *AppEnv) mailStateFile() string { return filepath.Join(e.mailDir(), "state.json") }
func (e *AppEnv) mailBackup() string    { return filepath.Join(e.mailDir(), "main.cf.before") }

func (e *AppEnv) mailInstalled() bool { _, err := os.Stat(e.path(postfixBin)); return err == nil }

func (e *AppEnv) mailLoad() mailState {
	var s mailState
	if b, err := os.ReadFile(e.mailStateFile()); err == nil {
		if json.Unmarshal(b, &s) != nil || (s.Managed && mailValidate(s.Settings) != nil) {
			s.Settings = mailSettings{Mode: "direct"}
		}
	}
	if s.Settings.Mode == "" {
		s.Settings.Mode = "direct"
	}
	s.Installed = slices.DeleteFunc(s.Installed, func(p string) bool { return !mailPkgRe.MatchString(p) })
	return s
}

func (e *AppEnv) mailSave(s mailState) error {
	if err := os.MkdirAll(e.mailDir(), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writeAtomic(e.mailStateFile(), string(b), 0o600)
}

// mailOtherProgram names a mail program that is not Postfix, or "" when there is none.
func (e *AppEnv) mailOtherProgram() string {
	if e.mailInstalled() {
		return ""
	}
	for _, p := range []struct{ path, name string }{
		{"/usr/sbin/exim4", "Exim"}, {"/usr/sbin/exim", "Exim"}, {"/usr/sbin/sendmail.sendmail", "Sendmail"},
		{"/usr/sbin/ssmtp", "sSMTP"}, {"/usr/bin/msmtp", "msmtp"}, {"/usr/sbin/nullmailer-send", "nullmailer"},
		{"/usr/sbin/smtpd", "OpenSMTPD"}, {"/usr/sbin/sendmail", "another mail program"},
	} {
		if _, err := os.Lstat(e.path(p.path)); err == nil {
			return p.name
		}
	}
	return ""
}

func (e *AppEnv) mailReadMainCf() (string, error) {
	f, err := os.Open(e.path(postfixMainCf))
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, mailMaxMainCf+1))
	if err != nil {
		return "", err
	}
	if len(b) > mailMaxMainCf {
		return "", errors.New("Postfix's settings file is too large")
	}
	return string(b), nil
}

// mailCAFile is the system's list of trusted certificate authorities, used to check the relay.
func (e *AppEnv) mailCAFile() string {
	for _, p := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/var/lib/ca-certificates/ca-bundle.pem"} {
		if _, err := os.Stat(e.path(p)); err == nil {
			return p
		}
	}
	return "/etc/ssl/certs/ca-certificates.crt"
}

func mailPackages() []string {
	if rhelLayout {
		return []string{"postfix", "cyrus-sasl-plain"} // the same names on openSUSE
	}
	return []string{"postfix", "libsasl2-modules"}
}

var mailPkgRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+._-]{0,100}$`)

// mailPackageList lists the installed packages, so the install can note which ones it added
// (Postfix brings others along, such as postfix-lmdb on Red Hat systems) and remove only those.
func (e *AppEnv) mailPackageList(ctx context.Context) (map[string]bool, error) {
	run := e.RunLarge
	if run == nil {
		run = e.Run
	}
	var out string
	var err error
	if rhelLayout {
		out, err = run(ctx, "rpm", "-qa", "--qf", "%{NAME}\n")
	} else {
		out, err = run(ctx, "dpkg-query", "-W", "-f=${Package} ${Status}\n")
	}
	if err != nil {
		return nil, fmt.Errorf("could not list the installed packages: %s", lastLine(out, err))
	}
	return mailParsePackages(out, rhelLayout), nil
}

// mailParsePackages reads "rpm -qa" names, or dpkg-query lines that end in "install ok installed".
func mailParsePackages(out string, rpm bool) map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		name, status, _ := strings.Cut(strings.TrimSpace(l), " ")
		if !mailPkgRe.MatchString(name) || (!rpm && status != "install ok installed") {
			continue
		}
		m[name] = true
	}
	return m
}

func mailNewPackages(before, after map[string]bool) []string {
	var added []string
	for p := range after {
		if !before[p] {
			added = append(added, p)
		}
	}
	slices.Sort(added)
	return added
}

func (e *AppEnv) mailUnit(ctx context.Context, verb string) bool {
	out, _ := e.Run(ctx, "systemctl", verb, "postfix")
	return strings.TrimSpace(out) == map[string]string{"is-active": "active", "is-enabled": "enabled"}[verb]
}

// mailQueue counts waiting emails and the reasons the waiting ones gave. Recipients are not read.
func (e *AppEnv) mailQueue() map[string]any {
	count := func(dir string) int {
		n := 0
		_ = filepath.WalkDir(e.path(filepath.Join(postfixSpool, dir)), func(_ string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.Type().IsRegular() {
				if n++; n >= mailMaxQueueWalk {
					return filepath.SkipAll
				}
			}
			return nil
		})
		return n
	}
	total := 0
	for _, d := range []string{"maildrop", "incoming", "active", "deferred", "hold"} {
		total += count(d)
	}
	reasons := []string{}
	seen := map[string]bool{}
	files := 0
	// Opened through os.Root, so a link in the spool can't lead the helper outside it.
	if root, err := os.OpenRoot(e.path(filepath.Join(postfixSpool, "defer"))); err == nil {
		defer root.Close()
		_ = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil
			}
			if files++; files > mailMaxDefer || len(reasons) >= mailMaxReasons {
				return fs.SkipAll
			}
			f, err := root.Open(p)
			if err != nil {
				return nil
			}
			b, _ := io.ReadAll(io.LimitReader(f, 64<<10))
			_ = f.Close()
			for _, r := range mailDeferReasons(string(b)) {
				if !seen[r] && len(reasons) < mailMaxReasons {
					seen[r] = true
					reasons = append(reasons, r)
				}
			}
			return nil
		})
	}
	return map[string]any{"total": total, "deferred": count("deferred"), "reasons": reasons}
}

func (e *AppEnv) mailStatus(ctx context.Context) map[string]any {
	st := e.mailLoad()
	res := map[string]any{"installed": e.mailInstalled(), "managed": st.Managed, "other_program": e.mailOtherProgram(),
		"running": false, "enabled": false, "local_only": false, "settings": st.Settings, "has_password": st.HasPassword,
		"adopted": st.Adopted, "queue": nil}
	if pub, _, err := e.boxKey(); err == nil {
		res["public_key"] = base64.StdEncoding.EncodeToString(pub[:])
	}
	if !e.mailInstalled() {
		return res
	}
	res["running"] = e.mailUnit(ctx, "is-active")
	res["enabled"] = e.mailUnit(ctx, "is-enabled")
	if text, err := e.mailReadMainCf(); err == nil {
		res["local_only"] = mailLocalOnly(mainCfParse(text)["inet_interfaces"])
	}
	res["queue"] = e.mailQueue()
	if st.LastTestID != "" && mailQueueIDRe.MatchString(st.LastTestID) && time.Since(st.LastTestAt) < 24*time.Hour {
		if d := e.mailDeliveryOf(ctx, st.LastTestID, st.LastTestAt); d.Status != "" {
			res["last_test"] = map[string]any{"queue_id": st.LastTestID, "delivery": d}
		}
	}
	return res
}

// mailWriteConfig writes ServerNest's settings into main.cf and the relay password file.
// password nil keeps the saved one.
func (e *AppEnv) mailWriteConfig(s mailSettings, password []byte) error {
	text, err := e.mailReadMainCf()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("could not read Postfix's settings: %w", err)
	}
	if s.Mode == "relay" {
		if password != nil {
			line := fmt.Sprintf("[%s]:%d %s:%s\n", s.RelayHost, s.RelayPort, s.RelayUser, password)
			if err := writeAtomic(e.path(mailRelayAuthFile), line, 0o600); err != nil {
				return err
			}
		}
	} else if err := os.Remove(e.path(mailRelayAuthFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	kv := mailMainSettings(s, e.mailCAFile())
	kernel, _ := os.ReadFile(e.path("/proc/sys/kernel/hostname"))
	if h := mailHostname(mainCfParse(text)["myhostname"], string(kernel)); h != "" {
		kv = append(kv, mailKV{"myhostname", h})
	}
	return writeAtomic(e.path(postfixMainCf), mainCfSet(text, kv), 0o644)
}

var mailLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// mailHostname returns a name for Postfix to use when the one it would use is not valid (Postfix
// refuses to start then), or "" to leave it. A server named "web1" becomes "web1.localdomain".
func mailHostname(configured, kernel string) string {
	name := strings.ToLower(strings.TrimSpace(configured))
	if name == "" {
		name = strings.ToLower(strings.TrimSpace(kernel))
	}
	if strings.Contains(name, "$") || (len(name) <= 253 && domainRe.MatchString(name)) {
		return "" // a valid name, or one built from other settings that Postfix works out itself
	}
	label, _, _ := strings.Cut(name, ".")
	if !mailLabelRe.MatchString(label) {
		label = "localhost"
	}
	return label + ".localdomain"
}

// mailRelayLine reads the saved password file's host and user (the password itself is not read).
func (e *AppEnv) mailRelayLine() (target, user string) {
	b, err := os.ReadFile(e.path(mailRelayAuthFile))
	if err != nil {
		return "", ""
	}
	target, rest, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
	user, _, _ = strings.Cut(rest, ":")
	return target, user
}

func (e *AppEnv) mailInstall(ctx context.Context, op *ops.Operation) (any, error) {
	if err := emptyPayload(op); err != nil {
		return nil, err
	}
	st := e.mailLoad()
	if st.Managed && e.mailInstalled() {
		return map[string]any{"changed": false, "status": e.mailStatus(ctx)}, nil
	}
	if other := e.mailOtherProgram(); other != "" {
		return nil, fmt.Errorf("this server already has %s for email. ServerNest does not replace it", other)
	}
	st = mailState{Managed: true, Settings: mailSettings{Mode: "direct"}}
	if e.mailInstalled() {
		// Postfix was already here: take it over only if it stays on this server.
		text, err := e.mailReadMainCf()
		if err != nil {
			return nil, fmt.Errorf("could not read Postfix's settings: %w", err)
		}
		if !mailLocalOnly(mainCfParse(text)["inet_interfaces"]) {
			return nil, errors.New("Postfix on this server accepts email from other computers. ServerNest only manages Postfix for sending, so it was left as it is")
		}
		if err := os.MkdirAll(e.mailDir(), 0o700); err != nil {
			return nil, err
		}
		if err := writeAtomic(e.mailBackup(), text, 0o600); err != nil {
			return nil, err
		}
		st.Adopted, st.WasEnabled, st.WasActive = true, e.mailUnit(ctx, "is-enabled"), e.mailUnit(ctx, "is-active")
	} else {
		before, err := e.mailPackageList(ctx)
		if err != nil {
			return nil, err
		}
		var missing []string
		for _, p := range mailPackages() {
			if !before[p] {
				missing = append(missing, p)
			}
		}
		if !rhelLayout {
			// "Local only" makes the package start Postfix on 127.0.0.1, never on a public address.
			if out, err := e.RunInput(ctx, "postfix postfix/main_mailer_type select Local only\n", "debconf-set-selections"); err != nil {
				return nil, fmt.Errorf("could not prepare the Postfix install: %s", lastLine(out, err))
			}
		}
		if err := aptInstall(ctx, e.Run, missing...); err != nil {
			return nil, err
		}
		if !e.mailInstalled() {
			return nil, errors.New("Postfix could not be installed")
		}
		after, err := e.mailPackageList(ctx)
		if err != nil {
			return nil, err
		}
		st.Installed = mailNewPackages(before, after)
	}
	// Saved before the settings are written, so a failure below can still be undone with Remove.
	if err := e.mailSave(st); err != nil {
		return nil, err
	}
	if err := e.mailWriteConfig(st.Settings, nil); err != nil {
		return nil, err
	}
	if out, err := e.Run(ctx, "systemctl", "enable", "postfix"); err != nil {
		return nil, fmt.Errorf("could not turn on Postfix: %s", lastLine(out, err))
	}
	if out, err := e.Run(ctx, "systemctl", "restart", "postfix"); err != nil {
		return nil, fmt.Errorf("could not start Postfix: %s", lastLine(out, err))
	}
	return map[string]any{"changed": true, "adopted": st.Adopted, "status": e.mailStatus(ctx)}, nil
}

func (e *AppEnv) mailRequireManaged() (mailState, error) {
	st := e.mailLoad()
	if !st.Managed || !e.mailInstalled() {
		return st, errors.New("set up sending email on this server first")
	}
	return st, nil
}

func (e *AppEnv) mailConfigure(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		mailSettings
		SealedPassword string `json:"sealed_secret"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	s := p.mailSettings
	if err := mailValidate(s); err != nil {
		return nil, err
	}
	st, err := e.mailRequireManaged()
	if err != nil {
		return nil, err
	}
	var password []byte
	if p.SealedPassword != "" {
		if s.Mode != "relay" {
			return nil, errors.New("direct sending takes no password")
		}
		raw, err := base64.StdEncoding.DecodeString(p.SealedPassword)
		if err != nil {
			return nil, errors.New("invalid sealed password")
		}
		pub, priv, err := e.boxKey()
		if err != nil {
			return nil, err
		}
		plain, ok := box.OpenAnonymous(nil, raw, pub, priv)
		if !ok || !mailValidPassword(plain) {
			return nil, errors.New("the password could not be opened on this server")
		}
		password = plain
	} else if s.Mode == "relay" {
		// Keep the saved password only for the same provider account.
		target, user := e.mailRelayLine()
		if !st.HasPassword || target != fmt.Sprintf("[%s]:%d", s.RelayHost, s.RelayPort) || user != s.RelayUser {
			return nil, errors.New("enter the password for this email provider")
		}
	}
	previous := st.Settings
	if err := e.mailWriteConfig(s, password); err != nil {
		return nil, err
	}
	st.Settings, st.HasPassword = s, s.Mode == "relay"
	if err := e.mailSave(st); err != nil {
		return nil, err
	}
	if e.mailUnit(ctx, "is-active") {
		if out, err := e.Run(ctx, "systemctl", "reload", "postfix"); err != nil {
			return nil, fmt.Errorf("could not load the new settings: %s", lastLine(out, err))
		}
	}
	return map[string]any{"changed": true, "previous": previous, "settings": s, "new_password": password != nil, "status": e.mailStatus(ctx)}, nil
}

func (e *AppEnv) mailEnable(ctx context.Context, op *ops.Operation) (any, error) {
	if err := emptyPayload(op); err != nil {
		return nil, err
	}
	st, err := e.mailRequireManaged()
	if err != nil {
		return nil, err
	}
	// Written again first, so Postfix only starts local-only even if someone changed main.cf.
	if err := e.mailWriteConfig(st.Settings, nil); err != nil {
		return nil, err
	}
	if out, err := e.Run(ctx, "systemctl", "enable", "postfix"); err != nil {
		return nil, fmt.Errorf("could not turn on Postfix: %s", lastLine(out, err))
	}
	if out, err := e.Run(ctx, "systemctl", "restart", "postfix"); err != nil {
		return nil, fmt.Errorf("could not start Postfix: %s", lastLine(out, err))
	}
	return map[string]any{"changed": true, "status": e.mailStatus(ctx)}, nil
}

func (e *AppEnv) mailDisable(ctx context.Context, op *ops.Operation) (any, error) {
	if err := emptyPayload(op); err != nil {
		return nil, err
	}
	if _, err := e.mailRequireManaged(); err != nil {
		return nil, err
	}
	// Emails already waiting stay in the queue and go out when it is turned on again.
	if out, err := e.Run(ctx, "systemctl", "disable", "--now", "postfix"); err != nil {
		return nil, fmt.Errorf("could not turn off Postfix: %s", lastLine(out, err))
	}
	return map[string]any{"changed": true, "status": e.mailStatus(ctx)}, nil
}

// mailRemovable checks that no other installed package needs these. Nothing is changed.
func (e *AppEnv) mailRemovable(ctx context.Context, pkgs []string) error {
	var out string
	var err error
	if rhelLayout {
		out, err = e.Run(ctx, "rpm", append([]string{"-e", "--test"}, pkgs...)...)
	} else {
		out, err = e.Run(ctx, "dpkg", append([]string{"--simulate", "--purge"}, pkgs...)...)
	}
	if err != nil {
		return fmt.Errorf("other programs on this server need Postfix, so it was not removed: %s", lastLine(out, err))
	}
	return nil
}

func (e *AppEnv) mailUninstall(ctx context.Context, op *ops.Operation) (any, error) {
	if err := emptyPayload(op); err != nil {
		return nil, err
	}
	st := e.mailLoad()
	if !st.Managed {
		return nil, errors.New("ServerNest does not manage email on this server")
	}
	if !st.Adopted && len(st.Installed) > 0 && e.mailInstalled() {
		if err := e.mailRemovable(ctx, st.Installed); err != nil {
			return nil, err
		}
	}
	// The provider's password goes first, whatever happens next.
	if err := os.Remove(e.path(mailRelayAuthFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if st.Adopted {
		// Put back Postfix as it was before ServerNest took it over.
		b, err := os.ReadFile(e.mailBackup())
		if err != nil {
			return nil, errors.New("the saved Postfix settings are missing, so nothing was put back")
		}
		if err := writeAtomic(e.path(postfixMainCf), string(b), 0o644); err != nil {
			return nil, err
		}
		verb := "disable"
		if st.WasEnabled {
			verb = "enable"
		}
		if out, err := e.Run(ctx, "systemctl", verb, "postfix"); err != nil {
			return nil, fmt.Errorf("could not put back Postfix: %s", lastLine(out, err))
		}
		verb = "stop"
		if st.WasActive {
			verb = "restart"
		}
		if out, err := e.Run(ctx, "systemctl", verb, "postfix"); err != nil {
			return nil, fmt.Errorf("could not put back Postfix: %s", lastLine(out, err))
		}
	} else if e.mailInstalled() {
		_, _ = e.Run(ctx, "systemctl", "disable", "--now", "postfix")
		if len(st.Installed) > 0 {
			var out string
			var err error
			switch {
			case suseLayout:
				out, err = e.Run(ctx, "systemd-run", append([]string{"--wait", "--collect", "--quiet", "--", "zypper", "--non-interactive", "remove"}, st.Installed...)...)
			case rhelLayout:
				out, err = e.Run(ctx, "systemd-run", append([]string{"--wait", "--collect", "--quiet", "--", "dnf", "remove", "-y"}, st.Installed...)...)
			default:
				out, err = e.Run(ctx, "apt-get", append([]string{"purge", "-y"}, st.Installed...)...)
			}
			if err != nil {
				return nil, fmt.Errorf("could not remove Postfix: %s", lastLine(out, err))
			}
			// Red Hat systems keep a changed main.cf as .rpmsave; it only held ServerNest's settings.
			_ = os.Remove(e.path(postfixMainCf + ".rpmsave"))
		}
	}
	if err := os.RemoveAll(e.mailDir()); err != nil {
		return nil, err
	}
	return map[string]any{"changed": true, "restored": st.Adopted, "status": e.mailStatus(ctx)}, nil
}

// mailFromDomain is the domain of the test email's sender.
func (e *AppEnv) mailFromDomain(s mailSettings) string {
	if s.SenderDomain != "" {
		return s.SenderDomain
	}
	b, _ := os.ReadFile(e.path("/proc/sys/kernel/hostname"))
	if h := strings.ToLower(strings.TrimSpace(string(b))); domainRe.MatchString(h) && len(h) <= 253 {
		return h
	}
	return ""
}

// mailDeliveryOf reads Postfix's log for what happened to one queued email.
func (e *AppEnv) mailDeliveryOf(ctx context.Context, id string, queued time.Time) mailDelivery {
	run := e.RunLarge
	if run == nil {
		run = e.Run
	}
	since := queued.Add(-time.Minute).UTC().Format("2006-01-02 15:04:05")
	out, _ := run(ctx, "journalctl", "--no-pager", "-q", "-o", "short", "--utc", "--since", since,
		"-t", "postfix/smtp", "-t", "postfix/error", "-t", "postfix/bounce", "-t", "postfix/qmgr", "-t", "postfix/local")
	return mailDeliveryFromLog(out, id)
}

// mailSubmit hands one message to Postfix on 127.0.0.1:25 and returns its queue ID.
func (e *AppEnv) mailSubmit(ctx context.Context, from, to, msg string) (string, error) {
	if e.Dial == nil {
		return "", errors.New("could not connect to the mail service")
	}
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	conn, err := e.Dial(dctx, "tcp", mailSMTPAddr)
	if err != nil {
		return "", errors.New("could not connect to the mail service on this server. Is it turned on?")
	}
	defer conn.Close()
	if dl, ok := dctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	c := textproto.NewConn(conn)
	step := func(code int, format string, args ...any) (string, error) {
		if format != "" {
			if err := c.PrintfLine(format, args...); err != nil {
				return "", err
			}
		}
		_, m, err := c.ReadResponse(code)
		return m, err
	}
	fail := func(what string, err error) (string, error) {
		return "", fmt.Errorf("the mail service refused the test email (%s): %s", what, mailClean(err.Error()))
	}
	if _, err := step(220, ""); err != nil {
		return fail("greeting", err)
	}
	if _, err := step(250, "EHLO localhost"); err != nil {
		return fail("hello", err)
	}
	if _, err := step(250, "MAIL FROM:<%s>", from); err != nil {
		return fail("sender", err)
	}
	if _, err := step(250, "RCPT TO:<%s>", to); err != nil {
		return fail("recipient", err)
	}
	if _, err := step(354, "DATA"); err != nil {
		return fail("message", err)
	}
	w := c.DotWriter()
	if _, err := io.WriteString(w, msg); err != nil {
		return fail("message", err)
	}
	if err := w.Close(); err != nil {
		return fail("message", err)
	}
	reply, err := step(250, "")
	if err != nil {
		return fail("message", err)
	}
	_, _ = step(221, "QUIT")
	m := mailQueueIDs.FindStringSubmatch(reply)
	if m == nil {
		return "", errors.New("the mail service took the test email but did not say its queue ID")
	}
	return m[1], nil
}

func mailTestMessage(from, to, domain string, now time.Time) string {
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	var b strings.Builder
	for _, h := range [][2]string{
		{"From", "ServerNest test <" + from + ">"}, {"To", "<" + to + ">"}, {"Subject", "Test email from your server"},
		{"Date", now.UTC().Format(time.RFC1123Z)}, {"Message-ID", "<" + hex.EncodeToString(id) + "@" + domain + ">"},
		{"MIME-Version", "1.0"}, {"Content-Type", "text/plain; charset=utf-8"},
	} {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	b.WriteString("\r\nThis is a test email from your server, sent from the ServerNest dashboard.\r\n" +
		"If you can read it, your server can send email.\r\n")
	return b.String()
}

func (e *AppEnv) mailTest(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		To string `json:"to"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	p.To = strings.ToLower(p.To)
	if !mailValidAddress(p.To) {
		return nil, errors.New("enter a valid email address")
	}
	st, err := e.mailRequireManaged()
	if err != nil {
		return nil, err
	}
	if !e.mailUnit(ctx, "is-active") {
		return nil, errors.New("turn on sending email first")
	}
	domain := e.mailFromDomain(st.Settings)
	if domain == "" {
		return nil, errors.New("this server's name is not a full domain name. Add a sender domain in the settings first")
	}
	from := "servernest-test@" + domain
	started := time.Now()
	id, err := e.mailSubmit(ctx, from, p.To, mailTestMessage(from, p.To, domain, started))
	if err != nil {
		return nil, err
	}
	// Remembered, so a later status check can still say what happened to it.
	st.LastTestID, st.LastTestAt = id, started.UTC()
	if err := e.mailSave(st); err != nil {
		return nil, err
	}
	// Wait a little for the result, so the dashboard can say "delivered" or why not.
	d := mailDelivery{}
	for until := time.Now().Add(mailTestWait); ; {
		if d = e.mailDeliveryOf(ctx, id, started); d.Status == "sent" || d.Status == "bounced" || !time.Now().Before(until) {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(mailPollEvery):
		}
	}
	if d.Status == "" {
		d.Status = "queued"
	}
	return map[string]any{"queue_id": id, "from": from, "delivery": d, "status": e.mailStatus(ctx)}, nil
}

// MailActions returns the sending-only mail handlers.
func MailActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"mail.status": func(ctx context.Context, op *ops.Operation) (any, error) {
			if err := emptyPayload(op); err != nil {
				return nil, err
			}
			return e.mailStatus(ctx), nil
		},
		"mail.install":   e.mailInstall,
		"mail.configure": e.mailConfigure,
		"mail.enable":    e.mailEnable,
		"mail.disable":   e.mailDisable,
		"mail.uninstall": e.mailUninstall,
		"mail.test":      e.mailTest,
	}
}
