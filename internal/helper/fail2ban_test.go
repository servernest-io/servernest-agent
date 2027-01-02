// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"servernest.io/agent/internal/ops"
)

func f2bOp(typ, payload string) *ops.Operation {
	return &ops.Operation{ID: "op_f2b", Type: typ, Payload: json.RawMessage(payload)}
}

// f2bSys is a fake server; installed adds fail2ban-client.
func f2bSys(t *testing.T, installed bool) *fwSys {
	t.Helper()
	s := newFwSys(t)
	_ = os.MkdirAll(filepath.Join(s.root, "/usr/bin"), 0o755)
	_ = os.MkdirAll(filepath.Join(s.root, "/etc/fail2ban/jail.d"), 0o755)
	_ = os.WriteFile(filepath.Join(s.root, "/etc/fail2ban/jail.conf"), []byte("[DEFAULT]\nbantime = 10m\n"), 0o644)
	if installed {
		_ = os.WriteFile(filepath.Join(s.root, f2bClient), nil, 0o755)
	}
	inner := s.env.Run
	run := func(ctx context.Context, name string, args ...string) (string, error) {
		c := name + " " + strings.Join(args, " ")
		switch {
		case name == "apt-get" && args[0] == "install":
			_ = os.WriteFile(filepath.Join(s.root, f2bClient), nil, 0o755)
		case c == "systemctl is-active fail2ban":
			s.calls = append(s.calls, c)
			return "active\n", nil
		case c == "fail2ban-client status":
			s.calls = append(s.calls, c)
			return "Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, nginx-http-auth, bogus\n", nil
		case c == "fail2ban-client status sshd":
			s.calls = append(s.calls, c)
			return "Status for the jail: sshd\n|- Filter\n|  |- Currently failed:\t1\n`- Actions\n   |- Currently banned:\t2\n   |- Total banned:\t9\n" +
				"   `- Banned IP list:\t192.0.2.1 2001:db8::5 not-an-ip 1.2.3.4;rm fe80::1%eth0\n", nil
		}
		return inner(ctx, name, args...)
	}
	s.env.Run, s.env.RunLarge = run, run
	return s
}

const f2bGood = `{"enabled":true,"bantime_minutes":120,"findtime_minutes":15,"maxretry":4,"ignore":["203.0.113.7","10.9.8.7/8"],"jails":["nginx-http-auth"]}`

func TestFail2banValidation(t *testing.T) {
	s := f2bSys(t, true)
	v, err := s.env.f2bValidate(f2bSettings{Enabled: true, BanMin: 60, FindMin: 10, MaxRetry: 5,
		Ignore: []string{"203.0.113.7", "10.9.8.7/8", "203.0.113.7/32"}, Jails: []string{"nginx-botsearch", "nginx-http-auth"}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(v.Ignore, []string{"203.0.113.7/32", "10.0.0.0/8"}) || !slices.Equal(v.Jails, []string{"sshd", "nginx-http-auth", "nginx-botsearch"}) {
		t.Errorf("normalised %+v", v)
	}
	base := f2bSettings{Enabled: true, BanMin: 60, FindMin: 10, MaxRetry: 5}
	bad := []func(*f2bSettings){
		func(x *f2bSettings) { x.BanMin = 0 }, func(x *f2bSettings) { x.BanMin = f2bMaxBan + 1 },
		func(x *f2bSettings) { x.FindMin = 0 }, func(x *f2bSettings) { x.FindMin = 1441 },
		func(x *f2bSettings) { x.MaxRetry = 0 }, func(x *f2bSettings) { x.MaxRetry = 21 },
		func(x *f2bSettings) { x.Ignore = []string{"example.com"} }, func(x *f2bSettings) { x.Ignore = []string{"1.2.3.4\nbantime = 1"} },
		func(x *f2bSettings) { x.Ignore = []string{"1.2.3.4 5.6.7.8"} },
		func(x *f2bSettings) { x.Jails = []string{"recidive"} }, func(x *f2bSettings) { x.Jails = []string{"sshd]\n[x"} },
		func(x *f2bSettings) { x.Jails = []string{"apache-auth"} }, // no Apache on this server
		func(x *f2bSettings) { x.Ignore = make([]string, f2bMaxIgnore+1) },
	}
	for i, mod := range bad {
		x := base
		mod(&x)
		if _, err := s.env.f2bValidate(x); err == nil {
			t.Errorf("case %d accepted: %+v", i, x)
		}
	}
	// Without a web server only SSH is offered.
	_ = os.Remove(filepath.Join(s.root, nginxBin))
	if got := s.env.f2bAvailable(); !slices.Equal(got, []string{"sshd"}) {
		t.Errorf("available %v", got)
	}
}

func TestFail2banConfig(t *testing.T) {
	c := f2bConfig(f2bSettings{BanMin: 120, FindMin: 15, MaxRetry: 4, Ignore: []string{"203.0.113.7/32"}, Jails: []string{"sshd", "nginx-http-auth"}}, []int{22, 2222})
	for _, want := range []string{"[DEFAULT]\n", "bantime = 7200\n", "findtime = 900\n", "maxretry = 4\n", "ignoreip = 127.0.0.1/8 ::1 203.0.113.7/32\n",
		"banaction = nftables-multiport\n", "[sshd]\nenabled = true\nport = 22,2222\nbackend = systemd\njournalmatch = _SYSTEMD_UNIT=ssh.service\n",
		"[nginx-http-auth]\nenabled = true\nport = http,https\nbackend = auto\nlogpath = /var/log/nginx/*error.log\n"} {
		if !strings.Contains(c, want) {
			t.Errorf("config misses %q:\n%s", want, c)
		}
	}
	if strings.Contains(c, "nginx-botsearch") || strings.Contains(c, "apache") {
		t.Errorf("unchosen jail in config:\n%s", c)
	}
	// SSH is in even when the list is empty.
	if c := f2bConfig(f2bSettings{BanMin: 1, FindMin: 1, MaxRetry: 1}, []int{22}); !strings.Contains(c, "[sshd]\nenabled = true") || !strings.Contains(c, "ignoreip = 127.0.0.1/8 ::1\n") {
		t.Errorf("minimal config:\n%s", c)
	}
}

func TestFail2banParse(t *testing.T) {
	if got := f2bParseJails("`- Jail list:\tsshd, nginx-http-auth, my-own-jail\n"); !slices.Equal(got, []string{"sshd", "nginx-http-auth"}) {
		t.Errorf("jails %v", got)
	}
	st := f2bParseJail("sshd", "   |- Currently banned:\t1\n   |- Total banned:\t7\n   `- Banned IP list:\t192.0.2.1 ::ffff:192.0.2.9 junk 2001:db8::1 192.0.2.1\n")
	if !slices.Equal(st.Banned, []string{"192.0.2.1", "192.0.2.9", "2001:db8::1"}) || st.TotalBanned != 7 || st.BannedCount != 3 {
		t.Errorf("jail %+v", st)
	}
	if st := f2bParseJail("sshd", ""); st.Banned == nil || len(st.Banned) != 0 {
		t.Errorf("empty %+v", st)
	}
}

func TestFail2banInstallAndSet(t *testing.T) {
	s := f2bSys(t, false)
	h := Fail2banActions(s.env)
	ctx := context.Background()
	out, err := h["fail2ban.set"](ctx, f2bOp("fail2ban.set", f2bGood))
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if m["installed"] != true {
		t.Errorf("out %v", m)
	}
	calls := strings.Join(s.calls, "\n")
	for _, want := range []string{"apt-get install -y --no-install-recommends fail2ban python3-systemd nftables", "fail2ban-client -t", "systemctl enable fail2ban", "fail2ban-client reload"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in\n%s", want, calls)
		}
	}
	if strings.Index(calls, "fail2ban-client -t") > strings.Index(calls, "systemctl enable fail2ban") {
		t.Error("enabled before the check")
	}
	conf := s.read(t, f2bConf)
	if !strings.Contains(conf, "ignoreip = 127.0.0.1/8 ::1 203.0.113.7/32 10.0.0.0/8\n") || !strings.Contains(conf, "[nginx-http-auth]") {
		t.Errorf("config:\n%s", conf)
	}
	if got := s.read(t, "/etc/fail2ban/jail.conf"); got != "[DEFAULT]\nbantime = 10m\n" {
		t.Error("jail.conf was changed")
	}
	st := s.env.f2bStatus(ctx)
	if st["running"] != true || st["enabled"] != true {
		t.Errorf("status %v", st)
	}
	jails := st["jails"].([]f2bJailStatus)
	if len(jails) != 2 || jails[0].Name != "sshd" || !slices.Equal(jails[0].Banned, []string{"192.0.2.1", "2001:db8::5"}) {
		t.Errorf("jails %+v", jails)
	}

	// The check fails: the old file comes back and nothing is reloaded.
	s.failOn["fail2ban-client -t"] = true
	n := len(s.calls)
	if _, err := h["fail2ban.set"](ctx, f2bOp("fail2ban.set", `{"enabled":true,"bantime_minutes":5,"findtime_minutes":5,"maxretry":3,"ignore":[],"jails":[]}`)); err == nil {
		t.Fatal("failed check accepted")
	}
	if s.read(t, f2bConf) != conf || slices.Contains(s.calls[n:], "fail2ban-client reload") {
		t.Error("changed after a failed check")
	}
	if saved := s.env.f2bSaved(); saved.BanMin != 120 {
		t.Errorf("settings saved after a failed check: %+v", saved)
	}

	// Off stops and disables the service, keeps the file.
	delete(s.failOn, "fail2ban-client -t")
	if _, err := h["fail2ban.set"](ctx, f2bOp("fail2ban.set", `{"enabled":false,"bantime_minutes":5,"findtime_minutes":5,"maxretry":3,"ignore":[],"jails":[]}`)); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.calls, "systemctl disable --now fail2ban") {
		t.Error("not turned off")
	}
	// Unknown fields are refused.
	if _, err := h["fail2ban.set"](ctx, f2bOp("fail2ban.set", `{"enabled":true,"bantime_minutes":5,"findtime_minutes":5,"maxretry":3,"ignore":[],"jails":[],"action":"x"}`)); err == nil {
		t.Error("unknown field accepted")
	}
}

func TestFail2banUnban(t *testing.T) {
	s := f2bSys(t, true)
	h := Fail2banActions(s.env)
	ctx := context.Background()
	for _, bad := range []string{`{"jail":"sshd","address":"example.com"}`, `{"jail":"sshd","address":"1.2.3.4;reboot"}`, `{"jail":"sshd","address":"10.0.0.0/8"}`,
		`{"jail":"recidive","address":"1.2.3.4"}`, `{"jail":"sshd --x","address":"1.2.3.4"}`, `{"jail":"sshd","address":"1.2.3.4","x":1}`} {
		if _, err := h["fail2ban.unban"](ctx, f2bOp("fail2ban.unban", bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := h["fail2ban.unban"](ctx, f2bOp("fail2ban.unban", `{"jail":"sshd","address":"2001:DB8::5"}`)); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.calls, "fail2ban-client set sshd unbanip 2001:db8::5") {
		t.Errorf("calls %v", s.calls)
	}
}
