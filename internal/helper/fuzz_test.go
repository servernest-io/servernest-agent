// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

// Fuzz tests for the checks that stand between a signed operation's payload
// (or a customer's repository) and the commands and files the helper writes
// as root. Each test asserts the documented rule for anything accepted.
// Run one for longer with: go test -run='^$' -fuzz=FuzzGitBranch -fuzztime=3m

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// tricky are seeds every string fuzzer starts from.
var tricky = []string{
	"", " ", "a", "-", "--help", "-oProxyCommand=x", "..", "../x", "a/../b", "./a", "/", "//", "/etc/passwd",
	"a\nb", "a\rb", "a\x00b", "\t", "a b", "$(id)", "`id`", "a;b", "a|b", "a&b", "a'b", `a"b`, `a\b`, "*", "?", "[",
	"\u00e9", "\u65e5\u672c", "\u202e", "\u2028", "\ufeff", "\xff\xfe", "\uff21", "\u017f", "\u212a", strings.Repeat("a", 300), strings.Repeat("a/", 120),
}

func seed(f *testing.F, extra ...string) {
	for _, s := range append(append([]string{}, tricky...), extra...) {
		f.Add(s)
	}
}

func noControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return false
		}
	}
	return true
}

// FuzzAppName: accepted app names make safe Linux user names, file names and unit names.
func FuzzAppName(f *testing.F) {
	seed(f, "shop", "my-shop", "a1", "shop--x", "shop-", "1shop", "Shop", strings.Repeat("a", 28), strings.Repeat("a", 29))
	plain := regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	f.Fuzz(func(t *testing.T, name string) {
		if !appNameRe.MatchString(name) {
			return
		}
		if !plain.MatchString(name) || len(name) > 28 || strings.HasSuffix(name, "-") {
			t.Fatalf("app name %q accepted", name)
		}
		if u := appUser(name); !sshNameRe.MatchString(u) || len(u) > 32 {
			t.Fatalf("app user %q is not a valid Linux user name", u)
		}
		if filepath.Base(siteFile(name)) != siteFile(name) || filepath.Clean(filepath.Join("/x", name)) != "/x/"+name {
			t.Fatalf("app name %q is not a plain file name", name)
		}
	})
}

// FuzzDomain: accepted domains are lowercase DNS names with valid labels.
func FuzzDomain(f *testing.F) {
	seed(f, "example.com", "shop.example.co.uk", "xn--bcher-kva.example", "-a.com", "a-.com", "a..com", ".a.com", "a.com.", "A.COM", "a.c", "a_b.com",
		strings.Repeat("a", 63)+".com", strings.Repeat("a", 64)+".com")
	f.Fuzz(func(t *testing.T, d string) {
		if len(d) > 253 || !domainRe.MatchString(d) {
			return
		}
		labels := strings.Split(d, ".")
		if len(labels) < 2 {
			t.Fatalf("domain %q has one label", d)
		}
		for _, l := range labels {
			if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' || strings.ToLower(l) != l {
				t.Fatalf("domain %q has bad label %q", d, l)
			}
			for _, r := range l {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
					t.Fatalf("domain %q has %q", d, r)
				}
			}
		}
	})
}

// FuzzGitBranch: accepted branch names follow git check-ref-format and can never be read as an option.
func FuzzGitBranch(f *testing.F) {
	seed(f, "main", "feature/x", "release-1.2", "a..b", "a.lock", "a/.b", "a//b", "a@{1}", "@", "a/", "a.", "HEAD", "-b", "x/-y", "a~1", "a^", "a:b",
		"refs/heads/main", "#x", "a#b", "a+b=c", "x.lock/y")
	f.Fuzz(func(t *testing.T, b string) {
		if validGitBranch(b) != nil {
			return
		}
		switch {
		case b == "" || len(b) > 200 || b[0] == '-' || b == "@":
			t.Fatalf("branch %q accepted", b)
		case strings.Contains(b, "..") || strings.Contains(b, "@{") || strings.Contains(b, "//"):
			t.Fatalf("branch %q accepted", b)
		case strings.HasSuffix(b, "/") || strings.HasSuffix(b, ".") || strings.HasPrefix(b, "/"):
			t.Fatalf("branch %q accepted", b)
		case strings.ContainsAny(b, " ~^:?*[\\\x7f") || !noControl(b) || !utf8.ValidString(b):
			t.Fatalf("branch %q accepted", b)
		}
		for _, c := range strings.Split(b, "/") {
			if c == "" || c[0] == '.' || c[0] == '-' || strings.HasSuffix(c, ".lock") {
				t.Fatalf("branch %q has bad part %q", b, c)
			}
		}
		for _, r := range b {
			if r > unicode.MaxASCII {
				t.Fatalf("branch %q has non-ASCII", b)
			}
		}
	})
}

// FuzzGitRepo: accepted repositories are SSH addresses on the known providers (or the given GitLab server).
func FuzzGitRepo(f *testing.F) {
	seed(f, "git@github.com:you/shop.git", "git@bitbucket.org:team/repo", "git@github.com:-x/y", "git@github.com:x/../y", "git@evil.com:x/y",
		"ssh://git@github.com/x/y", "git@github.com:x/y\n", "git@github.com:x/y z", "git@github.com:x/.y", "git@github.com:x/y/z", "--upload-pack=x",
		"git@gitlab.com:a/b/c.git", "git@gitlab.example.com:a/b", "git@gitlab.com:a")
	f.Fuzz(func(t *testing.T, r string) {
		for _, host := range []string{"", "gitlab.example.com"} {
			if validGitRepo(r, host) != nil {
				continue
			}
			var rest string
			var ok bool
			hosts := []string{"github.com", "bitbucket.org", "gitlab.com"}
			if host != "" {
				hosts = []string{host}
			}
			h := ""
			for _, h = range hosts {
				if rest, ok = strings.CutPrefix(r, "git@"+h+":"); ok {
					break
				}
			}
			if !ok {
				t.Fatalf("repo %q accepted on another host", r)
			}
			parts := strings.Split(rest, "/")
			if len(parts) < 2 || (h != "gitlab.com" && h != host && len(parts) != 2) || strings.Contains(r, "..") || !noControl(r) || strings.ContainsAny(r, " \\") {
				t.Fatalf("repo %q accepted", r)
			}
			for _, p := range parts {
				if p == "" || p[0] == '-' || p[0] == '.' {
					t.Fatalf("repo %q has bad part %q", r, p)
				}
			}
		}
	})
}

// FuzzSharedPaths: accepted paths stay inside the repository, and each link points at its own shared copy.
func FuzzSharedPaths(f *testing.F) {
	for _, s := range []string{".env", "storage/", "a/b/c", "../x", "a/../../b", "/etc", "a//b", "a/./b", ".git", ".git/hooks", "-x", "a/-x", "a\\b", "a/", "a//", ".", "",
		"wp-content/uploads/", "日本", "a b"} {
		f.Add(s, "storage/")
	}
	const app = "/srv/apps/shop"
	code := app + "/releases/20261108120000-0123abcd/code"
	f.Fuzz(func(t *testing.T, a, b string) {
		out, err := parseSharedPaths([]string{a, b})
		if err != nil {
			return
		}
		for _, s := range out {
			if filepath.Clean(s.Rel) != s.Rel || filepath.IsAbs(s.Rel) || s.Rel == "." {
				t.Fatalf("path %q is not clean", s.Rel)
			}
			full := filepath.Join(code, s.Rel)
			if !strings.HasPrefix(full, code+"/") {
				t.Fatalf("path %q leaves the repository", s.Rel)
			}
			for _, c := range strings.Split(s.Rel, "/") {
				if c[0] == '-' || c == ".git" || c == ".." {
					t.Fatalf("path %q has bad part %q", s.Rel, c)
				}
			}
			if got := filepath.Join(filepath.Dir(full), s.Target); got != app+"/shared/"+s.Rel {
				t.Fatalf("link for %q points at %q", s.Rel, got)
			}
		}
	})
}

// FuzzCleanWebDir: the served folder is "." or a clean folder inside the repository.
func FuzzCleanWebDir(f *testing.F) {
	seed(f, "public", "web/public", ".", "./public", "public/")
	f.Fuzz(func(t *testing.T, d string) {
		got, err := cleanWebDir(d)
		if err != nil {
			return
		}
		if got != "." && (filepath.Clean(got) != got || !strings.HasPrefix(filepath.Join("/r", got), "/r/") || got[0] == '-') {
			t.Fatalf("web dir %q accepted as %q", d, got)
		}
	})
}

// FuzzCronSchedule: accepted schedules become a one-line systemd calendar made of plain characters.
func FuzzCronSchedule(f *testing.F) {
	seed(f, "*/5 * * * *", "0 3 * * *", "0 0 1 1 *", "@daily", "@hourly", "0 9 * * Mon-Fri", "0 9 * * 1,3,5", "0 0 * * 7", "0 0 * * 0-7", "1-5 * * * *",
		"60 * * * *", "* 24 * * *", "*/0 * * * *", "+1 * * * *", "-1 * * * *", "1-2-3 * * * *", "* * * * Sun-Sat", "0 0 1 * Mon", "*\n* * * *", "0 0 * * *; id")
	safe := regexp.MustCompile(`^[A-Za-z0-9*/.,: -]+$`)
	f.Fuzz(func(t *testing.T, expr string) {
		cal, err := cronToCalendar(expr)
		if err != nil {
			return
		}
		if !safe.MatchString(cal) {
			t.Fatalf("schedule %q became %q", expr, cal)
		}
		if again, _ := cronToCalendar(expr); again != cal {
			t.Fatalf("schedule %q is not stable", expr)
		}
	})
}

// FuzzValidCommand: accepted job commands are one line and not too long.
func FuzzValidCommand(f *testing.F) {
	seed(f, "php artisan schedule:run", "echo ok\n", "\x00")
	f.Fuzz(func(t *testing.T, c string) {
		if validCommand(c) != nil {
			return
		}
		if strings.ContainsAny(c, "\n\r\x00") || len(c) > maxCommand || strings.TrimSpace(c) == "" {
			t.Fatalf("command %q accepted", c)
		}
	})
}

// FuzzParseSSHKey: an accepted key is written back as one plain "type base64" line that reads as the same key.
func FuzzParseSSHKey(f *testing.F) {
	seed(f,
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb0ak3Rjzrq1BUZ6F1ZnUO7mEpRGOyVfCKZbGxM3hGu anna@laptop",
		`command="id" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb0ak3Rjzrq1BUZ6F1ZnUO7mEpRGOyVfCKZbGxM3hGu`,
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb0ak3Rjzrq1BUZ6F1ZnUO7mEpRGOyVfCKZbGxM3hGu\nssh-ed25519 AAAA",
		"ssh-dss AAAAB3NzaC1kc3MAAACBAP",
		"-----BEGIN OPENSSH PRIVATE KEY-----",
	)
	f.Fuzz(func(t *testing.T, s string) {
		k, err := parseSSHKey(s)
		if err != nil {
			return
		}
		if strings.ContainsAny(k.Key, "\r\n\x00") || strings.Count(k.Key, " ") != 1 || !strings.HasPrefix(k.Key, k.Type+" ") {
			t.Fatalf("key line %q", k.Key)
		}
		pk, comment, opts, rest, err := ssh.ParseAuthorizedKey([]byte(k.Key))
		if err != nil || comment != "" || len(opts) > 0 || len(rest) > 0 {
			t.Fatalf("stored key %q does not read back: %v", k.Key, err)
		}
		if ssh.FingerprintSHA256(pk) != k.Fingerprint {
			t.Fatalf("stored key %q changed", k.Key)
		}
		if k.Type == ssh.KeyAlgoRSA && k.Bits < 2048 {
			t.Fatalf("short RSA key accepted")
		}
	})
}

// FuzzCleanLabel: key names are short and have no control characters.
func FuzzCleanLabel(f *testing.F) {
	seed(f, "Anna's laptop")
	f.Fuzz(func(t *testing.T, s string) {
		got, err := cleanLabel(s)
		if err != nil {
			return
		}
		if got == "" || utf8.RuneCountInString(got) > 60 || strings.ContainsAny(got, "\r\n\x00") {
			t.Fatalf("label %q accepted as %q", s, got)
		}
	})
}

// FuzzPHPSettings: accepted settings render the fixed pool lines, with a real timezone and no extra lines.
func FuzzPHPSettings(f *testing.F) {
	f.Add(256, 64, 64, 60, 1000, 5, "UTC", true)
	f.Add(256, 64, 64, 60, 1000, 0, "Europe/Berlin", false)
	f.Add(256, 64, 64, 60, 1000, 0, "America/Argentina/Buenos_Aires", false)
	for _, tz := range []string{"Local", "local", "../etc", "Europe/../UTC", "Europe/Berlin\n", "Etc/GMT+5", "posixrules", "Factory", "zone.tab", "Europe", "Asia/Tokyo extra"} {
		f.Add(256, 64, 64, 60, 1000, 0, tz, true)
	}
	f.Fuzz(func(t *testing.T, mem, up, post, exec, vars, workers int, tz string, opc bool) {
		s := PHPSettings{MemoryMB: mem, UploadMB: up, PostMB: post, MaxExecutionSecs: exec, MaxInputVars: vars, Workers: workers, Timezone: tz, OPcache: &opc}
		if s.Validate() != nil {
			return
		}
		if n := strings.Count(poolSettings(s), "\n"); n != 9 {
			t.Fatalf("pool settings have %d lines for %+v", n, s)
		}
		if tz != "UTC" {
			if tz == "Local" || !noControl(tz) || strings.ContainsAny(tz, " \\=;") || strings.Contains(tz, "..") {
				t.Fatalf("timezone %q accepted", tz)
			}
			if loc, err := time.LoadLocation(tz); err != nil || loc.String() != tz {
				t.Fatalf("timezone %q is not a real zone", tz)
			}
		}
	})
}

// FuzzDBSettings: accepted database settings are exactly the listed names, in range.
func FuzzDBSettings(f *testing.F) {
	f.Add("max_connections", 100, "slow_query_log", 1)
	f.Add("max_connections\n[client]", 1, "x", 2)
	f.Fuzz(func(t *testing.T, k1 string, v1 int, k2 string, v2 int) {
		s := RecommendDB(4096, 2)
		s[k1] = v1
		s[k2] = v2
		if s.Validate() != nil {
			return
		}
		lines := strings.Split(strings.TrimSpace(dbConfig(s, dbEngine{})), "\n")
		if len(lines) != 2+len(dbSpecs) {
			t.Fatalf("config has %d lines", len(lines))
		}
	})
}

// FuzzFirewallRule: accepted rules make one nftables line per address family, with a quoted plain comment nft can load.
func FuzzFirewallRule(f *testing.F) {
	f.Add(80, 0, "tcp", "Web", "203.0.113.5", "2001:db8::/32")
	f.Add(1000, 2000, "udp", "Games (EU)", "10.0.0.0/8", "")
	f.Add(22, 0, "tcp", "a\" accept; drop", "1.2.3.4", "")
	f.Add(22, 0, "tcp", strings.Repeat("日", 60), "", "")
	f.Add(22, 0, "tcp", "x", "::ffff:1.2.3.4", "fe80::1%eth0")
	f.Add(22, 0, "tcp", "x", "1.2.3.4/33", " 1.2.3.4 ")
	f.Add(0, 0, "icmp", "", "example.com", "")
	f.Fuzz(func(t *testing.T, from, to int, proto, label, s1, s2 string) {
		var srcs []string
		for _, s := range []string{s1, s2} {
			if s != "" {
				srcs = append(srcs, s)
			}
		}
		c, err := fwValidate(fwConfig{Enabled: true, Rules: []fwRule{{From: from, To: to, Protocol: proto, Label: label, Sources: srcs}}})
		if err != nil {
			return
		}
		r := c.Rules[0]
		if r.From < 1 || r.To > 65535 || r.From > r.To || (r.Protocol != "tcp" && r.Protocol != "udp") {
			t.Fatalf("rule accepted: %+v", r)
		}
		// nft refuses comments longer than 128 bytes.
		if strings.ContainsAny(r.Label, "\"\\\n\r;{}") || len(r.Label) > 128 || !noControl(r.Label) {
			t.Fatalf("label %q accepted", r.Label)
		}
		for _, s := range r.Sources {
			p, err := netip.ParsePrefix(s)
			if err != nil || p.String() != s || p.Masked() != p || p.Addr().Is4In6() || p.Addr().Zone() != "" {
				t.Fatalf("source %q accepted", s)
			}
		}
		base := strings.Count(fwRuleset(fwConfig{Enabled: true, Rules: []fwRule{}}, []int{22}), "\n")
		got := strings.Count(fwRuleset(c, []int{22}), "\n") - base
		if got < 1 || got > 2 {
			t.Fatalf("one rule became %d lines", got)
		}
	})
}

// FuzzF2bSettings: accepted fail2ban settings only hold listed jails and real addresses, and render one line each.
func FuzzF2bSettings(f *testing.F) {
	root := f.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "/usr/sbin"), 0o755)
	_ = os.WriteFile(filepath.Join(root, nginxBin), nil, 0o755)
	e := &AppEnv{Root: root, StateDir: filepath.Join(root, "state")}
	f.Add(60, 10, 5, "203.0.113.0/24", "nginx-http-auth")
	f.Add(60, 10, 5, "1.2.3.4\nbantime = 1", "sshd")
	f.Add(60, 10, 5, "", "apache-auth")
	f.Add(60, 10, 5, "", "recidive")
	f.Fuzz(func(t *testing.T, ban, find, retry int, ignore, jail string) {
		s := f2bSettings{Enabled: true, BanMin: ban, FindMin: find, MaxRetry: retry, Ignore: []string{ignore}, Jails: []string{jail}}
		out, err := e.f2bValidate(s)
		if err != nil {
			return
		}
		for _, j := range out.Jails {
			if _, ok := f2bJailByName(j); !ok {
				t.Fatalf("jail %q accepted", j)
			}
		}
		for _, a := range out.Ignore {
			if _, err := netip.ParsePrefix(a); err != nil {
				t.Fatalf("ignore %q accepted", a)
			}
		}
		conf := f2bConfig(out, []int{22})
		for _, l := range strings.Split(conf, "\n") {
			if strings.HasPrefix(l, "ignoreip = ") && strings.ContainsAny(l, "=\r") && strings.Count(l, "=") != 1 {
				t.Fatalf("ignore line %q", l)
			}
		}
		if strings.Count(conf, "[DEFAULT]") != 1 || strings.Count(conf, "bantime =") != 1 {
			t.Fatalf("config has extra lines:\n%s", conf)
		}
	})
}

// FuzzVarnish: accepted cache rules render one VCL line each, and each rule matches what it names.
func FuzzVarnish(f *testing.F) {
	f.Add(256, 3600, "/cart", "session_*")
	f.Add(256, 3600, "/a\"); }", "x\"")
	f.Add(256, 3600, "/a/../b", "a*b")
	f.Add(256, 3600, "/a.b/", "a-b")
	f.Fuzz(func(t *testing.T, mem, ttl int, path, cookie string) {
		v := appVarnish{MemoryMB: mem, TTLSeconds: ttl, ExcludePaths: []string{path}, ExcludeCookies: []string{cookie}}
		if v.Validate() != nil {
			return
		}
		if strings.ContainsAny(path+cookie, "\"\\\n{}%; ") {
			t.Fatalf("rule %q / %q accepted", path, cookie)
		}
		re := regexp.MustCompile(pathRule(path))
		if !re.MatchString(path) || !re.MatchString(strings.TrimSuffix(path, "/")+"/x") {
			t.Fatalf("rule for %q does not match it", path)
		}
		cre := regexp.MustCompile("^(?:" + cookiePattern([]string{cookie}) + ")$")
		if !cre.MatchString(strings.TrimSuffix(cookie, "*")) {
			t.Fatalf("cookie rule for %q does not match it", cookie)
		}
		rec := appRecord{Name: "shop", Domain: "shop.example.com", Varnish: &v}
		vcl, err := varnishVCL(rec, stackNginx)
		if err != nil {
			t.Fatal(err)
		}
		v0 := v
		v0.ExcludePaths = nil
		rec.Varnish = &v0
		base, _ := varnishVCL(rec, stackNginx)
		if strings.Count(vcl, "\n") != strings.Count(base, "\n")+1 {
			t.Fatalf("one path became more than one VCL line")
		}
	})
}

// FuzzValidEndpoint: accepted storage addresses are plain https (or http on a private address) with no login, path or query.
func FuzzValidEndpoint(f *testing.F) {
	seed(f, "https://s3.example.com", "https://s3.example.com:9000", "http://10.0.0.5:9000", "http://8.8.8.8", "http://localhost",
		"https://user:pw@s3.example.com", "https://s3.example.com/x", "https://a%0ab", "https://[::1]", "http://[fd00::1]:9000", "file:///etc", "https://s3.example.com?x", "https://s3.example.com#x")
	f.Fuzz(func(t *testing.T, raw string) {
		strictOK := validEndpoint(raw, false) == nil
		if validEndpoint(raw, true) != nil {
			if strictOK {
				t.Fatalf("endpoint %q accepted without private networks but refused with them", raw)
			}
			return
		}
		if !noControl(raw) || strings.ContainsAny(raw, " \\@?#") {
			t.Fatalf("endpoint %q accepted", raw)
		}
		switch {
		case strings.HasPrefix(raw, "https://"):
		case strings.HasPrefix(raw, "http://"):
			host := strings.TrimSuffix(strings.TrimPrefix(raw, "http://"), "/")
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			// Only a private address; never this server or a metadata address (#281).
			a, err := netip.ParseAddr(strings.Trim(host, "[]"))
			if err != nil || !a.Unmap().IsPrivate() || egressCheck(a, true) != nil {
				t.Fatalf("plain http to %q accepted", raw)
			}
			// Without the customer's "private network" box, plain http is never accepted (#524).
			if strictOK {
				t.Fatalf("plain http to %q accepted without private networks", raw)
			}
		default:
			t.Fatalf("endpoint %q accepted", raw)
		}
	})
}

// FuzzMigrateTarget: accepted destinations can't be read as an ssh option and have a pinned ed25519 key.
func FuzzMigrateTarget(f *testing.F) {
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb0ak3Rjzrq1BUZ6F1ZnUO7mEpRGOyVfCKZbGxM3hGu"
	for _, h := range []string{"203.0.113.9", "new.example.com", "-oProxyCommand=x", "::1", "a..b", "host\n", "fe80::1%eth0"} {
		f.Add(h, 22, "snmig-0123456789abcdefghjk", key)
	}
	// Found by CI's fuzzing: a \r inside the base64 part used to be accepted.
	f.Add("203.0.113.9", 22, "snmig-00000000000000000000", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA0\r00000000000000000000000000000000000000000")
	f.Fuzz(func(t *testing.T, host string, port int, user, hk string) {
		if validMigrateTarget(migrateTarget{Host: host, Port: port, User: user, HostKey: hk}) != nil {
			return
		}
		if host == "" || host[0] == '-' || !noControl(host) || strings.ContainsAny(host, " @%/") || port < 1 || port > 65535 {
			t.Fatalf("destination %q:%d accepted", host, port)
		}
		if !migrateUserRe.MatchString(user) || strings.ContainsAny(hk, "\n\r") {
			t.Fatalf("login %q / key %q accepted", user, hk)
		}
	})
}

// FuzzSafeLink: an allowed link target always resolves inside the root.
func FuzzSafeLink(f *testing.F) {
	seed(f, "x", "../x", "../../x", "a/../../x", "./a", "../a/b")
	const root = "/srv/stage"
	f.Fuzz(func(t *testing.T, target string) {
		dir := root + "/a/b"
		if !safeLink(root, dir, target) {
			return
		}
		res := filepath.Clean(filepath.Join(dir, target))
		if res != root && !strings.HasPrefix(res, root+"/") {
			t.Fatalf("link %q leaves the root: %q", target, res)
		}
		seenName := false
		for _, seg := range strings.Split(target, "/") {
			if seg == ".." && seenName {
				t.Fatalf("link %q has .. after a name", target)
			}
			if seg != "" && seg != "." && seg != ".." {
				seenName = true
			}
		}
	})
}

// FuzzPHPConstraint reads composer.json requirements from a customer's repository: it must never panic.
func FuzzPHPConstraint(f *testing.F) {
	seed(f, "^8.1", ">=7.4 <8.3", "~8.2.0", "8.1.*", "^7.4 || ^8.0", ">=8.0,<8.4", "8.x-dev", "*", ">= 8", "^v8", "|| ^8", "^8.1|^8.2", "=8.2.1", "!=8.0")
	f.Fuzz(func(t *testing.T, c string) {
		ok, known := phpSatisfies(c, "8.2.10")
		if !known && !ok {
			t.Fatalf("%q blocked a version although it could not be read", c)
		}
		_, _ = phpSatisfies(c, c)
		_, _, _, _ = parseVer(c)
	})
}

// FuzzToolOutputParsers: parsers of command output never panic on odd text.
func FuzzToolOutputParsers(f *testing.F) {
	f.Add([]byte(`{"advisories":{"a/b":[{"packageName":"a/b","title":"t","cve":"CVE-1","link":"javascript:x","affectedVersions":"<1","severity":"high"}]},"abandoned":{"c/d":null}}`))
	f.Add([]byte(`[{"name":"akismet","status":"active","version":"5.3","update_version":""}]`))
	f.Add([]byte("Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, nginx-http-auth\n"))
	f.Add([]byte("tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=10,fd=6))\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if advs, _, err := parseAudit(b); err == nil {
			for _, a := range advs {
				if a.Link != "" && !strings.HasPrefix(a.Link, "https://") {
					t.Fatalf("link %q kept", a.Link)
				}
			}
		}
		_, _ = parseWPItems(b)
		_ = f2bParseJails(string(b))
		_ = f2bParseJail("sshd", string(b))
		_ = fwParseListening(string(b))
	})
}

// FuzzExtRequest: only listed PHP extensions pass.
func FuzzExtRequest(f *testing.F) {
	seed(f, "intl", "gd", "imagick", "php8.2-intl", "intl; id")
	f.Fuzz(func(t *testing.T, m string) {
		if validExtRequest([]string{m}) != nil {
			return
		}
		if _, ok := phpExtPackages[m]; !ok {
			t.Fatalf("extension %q accepted", m)
		}
	})
}

// The PHP error log is written by the app, so anything may be in it.
func FuzzPHPErrorLine(f *testing.F) {
	for _, s := range []string{
		"[15-Nov-2026 10:00:00 UTC] PHP Fatal error:  Uncaught Error: x in /srv/apps/shop/current/a.php:3",
		"PHP Warning:  Undefined array key \"email\" in /srv/apps/shop/a.php on line 12",
		"PHP Parse error:  syntax error, unexpected '}' Stack trace: #0",
		"[\x00] PHP Warning:  \xff\xfe password=abc mysql://u:p@h/db anna@example.com",
		"PHP Fatal error:  " + strings.Repeat("\"'", 50),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		kind, msg, ok := parsePHPError(line)
		if !ok {
			return
		}
		if kind != "fatal" && kind != "parse" && kind != "warning" || msg == "" {
			t.Fatalf("parsePHPError(%q) = %q, %q", line, kind, msg)
		}
		for _, out := range []string{errorPattern(msg, "/srv/apps/shop"), errorSample(msg, "/srv/apps/shop")} {
			if !utf8.ValidString(out) || utf8.RuneCountInString(out) > errSampleMax || strings.ContainsAny(out, "\n\r\x00") {
				t.Fatalf("bad output %q for %q", out, line)
			}
		}
	})
}

// FuzzSFTPSettings: SFTP host, user and folder end up in the ssh command restic runs, which restic
// splits on spaces and commas. Anything accepted must be one plain word that is not an option.
func FuzzSFTPSettings(f *testing.F) {
	seed(f, "storage.example.com", "u123456.your-storagebox.de", "2001:db8::1", "fe80::1%eth0", "10.0.0.5", "a..b", "a,b",
		"u123456-sub1", "backups/servernest", "/home/bk/backups", "./a", "a/./b", "a/.hidden", "-p", "a b")
	e := &AppEnv{StateDir: "/var/lib/servernest-helper"}
	f.Fuzz(func(t *testing.T, s string) {
		plain := func(v string) {
			if strings.HasPrefix(v, "-") || strings.ContainsAny(v, " ,\t\r\n\"'\\`$;|&") || !utf8.ValidString(v) {
				t.Fatalf("unsafe value %q accepted", v)
			}
		}
		if validSFTPHost(s) {
			plain(s)
			// ssh connects to the checked address only; the name only files the pinned host key (#281).
			for _, port := range []int{22, 23} {
				cfg := backupConfig{Type: "sftp", SFTPHost: s, SFTPUser: "u1", SFTPPort: port, SFTPAuth: "key"}
				alias := knownhosts.Normalize(net.JoinHostPort(s, strconv.Itoa(port)))
				cmd, err := e.sftpCommand(cfg, netip.MustParseAddr("203.0.113.9"))
				if err != nil || !strings.HasSuffix(cmd, " -- 203.0.113.9 sftp") || !strings.Contains(cmd, " -o HostKeyAlias="+alias+" ") {
					t.Fatalf("host %q: %q %v", s, cmd, err)
				}
				if _, err := e.sftpCommand(cfg, netip.Addr{}); err == nil {
					t.Fatalf("host %q: command without a checked address", s)
				}
			}
		}
		if sftpUserRe.MatchString(s) {
			plain(s)
		}
		if validSFTPPath(s) {
			plain(s)
			for _, part := range strings.Split(strings.TrimPrefix(s, "/"), "/") {
				if part == "" || strings.HasPrefix(part, ".") {
					t.Fatalf("path %q has an empty, hidden or dot part", s)
				}
			}
		}
		if err := validRepoPassword([]byte(s)); err == nil {
			if strings.TrimSpace(s) != s || strings.ContainsAny(s, "\r\n\x00") || utf8.RuneCountInString(s) < 12 {
				t.Fatalf("password %q accepted", s)
			}
		}
	})
}

// smartctl's JSON comes from a program reading disk firmware; anything it gives must be safe to
// pass back to smartctl as an argument and to the agent as text.
func FuzzSmartScan(f *testing.F) {
	for _, name := range []string{"scan-scsi.json", "scan-nvme.json", "scan-megaraid.json", "scan-vm.json"} {
		b, err := os.ReadFile(filepath.Join("testdata", "smartctl", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"devices":[{"name":"/dev/sda","type":"sat"},{"name":"-a","type":"x"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		devs, _, _ := parseSmartScan(b)
		if len(devs) > smartMaxDisks {
			t.Fatalf("%d devices", len(devs))
		}
		for _, d := range devs {
			if !strings.HasPrefix(d.Name, "/dev/") || strings.Contains(d.Name, "..") || strings.HasPrefix(d.Type, "-") ||
				!smartDevRe.MatchString(d.Name) || !smartTypeRe.MatchString(d.Type) || strings.ContainsAny(d.Name+d.Type, " \t\n;$`'\"\\") {
				t.Fatalf("accepted %q %q", d.Name, d.Type)
			}
		}
	})
}

// Whatever surrounds them, planted secrets never come out of the scrubber.
func FuzzScrubSecrets(f *testing.F) {
	f.Add("Uncaught Exception: login failed", "in a.php:3")
	f.Add("GET /x?a=1", "&b=2")
	f.Add("\"", "\"")
	f.Add("'", "'")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, before, after string) {
		for _, planted := range []string{
			" password=Zq9Secret7Wx ",
			" https://bob:Zq9Secret7Wx@example.com/ ",
			" Bearer Zq9Secret7Wx ",
			" carol.jones@example.org ",
			" sk_" + "live_Zq9Secret7Wx ", // put together so secret scanners don't flag the test
		} {
			in := before + planted + after
			out := scrubSecrets(in)
			if strings.Contains(out, "Zq9Secret7Wx") || strings.Contains(out, "carol.jones@") {
				t.Fatalf("scrubSecrets(%q) = %q", in, out)
			}
			if !utf8.ValidString(out) {
				t.Fatalf("invalid UTF-8 from %q", in)
			}
			for _, s := range []string{errorPattern(in, "/srv/apps/x"), errorSample(in, "/srv/apps/x")} {
				if strings.Contains(s, "Zq9Secret7Wx") || strings.Contains(s, "carol.jones@") {
					t.Fatalf("secret in %q from %q", s, in)
				}
			}
		}
	})
}

// FuzzParseCurrentKey: the key ID from `restic key list --json` goes into argv of `restic key remove`.
func FuzzParseCurrentKey(f *testing.F) {
	seed(f, `[{"current":true,"id":"a5dadbb5"}]`, `[{"current":true,"id":"-a"}]`, `[{"current":true,"id":"a5dadbb5"},{"current":true,"id":"b5dadbb5"}]`)
	f.Fuzz(func(t *testing.T, s string) {
		id, err := parseCurrentKey(s)
		if err == nil && !regexp.MustCompile(`^[0-9a-f]{8,64}$`).MatchString(id) {
			t.Fatalf("key ID %q accepted", id)
		}
	})
}

func FuzzSmartDisk(f *testing.F) {
	// Small seeds only: the fuzzer minimises every new input, which takes long for the 30 KB samples.
	for _, name := range []string{"nvme.json", "nvme-media-errors.json", "scsi.json", "asleep.json", "vm-virtio.json"} {
		b, err := os.ReadFile(filepath.Join("testdata", "smartctl", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"smartctl":{"version":[7,4],"exit_status":0},"device":{"protocol":"ATA"},"model_name":"X","rotation_rate":0,` +
		`"smart_support":{"available":true,"enabled":true},"smart_status":{"passed":false},"temperature":{"current":41,"op_limit_max":70},` +
		`"ata_smart_attributes":{"table":[{"id":5,"name":"Reallocated_Sector_Ct","value":1,"thresh":5,"when_failed":"now","flags":{"prefailure":true},"raw":{"value":12,"string":"12"}},` +
		`{"id":197,"value":100,"raw":{"value":1099511627776,"string":"3 (0 0)"}},{"id":177,"name":"Wear_Leveling_Count","value":81}]},` +
		`"ata_device_statistics":{"pages":[{"number":7,"table":[{"name":"Percentage Used Endurance Indicator","value":19,"flags":{"valid":true}}]}]}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		d := parseSmartDisk(b, smartDev{"/dev/sda", "sat", "ATA"})
		switch d.State {
		case "ok", "asleep", "no_smart", "error":
		default:
			t.Fatalf("state %q", d.State)
		}
		for _, s := range append([]string{d.Model, d.Serial, d.Firmware}, d.FailingNow...) {
			if len(s) > 64 || !noControl(s) || !utf8.ValidString(s) {
				t.Fatalf("text %q", s)
			}
		}
		if len(d.FailingNow) > 8 || d.CapacityBytes < 0 || (d.WearPct != nil && (*d.WearPct < 0 || *d.WearPct > 255)) ||
			(d.TempC != nil && (*d.TempC < -40 || *d.TempC > 200)) || (d.Reallocated != nil && *d.Reallocated < 0) {
			t.Fatalf("out of range: %+v", d)
		}
	})
}
