// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestParsePHPError(t *testing.T) {
	tests := []struct {
		line, kind, msg string
		ok              bool
	}{
		{`[15-Nov-2026 10:00:00 UTC] PHP Fatal error:  Uncaught Error: Call to undefined function foo() in /srv/apps/shop/current/index.php:3`, "fatal", "Uncaught Error: Call to undefined function foo() in /srv/apps/shop/current/index.php:3", true},
		{`[15-Nov-2026 10:00:00 Europe/Berlin] PHP Warning:  Undefined variable $x in /srv/apps/shop/current/a.php on line 5` + "\r\n", "warning", "Undefined variable $x in /srv/apps/shop/current/a.php on line 5", true},
		{`PHP Parse error:  syntax error, unexpected token "}" in /srv/apps/shop/current/b.php on line 9`, "parse", `syntax error, unexpected token "}" in /srv/apps/shop/current/b.php on line 9`, true},
		{`[15-Nov-2026 10:00:00 UTC] PHP Recoverable fatal error:  Object of class Foo could not be converted to string`, "fatal", "Object of class Foo could not be converted to string", true},
		{`[15-Nov-2026 10:00:00 UTC] PHP Fatal error:  Uncaught Exception: boom in /x.php:2 Stack trace: #0 {main}`, "fatal", "Uncaught Exception: boom in /x.php:2", true},
		{`[15-Nov-2026 10:00:00 UTC] PHP Notice:  Undefined index: a`, "", "", false},
		{`[15-Nov-2026 10:00:00 UTC] PHP Deprecated:  Creation of dynamic property`, "", "", false},
		{`Stack trace:`, "", "", false},
		{`#0 /srv/apps/shop/current/index.php(3): foo()`, "", "", false},
		{`[15-Nov-2026 10:00:00 UTC] my own message PHP Fatal error: no`, "", "", false},
		{`PHP Warning:  `, "", "", false},
		{``, "", "", false},
	}
	for _, tc := range tests {
		kind, msg, ok := parsePHPError(tc.line)
		if kind != tc.kind || msg != tc.msg || ok != tc.ok {
			t.Errorf("parsePHPError(%q) = %q, %q, %v, want %q, %q, %v", tc.line, kind, msg, ok, tc.kind, tc.msg, tc.ok)
		}
	}
}

func TestErrorPatternGroupsTheSameMistake(t *testing.T) {
	dir := "/srv/apps/shop"
	same := [][2]string{
		{`Uncaught PDOException: SQLSTATE[HY000] [2002] Connection refused in /srv/apps/shop/releases/20261115100000/vendor/db.php:42`,
			`Uncaught PDOException: SQLSTATE[HY000] [2002] Connection refused in /srv/apps/shop/releases/20261116090000/vendor/db.php:57`},
		{`Undefined array key "email" in /srv/apps/shop/current/form.php on line 12`,
			`Undefined array key "name" in /srv/apps/shop/current/form.php on line 14`},
		{`Order 5f3a9c1e8b7d not found for user 'anna'`, `Order 77ab12cd34ef not found for user 'bob'`},
		{`Cache key 0b8f2b3c-4a1e-4d2f-9c3a-1e2f3a4b5c6d missing`, `Cache key 9d8e7f6a-5b4c-4d3e-8f2a-1b2c3d4e5f6a missing`},
		{`cURL error 28 calling https://api.example.com/v1/orders?id=17&token=abc`, `cURL error 28 calling https://api.example.com/v1/orders?id=99`},
	}
	for _, p := range same {
		a, b := errorPattern(p[0], dir), errorPattern(p[1], dir)
		if a != b {
			t.Errorf("errorPattern differs:\n%q\n%q", a, b)
		}
		if strings.Contains(a, dir) || strings.ContainsAny(a, "0123456789") {
			t.Errorf("errorPattern(%q) = %q, still has the app folder or numbers", p[0], a)
		}
	}
	if got, want := errorPattern(`Undefined array key "email" in /srv/apps/shop/current/form.php on line 12`, dir), `Undefined array key "…" in current/form.php on line N`; got != want {
		t.Errorf("errorPattern = %q, want %q", got, want)
	}
	if errorPattern("Call to undefined function foo()", dir) == errorPattern("Call to undefined function bar()", dir) {
		t.Error("different functions should be different types")
	}
	if got := errorPattern(strings.Repeat("é", 1000), dir); utf8.RuneCountInString(got) > errPatternMax || !utf8.ValidString(got) {
		t.Errorf("long pattern not cut: %d runes", utf8.RuneCountInString(got))
	}
}

func TestScrubSecrets(t *testing.T) {
	tests := []struct{ in, keep string }{
		{`Uncaught PDOException: connect to mysql://shop:Hunter2Secret@127.0.0.1/shop failed`, "mysql://[hidden]@"},
		{`GET /login?user=anna&password=Hunter2Secret&next=/home failed`, "user=anna"},
		{`api_key=Hunter2Secret in config`, "api_key=[hidden]"},
		{`{"username":"anna","password":"Hunter2Secret"}`, `"username":"anna"`},
		{`$config['db_password'] => 'Hunter2Secret'`, "db_password"},
		{`Authorization: Bearer Hunter2SecretXYZ123 rejected`, "rejected"},
		// Fake keys are put together here so secret scanners don't mistake the test for a leak.
		{"token " + "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJ" + "zdWIiOiJ4In0.Hunter2Secret expired", "expired"},
		{"Stripe said no for sk_" + "live_Hunter2Secret00", "Stripe said no"},
		{"AWS key AKIA" + "HUNTER2SECRET000 refused", "AWS key"},
		{`Session Hunter2Secret9f8e7d6c5b4a3f2e1d0c not found`, "not found"},
		{`Mail to anna.smith+Hunter2Secret@example.co.uk bounced`, "[email] bounced"},
	}
	for _, tc := range tests {
		got := scrubSecrets(tc.in)
		if strings.Contains(got, "Hunter2Secret") || strings.Contains(strings.ToLower(got), "hunter2secret") {
			t.Errorf("scrubSecrets(%q) = %q, secret still there", tc.in, got)
		}
		if !strings.Contains(got, tc.keep) {
			t.Errorf("scrubSecrets(%q) = %q, want it to keep %q", tc.in, got, tc.keep)
		}
	}
	// Ordinary text stays readable.
	for _, s := range []string{"Call to undefined function wc_get_order() in current/wp-content/plugins/shop/shop.php:120",
		"Allowed memory size of 134217728 bytes exhausted (tried to allocate 20480 bytes)"} {
		if got := scrubSecrets(s); got != s {
			t.Errorf("scrubSecrets(%q) = %q, want it unchanged", s, got)
		}
	}
	if got := scrubSecrets("a\x1b[31mred b\x00c"); strings.ContainsAny(got, "\x1b \x00") {
		t.Errorf("control characters kept: %q", got)
	}
}

func writePHPLog(t *testing.T, f *fakeSys, s string, appendTo bool) string {
	t.Helper()
	p := filepath.Join(f.root, appsDir, "shop", "logs", "php-error.log")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	flag := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	if appendTo {
		flag = os.O_CREATE | os.O_WRONLY | os.O_APPEND
	}
	fh, err := os.OpenFile(p, flag, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fh.WriteString(s); err != nil {
		t.Fatal(err)
	}
	if err := fh.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

const (
	fatalLine = "[15-Nov-2026 10:00:00 UTC] PHP Fatal error:  Uncaught PDOException: SQLSTATE[HY000] [1045] Access denied, dsn mysql://shop:Hunter2Secret@db/shop in /srv/apps/shop/current/db.php:42\n"
	stackLine = "Stack trace:\n#0 /srv/apps/shop/current/index.php(3): connect('Hunter2Secret')\n#1 {main}\n  thrown in /srv/apps/shop/current/db.php on line 42\n"
	warnLine  = "[15-Nov-2026 10:00:01 UTC] PHP Warning:  Undefined array key \"email\" in /srv/apps/shop/current/form.php on line 12\n"
)

func TestStatsPHPErrors(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	createShop(t, env)
	writePHPLog(t, f, fatalLine, false) // before the first sample: not counted
	now := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	s := &Stats{Env: env, Out: filepath.Join(f.root, "stats.json"), Now: func() time.Time { return now }}
	if got := s.Sample(context.Background())[0]; got.PHPErrors != 0 || len(got.ErrorTypes) != 0 {
		t.Fatalf("first sample %+v", got)
	}

	warn2 := strings.Replace(strings.Replace(warnLine, `"email"`, `"name"`, 1), "line 12", "line 30", 1)
	writePHPLog(t, f, fatalLine+stackLine+fatalLine+warnLine+warn2+"[15-Nov-2026 10:00:02 UTC] PHP Notice:  x\n"+"[15-Nov-2026 10:00:03 UTC] PHP Warning:  half", true)
	now = now.Add(time.Minute)
	got := s.Sample(context.Background())[0]
	if got.PHPErrors != 2 || got.PHPWarnings != 2 || len(got.ErrorTypes) != 2 {
		t.Fatalf("second sample %+v", got)
	}
	for _, et := range got.ErrorTypes {
		if et.Count != 2 || len(et.ID) != 16 {
			t.Errorf("type %+v, want count 2", et)
		}
	}
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), "Hunter2Secret") || strings.Contains(string(b), "/srv/apps/shop") || strings.Contains(string(b), "thrown in") {
		t.Fatalf("raw text sent: %s", b)
	}

	// The half-written line is finished: counted once, now.
	writePHPLog(t, f, " in /srv/apps/shop/current/x.php on line 1\n", true)
	now = now.Add(time.Minute)
	if got := s.Sample(context.Background())[0]; got.PHPWarnings != 1 || got.PHPErrors != 0 {
		t.Fatalf("finished line %+v", got)
	}

	// Rotated (new file): read from its start.
	p := filepath.Join(f.root, appsDir, "shop", "logs", "php-error.log")
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	writePHPLog(t, f, fatalLine, false)
	now = now.Add(time.Minute)
	if got := s.Sample(context.Background())[0]; got.PHPErrors != 1 {
		t.Fatalf("after rotation %+v", got)
	}

	// Truncated in place (copytruncate): read from its start again.
	writePHPLog(t, f, warnLine, false)
	now = now.Add(time.Minute)
	if got := s.Sample(context.Background())[0]; got.PHPWarnings != 1 || got.PHPErrors != 0 {
		t.Fatalf("after truncation %+v", got)
	}

	// Removed, then made again later: the new file is read from its start.
	_ = os.Remove(p)
	now = now.Add(time.Minute)
	_ = s.Sample(context.Background())
	writePHPLog(t, f, fatalLine, false)
	now = now.Add(time.Minute)
	if got := s.Sample(context.Background())[0]; got.PHPErrors != 1 {
		t.Fatalf("after re-creation %+v", got)
	}
}

func TestStatsPHPErrorsBounded(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	createShop(t, env)
	writePHPLog(t, f, "", false)
	s := &Stats{Env: env, Now: time.Now}
	_ = s.Sample(context.Background())

	// Far more than one minute may read: only the newest part counts, and only whole lines.
	var b strings.Builder
	for i := 0; b.Len() < phpLogReadMax+(256<<10); i++ {
		b.WriteString("[15-Nov-2026 10:00:00 UTC] PHP Warning:  Undefined variable $v" + strings.Repeat("x", i%300) + " in a.php on line 1\n")
	}
	// A very long line is cut, not read whole.
	b.WriteString("PHP Fatal error:  " + strings.Repeat("y", 200<<10) + "\n")
	writePHPLog(t, f, b.String(), true)
	got := s.Sample(context.Background())[0]
	if got.PHPWarnings == 0 || got.PHPErrors != 1 {
		t.Fatalf("got %d warnings, %d errors", got.PHPWarnings, got.PHPErrors)
	}
	if len(got.ErrorTypes) > errTypesPerApp {
		t.Fatalf("%d types sent", len(got.ErrorTypes))
	}
	for _, et := range got.ErrorTypes {
		if utf8.RuneCountInString(et.Pattern) > errPatternMax || utf8.RuneCountInString(et.Sample) > errSampleMax {
			t.Fatalf("type too long: %d %d", len(et.Pattern), len(et.Sample))
		}
	}
	if total := got.PHPWarnings; total*60 > phpLogReadMax+(64<<10) {
		t.Fatalf("read more than the limit: %d lines", total)
	}
}

func TestStatsPHPErrorsSkipLinkedLog(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	createShop(t, env)
	secret := filepath.Join(f.root, "secret")
	if err := os.WriteFile(secret, []byte(fatalLine), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(f.root, appsDir, "shop", "logs")
	_ = os.MkdirAll(dir, 0o755)
	if err := os.Symlink(secret, filepath.Join(dir, "php-error.log")); err != nil {
		t.Fatal(err)
	}
	s := &Stats{Env: env, Now: time.Now}
	_ = s.Sample(context.Background())
	if err := os.WriteFile(secret, []byte(fatalLine+fatalLine), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := s.Sample(context.Background())[0]; got.PHPErrors != 0 {
		t.Fatalf("link followed: %+v", got)
	}
}

func TestErrorTypesLimitedPerBatch(t *testing.T) {
	c := &errorCounter{appDir: "/srv/apps/shop"}
	for i := 0; i < errTypesTracked+50; i++ {
		c.add("PHP Fatal error:  Call to undefined function f" + strings.Repeat("a", i%40) + strings.Repeat("b", i/40) + "()")
	}
	if len(c.types) != errTypesTracked || c.errors != errTypesTracked+50 {
		t.Fatalf("tracked %d types, %d errors", len(c.types), c.errors)
	}
	if got := c.top(3); len(got) != 3 {
		t.Fatalf("top(3) = %d types", len(got))
	}
	if got := c.top(0); len(got) != 0 {
		t.Fatalf("top(0) = %d types", len(got))
	}
}
