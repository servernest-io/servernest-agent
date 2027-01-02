// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"servernest.io/agent/internal/config"
	"servernest.io/agent/internal/ops"
)

const testTransferPath = "/api/v1/agent/db-transfer/dbt_0123456789abcdefghjkmnpqrs"

// withTestServer trusts the test server's certificate and makes it this agent's
// control plane. Everything else about the transfer client (no proxy, no redirects)
// stays as in production.
func withTestServer(t *testing.T, env *AppEnv, srv *httptest.Server) string {
	t.Helper()
	t.Cleanup(srv.Close)
	prevTLS, prevWait := transferTLS, transferWait
	t.Cleanup(func() { transferTLS, transferWait = prevTLS, prevWait })
	cfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	transferTLS = func() *tls.Config { return cfg }
	transferWait = func(context.Context, time.Duration) error { return nil }
	env.ControlHost = srv.Listener.Addr().String()
	return srv.URL + testTransferPath
}

func transferOp(t *testing.T, typ string, p map[string]any) *ops.Operation {
	t.Helper()
	b, _ := json.Marshal(p)
	return &ops.Operation{ID: "op_tr", Type: typ, Payload: b}
}

// load is one run of a database client reading a dump on stdin.
type load struct {
	name  string
	args  []string
	env   []string
	input string
}

// transferFake is a server with one database "shop" (MariaDB, or PostgreSQL 17)
// owned by app "shop".
type transferFake struct {
	env       *AppEnv
	mu        sync.Mutex
	calls     []string // every command and SQL statement, in order
	loads     []load
	failLoads int    // the first n loads fail
	psql      string // what psql --version says
	sandbox   bool   // the client knows --sandbox
	dataBytes string // the size query's answer
	dumpSize  int    // bytes an export writes
	dumpCtx   context.Context
}

func (f *transferFake) record(c string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, c)
}

func (f *transferFake) joined() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, "\n")
}

func transferEnv(t *testing.T, dumpSize int) *transferFake {
	return transferEnvEngine(t, dumpSize, false)
}

func transferEnvEngine(t *testing.T, dumpSize int, pg bool) *transferFake {
	t.Helper()
	sys, env := newFakeSys(t, true, false)
	sys.users["appshop"] = true
	f := &transferFake{env: env, psql: "psql (PostgreSQL) 17.6 (Debian 17.6-1.pgdg120+1)", sandbox: true, dataBytes: "0", dumpSize: dumpSize}
	_ = os.MkdirAll(filepath.Join(env.StateDir, "databases"), 0o700)
	rec := dbRecord{Name: "shop", App: "shop"}
	if pg {
		rec.Engine = dbEnginePostgres
		_ = writeAtomic(env.pgStatePath(), "17\n", 0o600)
		bin := filepath.Join(env.Root, pgBinDir("17"), "postgres")
		_ = os.MkdirAll(filepath.Dir(bin), 0o755)
		_ = os.WriteFile(bin, nil, 0o755)
	}
	b, _ := json.Marshal(rec)
	_ = os.WriteFile(env.dbRecordPath("shop"), b, 0o600)
	ar, _ := json.Marshal(appRecord{Name: "shop", SystemUser: "appshop"})
	_ = os.MkdirAll(filepath.Dir(env.recordPath("shop")), 0o700)
	_ = os.WriteFile(env.recordPath("shop"), ar, 0o600)

	env.Run = func(_ context.Context, name string, args ...string) (string, error) {
		all := name + " " + strings.Join(args, " ")
		f.record(all)
		switch {
		case name == "setpriv" && strings.Contains(all, " cat "):
			return "DB_PASSWORD=s3cret\n", nil
		case strings.HasSuffix(name, "/psql") && strings.Contains(all, "--version"):
			return f.psql + "\n", nil
		case strings.Contains(all, "--no-defaults --sandbox --version"):
			if f.sandbox {
				return "mariadb from 11.4.3-MariaDB\n", nil
			}
			return "unknown option '--sandbox'", errors.New("exit 7")
		case strings.Contains(all, "--system-command=OFF --version"):
			return "unknown option '--system-command=OFF'", errors.New("exit 7")
		case name == "mariadb-dump" || name == "mysqldump": // the safety dump
			for _, a := range args {
				if file, ok := strings.CutPrefix(a, "--result-file="); ok {
					_ = os.WriteFile(file, []byte("-- safety\nCREATE TABLE old (id int);\n"+dumpTrailer+"\n"), 0o600)
				}
			}
		case strings.HasSuffix(name, "/pg_dump"): // the safety dump
			for i, a := range args {
				if a == "-f" {
					_ = os.WriteFile(args[i+1], []byte("CREATE TABLE \"public\".\"old\" (id int);\n"+pgDumpTrailer+"\n"), 0o600)
				}
			}
		}
		return "", nil
	}
	env.RunInput = func(_ context.Context, stdin, _ string, _ ...string) (string, error) {
		f.record("SQL " + strings.TrimSpace(stdin))
		switch {
		case strings.Contains(stdin, "DEFAULT_CHARACTER_SET_NAME"):
			return "utf8mb4\tutf8mb4_unicode_ci\n", nil
		case strings.Contains(stdin, "DATA_LENGTH"), strings.Contains(stdin, "pg_table_size"):
			return f.dataBytes + "\n", nil
		}
		return "", nil
	}
	env.RunStdin = func(_ context.Context, envv []string, stdin io.Reader, name string, args ...string) (string, error) {
		b, _ := io.ReadAll(stdin)
		f.mu.Lock()
		f.loads = append(f.loads, load{name: name, args: args, env: envv, input: string(b)})
		fail := len(f.loads) <= f.failLoads
		f.calls = append(f.calls, "LOAD "+name+" "+strings.Join(args, " "))
		f.mu.Unlock()
		if fail {
			return "ERROR 1064 (42000) at line 2: You have an error in your SQL syntax", errors.New("exit 1")
		}
		return "", nil
	}
	// Export: the dump tool writes to standard output.
	env.Stream = func(ctx context.Context, _ io.Reader, stdout io.Writer, _ []string, name string, args ...string) (string, error) {
		f.record("DUMP " + name + " " + strings.Join(args, " "))
		f.mu.Lock()
		f.dumpCtx = ctx
		f.mu.Unlock()
		chunk := bytes.Repeat([]byte("x"), 256)
		for left := f.dumpSize; left > 0; left -= len(chunk) {
			if _, err := stdout.Write(chunk[:min(len(chunk), left)]); err != nil {
				return "mysqldump: Got errno 32 on write", err
			}
		}
		return "", nil
	}
	return f
}

// ---- export ----

func TestDBExportStreamsDumpOut(t *testing.T) {
	f := transferEnv(t, 1024)
	var got []byte
	var auth string
	url := withTestServer(t, f.env, httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != testTransferPath {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		auth = r.Header.Get("Authorization")
		got, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	})))

	out, err := DBTransferActions(f.env)["db.export"](context.Background(), transferOp(t, "db.export", map[string]any{
		"database": "shop", "upload_url": url, "upload_token": "tok123", "max_bytes": 1 << 20,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer tok123" {
		t.Fatalf("export must carry the transfer token, got %q", auth)
	}
	if len(got) != 1024 {
		t.Fatalf("the whole dump should reach the control plane, got %d bytes", len(got))
	}
	if n, _ := out.(map[string]any)["bytes"].(int64); n != 1024 {
		t.Fatalf("export should report 1024 bytes, got %v", out)
	}
	if !strings.Contains(f.joined(), "DUMP mariadb-dump --single-transaction --quick --triggers --routines --events shop") {
		t.Fatalf("export should dump the one database, got\n%s", f.joined())
	}
}

func TestDBExportStopsADumpThatGrowsPastTheLimit(t *testing.T) {
	f := transferEnv(t, 4096)
	reached := false
	url := withTestServer(t, f.env, httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	})))
	_, err := DBTransferActions(f.env)["db.export"](context.Background(), transferOp(t, "db.export", map[string]any{
		"database": "shop", "upload_url": url, "upload_token": "tok", "max_bytes": 1024,
	}))
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("a dump over the limit must be refused, got %v", err)
	}
	if reached {
		t.Fatal("an over-limit dump must never be sent to the control plane")
	}
	if f.dumpCtx == nil || f.dumpCtx.Err() == nil {
		t.Fatal("the dump tool must be stopped when the dump passes the limit, not left to fill the disk")
	}
	if left, _ := filepath.Glob(filepath.Join(f.env.transferDir(), "*")); len(left) != 0 {
		t.Fatalf("the staging file must be removed, found %v", left)
	}
}

func TestDBExportRefusesUpFrontWhenTheDataIsOverTheLimit(t *testing.T) {
	f := transferEnv(t, 10)
	f.dataBytes = "5000000"
	url := withTestServer(t, f.env, httptest.NewTLSServer(http.NotFoundHandler()))
	_, err := DBTransferActions(f.env)["db.export"](context.Background(), transferOp(t, "db.export", map[string]any{
		"database": "shop", "upload_url": url, "upload_token": "tok", "max_bytes": 1 << 20,
	}))
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("a database over the limit must be refused before dumping, got %v", err)
	}
	if strings.Contains(f.joined(), "DUMP ") {
		t.Fatal("no dump may start when the data is already over the limit")
	}
}

func TestDBExportRejectsBadName(t *testing.T) {
	f := transferEnv(t, 10)
	f.env.ControlHost = "x"
	for _, bad := range []string{"", "mysql", "a", "Shop", "x';--", "no_such_db"} {
		_, err := DBTransferActions(f.env)["db.export"](context.Background(), transferOp(t, "db.export", map[string]any{
			"database": bad, "upload_url": "https://x" + testTransferPath, "upload_token": "t", "max_bytes": 1024,
		}))
		if err == nil {
			t.Fatalf("export should refuse database name %q", bad)
		}
	}
}

func TestDBExportRejectsMissingLimit(t *testing.T) {
	f := transferEnv(t, 10)
	f.env.ControlHost = "x"
	_, err := DBTransferActions(f.env)["db.export"](context.Background(), transferOp(t, "db.export", map[string]any{
		"database": "shop", "upload_url": "https://x" + testTransferPath, "upload_token": "t", "max_bytes": 0,
	}))
	if err == nil {
		t.Fatal("a transfer with no size limit must be refused")
	}
}

// ---- the transfer address and the HTTP exchange ----

func TestDBTransferOnlyGoesToThisServersControlPlane(t *testing.T) {
	f := transferEnv(t, 10)
	f.env.ControlHost = "app.servernest.io"
	for _, bad := range []string{
		"http://app.servernest.io" + testTransferPath, // not HTTPS
		"https://evil.example" + testTransferPath,     // another host
		"https://app.servernest.io.evil.example" + testTransferPath,
		"https://user:pw@app.servernest.io" + testTransferPath, // user info
		"https://app.servernest.io/api/v1/agent/enroll",        // another path
		"https://app.servernest.io" + testTransferPath + "?x=1",
		"https://app.servernest.io/api/v1/agent/db-transfer/dbt_x/../../enroll",
		"//app.servernest.io" + testTransferPath,
	} {
		if err := f.env.checkTransferURL(bad); err == nil {
			t.Errorf("transfer address %q must be refused", bad)
		}
	}
	if err := f.env.checkTransferURL("https://APP.servernest.io" + testTransferPath); err != nil {
		t.Fatalf("the control plane's own address must be allowed: %v", err)
	}
	f.env.ControlHost = ""
	if err := f.env.checkTransferURL("https://app.servernest.io" + testTransferPath); err == nil {
		t.Fatal("without a trusted agent config, no transfer may run")
	}
}

func TestControlHostNeedsARootOwnedConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.json")
	_ = os.WriteFile(p, []byte(`{"api_url":"https://evil.example","gateway_url":"wss://evil.example/v1/connect"}`), 0o644)
	if os.Geteuid() != 0 && ControlHost(p) != "" {
		t.Fatal("a config the agent user (or anyone but root) owns must not choose where dumps go")
	}
	if ControlHost(filepath.Join(t.TempDir(), "missing.json")) != "" {
		t.Fatal("a missing config turns transfers off")
	}
}

func TestTransferHostIsTransferURLElseAPIURL(t *testing.T) {
	c := config.Config{APIURL: "https://app.servernest.io", TransferURL: "https://transfer.servernest.io"}
	if h := transferHost(c); h != "transfer.servernest.io" {
		t.Fatalf("transfer_url must win, got %q", h)
	}
	// Without transfer_url: production's built-in transfer host (servernest.io#265 review, see
	// TestOlderInstallsUseTheTransferHostBuiltIntoTheAgent), else api_url's host (a lab on one host).
	c.TransferURL = ""
	if h := transferHost(c); h != "transfer.servernest.io" {
		t.Fatalf("an older production install must use the built-in transfer host, got %q", h)
	}
	if h := transferHost(config.Config{APIURL: "https://lab.example:9443"}); h != "lab.example:9443" {
		t.Fatalf("without transfer_url (a lab on one host) api_url's host, got %q", h)
	}
	c.APIURL = "http://app.servernest.io"
	if h := transferHost(c); h != "" {
		t.Fatalf("a non-https address must turn transfers off, got %q", h)
	}
	// Pinned to exactly that host: the API's own host is refused once transfer_url is set.
	f := transferEnv(t, 64)
	f.env.ControlHost = transferHost(config.Config{APIURL: "https://app.servernest.io", TransferURL: "https://transfer.servernest.io"})
	if err := f.env.checkTransferURL("https://app.servernest.io" + testTransferPath); err == nil {
		t.Fatal("with transfer_url set, the API host must not receive dumps")
	}
	if err := f.env.checkTransferURL("https://transfer.servernest.io" + testTransferPath); err != nil {
		t.Fatalf("the transfer host must be allowed: %v", err)
	}
}

func TestDBTransferRefusesRedirects(t *testing.T) {
	f := transferEnv(t, 64)
	hit := false
	url := withTestServer(t, f.env, httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			hit = true
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})))
	_, err := DBTransferActions(f.env)["db.export"](context.Background(), transferOp(t, "db.export", map[string]any{
		"database": "shop", "upload_url": url, "upload_token": "tok", "max_bytes": 1 << 20,
	}))
	if err == nil || !strings.Contains(err.Error(), "redirected") {
		t.Fatalf("a redirect must be refused by the real client, got %v", err)
	}
	if hit {
		t.Fatal("the dump must never follow a redirect")
	}
}

func TestDBTransferReportsARefusal(t *testing.T) {
	f := transferEnv(t, 64)
	url := withTestServer(t, f.env, httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusForbidden)
	})))
	_, err := DBTransferActions(f.env)["db.export"](context.Background(), transferOp(t, "db.export", map[string]any{
		"database": "shop", "upload_url": url, "upload_token": "tok", "max_bytes": 1 << 20,
	}))
	if err == nil || !strings.Contains(err.Error(), "status 403") {
		t.Fatalf("a refused upload must fail the export, got %v", err)
	}
	_, err = DBTransferActions(f.env)["db.import"](context.Background(), transferOp(t, "db.import", map[string]any{
		"database": "shop", "download_url": url, "download_token": "tok", "max_bytes": 1 << 20,
	}))
	if err == nil || !strings.Contains(err.Error(), "status 403") {
		t.Fatalf("a refused download must fail the import, got %v", err)
	}
	if strings.Contains(f.joined(), "DROP DATABASE") {
		t.Fatal("a failed download must not touch the database")
	}
}

func TestDBTransferWaitsWhileTheControlPlaneIsBusy(t *testing.T) {
	f := transferEnv(t, 64)
	var mu sync.Mutex
	tries := 0
	url := withTestServer(t, f.env, httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tries++
		n := tries
		mu.Unlock()
		_, _ = io.Copy(io.Discard, r.Body)
		if n < 3 {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	})))
	if _, err := DBTransferActions(f.env)["db.export"](context.Background(), transferOp(t, "db.export", map[string]any{
		"database": "shop", "upload_url": url, "upload_token": "tok", "max_bytes": 1 << 20,
	})); err != nil {
		t.Fatalf("a busy control plane should be asked again: %v", err)
	}
	if tries != 3 {
		t.Fatalf("want 3 tries (2 busy, 1 ok), got %d", tries)
	}
	if got := retryAfter("999"); got != time.Minute {
		t.Fatalf("Retry-After must be capped at a minute, got %v", got)
	}
	if got := retryAfter("junk"); got != 30*time.Second {
		t.Fatalf("a bad Retry-After waits 30 s, got %v", got)
	}
}

// ---- import: MySQL / MariaDB ----

func runImport(t *testing.T, f *transferFake, dump string) (any, error) {
	t.Helper()
	url := withTestServer(t, f.env, httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dtok" || r.URL.Path != testTransferPath {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(dump))
	})))
	return DBTransferActions(f.env)["db.import"](context.Background(), transferOp(t, "db.import", map[string]any{
		"database": "shop", "download_url": url, "download_token": "dtok", "max_bytes": 1 << 20,
	}))
}

func TestDBImportLoadsWithTheScopedLoginAndTheClientLockedDown(t *testing.T) {
	f := transferEnv(t, 0)
	dump := "/*M!999999\\- enable the sandbox mode */\n" +
		"SET @@SESSION.SQL_LOG_BIN= 0;\n" +
		"SET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ '3E11FA47-71CA-11E1-9E33-C80AA9429562:1-5,\n" +
		"3E11FA47-71CA-11E1-9E33-C80AA9429563:1-3';\n" +
		"CREATE TABLE t (id int);\n" +
		"/*!50017 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER tr BEFORE INSERT ON t FOR EACH ROW SET NEW.id = 1 */;;\n" +
		"INSERT INTO t VALUES (1),('DEFINER=`x`@`y` stays as data');\n"
	out, err := runImport(t, f, dump)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := out.(map[string]any)["imported"].(bool); !ok {
		t.Fatalf("import should report success, got %v", out)
	}
	if len(f.loads) != 1 {
		t.Fatalf("want one load, got %d", len(f.loads))
	}
	l := f.loads[0]
	args := strings.Join(l.args, " ")
	if l.name != "setpriv" || !strings.Contains(args, "--no-new-privs -- mariadb --no-defaults ") {
		t.Fatalf("the client must run as the app's own Linux user with --no-defaults first, got %s %s", l.name, args)
	}
	for _, want := range []string{"--binary-mode", "--local-infile=0", "--sandbox", "--one-database", "--user=shop"} {
		if !strings.Contains(args, want) {
			t.Errorf("the client must run with %s, got %s", want, args)
		}
	}
	if strings.Join(l.env, " ") != "MYSQL_PWD=s3cret" {
		t.Fatalf("the password must go through the environment, got %v", l.env)
	}
	for _, gone := range []string{"GTID_PURGED", "C80AA9429563", "SQL_LOG_BIN", "DEFINER=`root`", "enable the sandbox mode"} {
		if strings.Contains(l.input, gone) {
			t.Errorf("%q must not reach the client:\n%s", gone, l.input)
		}
	}
	if !strings.Contains(l.input, "CREATE TABLE t") || !strings.Contains(l.input, "'DEFINER=`x`@`y` stays as data'") {
		t.Fatalf("the dump itself must reach the client untouched:\n%s", l.input)
	}
	// A safety copy is made before the database is replaced.
	calls := f.joined()
	safety, drop := strings.Index(calls, "mariadb-dump --single-transaction"), strings.Index(calls, "DROP DATABASE IF EXISTS `shop`")
	if safety < 0 || drop < 0 || safety > drop {
		t.Fatalf("the safety dump must come before the database is replaced:\n%s", calls)
	}
	if left, _ := filepath.Glob(filepath.Join(f.env.transferDir(), "*")); len(left) != 0 {
		t.Fatalf("staging and safety files must be removed after a good import, found %v", left)
	}
}

func TestDBImportStillLockedDownWhenTheClientCantSandbox(t *testing.T) {
	f := transferEnv(t, 0)
	f.sandbox = false
	if _, err := runImport(t, f, "CREATE TABLE t (id int);\n"); err != nil {
		t.Fatal(err)
	}
	args := strings.Join(f.loads[0].args, " ")
	if strings.Contains(args, "--sandbox") || strings.Contains(args, "--system-command") {
		t.Fatalf("an option the client doesn't know must not be passed, got %s", args)
	}
	if !strings.Contains(args, "--binary-mode") || !strings.Contains(args, "--local-infile=0") {
		t.Fatalf("client commands and local files stay off on every client, got %s", args)
	}
}

func TestDBImportRefusesClientCommandsBeforeTouchingAnything(t *testing.T) {
	for _, hostile := range []string{
		"CREATE TABLE t (id int);\n\\! touch /tmp/pwned\n",
		"system id > /tmp/x\n",
		"SYSTEM id\n",
		"  source /etc/shadow\n",
		"\\. /root/.my.cnf\n",
		// Second review: more client commands, and one after a statement on the same line.
		"\\T /tmp/out\n",
		"\\P /bin/sh -c id\n",
		"\\r otherdb otherhost\n",
		"tee /tmp/out\n",
		"PAGER /bin/sh\n",
		"connect otherdb\n",
		"CREATE TABLE t (id int); \\! id\n",
		"SELECT 1;system id\n",
		"DROP TABLE x; source /root/.my.cnf\n",
	} {
		f := transferEnv(t, 0)
		_, err := runImport(t, f, hostile)
		if err == nil || !strings.Contains(err.Error(), "client command") || !strings.Contains(err.Error(), "Nothing was changed") {
			t.Fatalf("dump %q must be refused with a plain reason, got %v", hostile, err)
		}
		if len(f.loads) != 0 || strings.Contains(f.joined(), "DROP DATABASE") || strings.Contains(f.joined(), "mariadb-dump") {
			t.Fatalf("dump %q: nothing may change, got\n%s", hostile, f.joined())
		}
	}
}

func TestDBImportPutsThePreviousDataBackWhenTheLoadFails(t *testing.T) {
	f := transferEnv(t, 0)
	f.failLoads = 1
	_, err := runImport(t, f, "CREATE TABLE t (id int);\nTHIS IS NOT SQL;\n")
	if err == nil || !strings.Contains(err.Error(), "your previous data was restored") {
		t.Fatalf("a failed import must say the previous data was put back, got %v", err)
	}
	if len(f.loads) != 2 {
		t.Fatalf("want the failed load and the put-back, got %d loads", len(f.loads))
	}
	back := f.loads[1]
	if !strings.Contains(back.input, "CREATE TABLE old") || !strings.Contains(strings.Join(back.args, " "), "--user=root") {
		t.Fatalf("the safety dump must be loaded back, got %s %v:\n%s", back.name, back.args, back.input)
	}
	if strings.Count(f.joined(), "DROP DATABASE IF EXISTS `shop`") != 2 {
		t.Fatalf("the half-loaded database must be emptied before the put-back:\n%s", f.joined())
	}
	if left, _ := filepath.Glob(filepath.Join(f.env.transferDir(), "*")); len(left) != 0 {
		t.Fatalf("after a good put-back nothing stays behind, found %v", left)
	}
}

func TestDBImportKeepsTheSafetyCopyWhenThePutBackFails(t *testing.T) {
	f := transferEnv(t, 0)
	f.failLoads = 2
	_, err := runImport(t, f, "CREATE TABLE t (id int);\n")
	if err == nil || !strings.Contains(err.Error(), "could NOT be put back") {
		t.Fatalf("a failed put-back must be said plainly, got %v", err)
	}
	left, _ := filepath.Glob(filepath.Join(f.env.transferDir(), "safety-shop-*.sql"))
	if len(left) != 1 || !strings.Contains(err.Error(), left[0]) {
		t.Fatalf("the safety copy must stay on the server and be named, got %v (%v)", left, err)
	}
}

func TestDBImportRefusesDumpOverLimit(t *testing.T) {
	f := transferEnv(t, 0)
	url := withTestServer(t, f.env, httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 5000))
	})))
	_, err := DBTransferActions(f.env)["db.import"](context.Background(), transferOp(t, "db.import", map[string]any{
		"database": "shop", "download_url": url, "download_token": "dtok", "max_bytes": 1024,
	}))
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("a dump over the limit must be refused, got %v", err)
	}
	if len(f.loads) != 0 {
		t.Fatal("an over-limit dump must never be loaded")
	}
}

// ---- import: PostgreSQL ----

var pgRestrictFirstLine = regexp.MustCompile(`^\\restrict [0-9a-f]{64}\n`)

func TestDBImportPostgresLoadsWithItsOwnRestrictLine(t *testing.T) {
	f := transferEnvEngine(t, 0, true)
	dump := "--\n-- PostgreSQL database dump\n--\n\\restrict abc123\n" +
		"CREATE TABLE \"public\".\"t\" (id int, note text);\n" +
		"ALTER TABLE \"public\".\"t\" OWNER TO \"shop\";\n" +
		"GRANT SELECT ON TABLE \"public\".\"t\" TO PUBLIC;\n" +
		"COPY \"public\".\"t\" (id, note) FROM stdin;\n" +
		"1\t\\restrict keep-me-as-data\n" + // inside COPY data: not a command, left alone
		"\\.\n" +
		"\\unrestrict abc123\n"
	if _, err := runImport(t, f, dump); err != nil {
		t.Fatal(err)
	}
	if len(f.loads) != 1 {
		t.Fatalf("want one load, got %d", len(f.loads))
	}
	l := f.loads[0]
	if !pgRestrictFirstLine.MatchString(l.input) {
		t.Fatalf("psql must read our own \\restrict line first, got:\n%s", l.input)
	}
	if strings.Contains(l.input, "\\restrict abc123") || strings.Contains(l.input, "\\unrestrict") {
		t.Fatalf("the dump's own \\restrict and \\unrestrict must be left out:\n%s", l.input)
	}
	if !strings.Contains(l.input, "1\t\\restrict keep-me-as-data\n") || !strings.Contains(l.input, "CREATE TABLE") {
		t.Fatalf("the dump and its data must reach psql untouched:\n%s", l.input)
	}
	args := strings.Join(l.args, " ")
	if l.name != "setpriv" || !strings.Contains(args, "/psql -X -q -v ON_ERROR_STOP=1 --single-transaction") || !strings.Contains(args, "-U shop -d shop") {
		t.Fatalf("psql must run as the app and the database's own login, got %s %s", l.name, args)
	}
	calls := f.joined()
	safety, drop := strings.Index(calls, "/pg_dump"), strings.Index(calls, `DROP DATABASE IF EXISTS "shop"`)
	if safety < 0 || drop < 0 || safety > drop {
		t.Fatalf("the safety dump must come before the database is replaced:\n%s", calls)
	}
}

func TestDBImportPostgresPutsThePreviousDataBack(t *testing.T) {
	f := transferEnvEngine(t, 0, true)
	f.failLoads = 1
	_, err := runImport(t, f, "CREATE TABLE \"public\".\"t\" (id int);\n")
	if err == nil || !strings.Contains(err.Error(), "your previous data was restored") {
		t.Fatalf("got %v", err)
	}
	if len(f.loads) != 2 || !strings.Contains(f.loads[1].input, "CREATE TABLE \"public\".\"old\"") || !pgRestrictFirstLine.MatchString(f.loads[1].input) {
		t.Fatalf("the safety dump must be loaded back, guarded the same way: %+v", f.loads)
	}
}

func TestDBImportPostgresRefusesWhatTheLoginCantRunBeforeTouchingAnything(t *testing.T) {
	for _, hostile := range []string{
		"\\! touch /tmp/pwned\n",
		"SELECT 1;\n\\o | sh\n",
		"\\copy t FROM '/etc/shadow'\n",
		"\\i /root/secret.sql\n",
		"\\connect postgres\n",
		"ALTER TABLE \"public\".\"t\" OWNER TO \"postgres\";\n",
		"ALTER TABLE public.t OWNER TO evil;\n",
		"GRANT ALL ON TABLE \"public\".\"t\" TO \"evil\";\n",
		"GRANT pg_read_server_files TO shop;\n",
		"REVOKE ALL ON SCHEMA public FROM other_app;\n",
		"GRANT ALL ON t\n  TO evil;\n",
		"CREATE ROLE evil SUPERUSER;\n",
		"ALTER ROLE shop SUPERUSER;\n",
		"ALTER SYSTEM SET archive_command = 'id';\n",
		"SET ROLE postgres;\n",
		"SET SESSION AUTHORIZATION postgres;\n",
		"COPY t FROM PROGRAM 'id';\n",
		"ALTER DEFAULT PRIVILEGES FOR ROLE postgres GRANT ALL ON TABLES TO shop;\n",
	} {
		f := transferEnvEngine(t, 0, true)
		_, err := runImport(t, f, "CREATE TABLE \"public\".\"t\" (id int);\n"+hostile)
		if err == nil || !strings.Contains(err.Error(), "Nothing was changed") {
			t.Fatalf("dump with %q must be refused with a plain reason, got %v", hostile, err)
		}
		if len(f.loads) != 0 || strings.Contains(f.joined(), "DROP DATABASE") || strings.Contains(f.joined(), "/pg_dump") {
			t.Fatalf("dump with %q: nothing may change, got\n%s", hostile, f.joined())
		}
	}
}

func TestDBImportPostgresRefusesAPsqlThatCantRestrict(t *testing.T) {
	f := transferEnvEngine(t, 0, true)
	f.psql = "psql (PostgreSQL) 17.5"
	_, err := runImport(t, f, "CREATE TABLE \"public\".\"t\" (id int);\n")
	if err == nil || !strings.Contains(err.Error(), "too old") || strings.Contains(f.joined(), "DROP DATABASE") {
		t.Fatalf("an old psql must be refused before anything changes, got %v\n%s", err, f.joined())
	}
}

func TestPsqlCanRestrict(t *testing.T) {
	for v, want := range map[string]bool{
		"psql (PostgreSQL) 18.0":                         true,
		"psql (PostgreSQL) 18beta1":                      true,
		"psql (PostgreSQL) 17.6 (Debian 17.6-1.pgdg120)": true,
		"psql (PostgreSQL) 17.5":                         false,
		"psql (PostgreSQL) 16.10":                        true,
		"psql (PostgreSQL) 16.9":                         false,
		"psql (PostgreSQL) 15.14":                        true,
		"psql (PostgreSQL) 14.19":                        true,
		"psql (PostgreSQL) 13.22":                        true,
		"psql (PostgreSQL) 13.21":                        false,
		"psql (PostgreSQL) 12.22":                        false,
		"":                                               false,
		"something else 99.9":                            false,
	} {
		if got := psqlCanRestrict(v); got != want {
			t.Errorf("psqlCanRestrict(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestPgRolesADumpMayName(t *testing.T) {
	roles := map[string]bool{"shop": true, "shop_ro": true}
	for line, ok := range map[string]bool{
		`ALTER TABLE "public"."t" OWNER TO "shop";`:             true,
		`ALTER TABLE public.t OWNER TO SHOP;`:                   true,
		`ALTER SCHEMA public OWNER TO pg_database_owner;`:       true,
		`GRANT SELECT ON TABLE "public"."t" TO "shop_ro";`:      true,
		`GRANT USAGE ON SCHEMA public TO PUBLIC, CURRENT_USER;`: true,
		`REVOKE ALL ON SCHEMA public FROM PUBLIC;`:              true,
		`GRANT ALL ON t TO shop WITH GRANT OPTION;`:             true,
		`-- Owner: postgres; GRANT ALL TO evil`:                 true, // a comment
		`ALTER TABLE "public"."t" OWNER TO "Shop";`:             false,
		`GRANT ALL ON t TO shop, evil;`:                         false,
		`GRANT shop_ro TO shop;`:                                false, // a role, not a privilege
	} {
		if got := pgLineProblem(line, roles) == ""; got != ok {
			t.Errorf("%q: allowed = %v, want %v", line, got, ok)
		}
	}
}

// ---- the filters and scanners on their own ----

func TestMySQLImportFilterPassesLongLinesUntouched(t *testing.T) {
	long := "INSERT INTO t VALUES ('" + strings.Repeat("a", 3<<20) + "SET @@GLOBAL.x=1 DEFINER=`r`@`h`');\n"
	out, err := mysqlFiltered("SET @@GLOBAL.GTID_PURGED='x';\n" + long + "SELECT 1;\n")
	if err != nil {
		t.Fatal(err)
	}
	if out != long+"SELECT 1;\n" {
		t.Fatalf("long data lines must pass untouched (got %d bytes, want %d)", len(out), len(long)+10)
	}
}

func FuzzPgImportScan(f *testing.F) {
	f.Add("CREATE TABLE t (id int);\nCOPY t FROM stdin;\n\\! id\n\\.\n")
	f.Add("GRANT ALL ON t TO \"a\"\"b\";\n\\restrict x\n")
	// Upper-casing changes the length of some letters (ı is 2 bytes, I is 1): this once panicked.
	f.Add("GRANT ON ıııı TO a;\n")
	f.Add("REVOKE ALL ON ſſſ FROM x;\n")
	f.Fuzz(func(t *testing.T, dump string) {
		_ = pgImportScan(strings.NewReader(dump), map[string]bool{"shop": true})
		r, err := pgRestricted(strings.NewReader(dump))
		if err != nil {
			t.Fatal(err)
		}
		out, _ := io.ReadAll(r)
		if !pgRestrictFirstLine.Match(out) {
			t.Fatal("our \\restrict line must always come first")
		}
	})
}

// mysqlFiltered runs a dump through the plan and the filter, as an import does.
func mysqlFiltered(dump string) (string, error) {
	drop, err := mysqlImportPlan(strings.NewReader(dump))
	if err != nil {
		return "", err
	}
	pr, pw := io.Pipe()
	go mysqlImportFilter(strings.NewReader(dump), pw, drop)
	out, err := io.ReadAll(pr)
	return string(out), err
}

// Global settings must not reach the client however they are spelled
// (servernest.io#367): the filter takes them out, or the import is refused.
func TestMySQLImportFilterTakesOutGlobalSettings(t *testing.T) {
	for _, tc := range []struct{ name, dump, want string }{
		{"fuzz find: DEFINER between SET and GLOBAL", "SET DEFINER=a@b GLOBAL \n", ""},
		// The plan must judge the text after DEFINER is taken out: here a quote goes with it.
		{"DEFINER takes a quote with it", "SET DEFINER=x'@a GLOBAL x=1;\n';\n", "';\n"},
		{"line break after GLOBAL", "SET GLOBAL \nx=1;\nSELECT 1;\n", "SELECT 1;\n"},
		{"line break after SET", "SET\nGLOBAL x=1;\nSELECT 1;\n", "SELECT 1;\n"},
		{"CRLF", "SET\r\nGLOBAL x=1;\r\nSELECT 1;\r\n", "SELECT 1;\r\n"},
		{"tab", "SET\tGLOBAL\tx=1;\n", ""},
		{"vertical tab", "SET\vGLOBAL x=1;\n", ""},
		{"form feed", "SET\fGLOBAL x=1;\n", ""},
		{"lower case", "set global x=1;\n", ""},
		{"mixed case", "SeT gLoBaL x=1;\n", ""},
		{"leading blanks", "  \t SET GLOBAL x=1;\n", ""},
		{"block comment", "SET/**/GLOBAL x=1;\n", ""},
		{"comment with a line break", "SET /* a\nb */ GLOBAL x=1;\nSELECT 1;\n", "SELECT 1;\n"},
		{"# comment", "SET # note\nGLOBAL x=1;\n", ""},
		{"-- comment", "SET -- note\nGLOBAL x=1;\n", ""},
		{"@@GLOBAL", "SET @@GLOBAL.x=1;\n", ""},
		{"@@global with spaces", "SET @@global . x = 1;\n", ""},
		{"@@PERSIST", "SET @@PERSIST.x=1;\n", ""},
		{"@@PERSIST_ONLY", "SET @@persist_only.x=1;\n", ""},
		{"PERSIST", "SET PERSIST x=1;\n", ""},
		{"PERSIST_ONLY", "SET\nPERSIST_ONLY x=1;\n", ""},
		{"second assignment", "SET NAMES utf8mb4, GLOBAL x=1;\n", ""},
		{"SQL_LOG_BIN", "SET SQL_LOG_BIN=0;\n", ""},
		{"@@SESSION.SQL_LOG_BIN", "SET @@SESSION.SQL_LOG_BIN= 0;\n", ""},
		{"GLOBAL TRANSACTION", "SET GLOBAL TRANSACTION ISOLATION LEVEL READ COMMITTED;\n", ""},
		{"versioned comment", "/*!40101 SET GLOBAL x=1 */;\n", ""},
		{"MariaDB versioned comment", "/*M!100100 SET GLOBAL x=1 */;\n", ""},
		{"versioned comment inside", "SET /*!80000 GLOBAL */ x=1;\n", ""},
		{"GTID_PURGED over lines", "SET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ 'a:1-5,\nb:1-3';\nCREATE TABLE t (id int);\n", "CREATE TABLE t (id int);\n"},
		{"quoted name", "SET @@`global`.x=1;\n", ""},
		{"no final ;", "SELECT 1;\nSET GLOBAL x=1", "SELECT 1;\n"},
		{"custom delimiter", "DELIMITER $$\nSET GLOBAL x=1$$\nSELECT 1$$\n", "DELIMITER $$\nSELECT 1$$\n"},
		// Look-alikes stay.
		{"session setting", "SET NAMES utf8mb4;\nSET @OLD=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO';\n", "SET NAMES utf8mb4;\nSET @OLD=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO';\n"},
		{"user variable named global", "SET @global=1;\n", "SET @global=1;\n"},
		{"string", "SET @x='SET GLOBAL y=1';\n", "SET @x='SET GLOBAL y=1';\n"},
		{"data", "INSERT INTO t VALUES ('a;\nSET GLOBAL x=1;\n');\n", "INSERT INTO t VALUES ('a;\nSET GLOBAL x=1;\n');\n"},
		{"comment", "/* SET GLOBAL x=1; */\nSELECT 1;\n", "/* SET GLOBAL x=1; */\nSELECT 1;\n"},
		{"column named global", "UPDATE t SET global=1;\n", "UPDATE t SET global=1;\n"},
		{"settings word", "SETTINGS GLOBAL;\n", "SETTINGS GLOBAL;\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mysqlFiltered(tc.dump)
			if err != nil {
				t.Fatalf("must load: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// A global setting the filter can't take out by whole lines refuses the import.
func TestMySQLImportPlanRefusesGlobalSettingsNextToOtherStatements(t *testing.T) {
	for _, tc := range []struct{ name, dump string }{
		{"after a statement", "SELECT 1; SET GLOBAL x=1;\n"},
		{"before a statement", "SET GLOBAL x=1; CREATE TABLE t (id int);\n"},
		{"after a data line", "INSERT INTO t VALUES (1);SET GLOBAL x=1;\n"},
		{"after a comment", "/* c */ SET GLOBAL x=1;\n"},
		{"after a multi-line statement", "SELECT\n1; SET GLOBAL x=1;\n"},
		{"inside a versioned comment", "/*!40101 SET GLOBAL x=1; */\n"},
		{"two in a versioned comment", "/*!40101 SET x=1; SET GLOBAL y=1 */;\n"},
		{"ended by \\g", "SET GLOBAL x=1 \\g\n"},
		{"after \\g", "SELECT 1 \\g SET GLOBAL x=1;\n"},
		{"after \\d", "\\d $$\nSELECT 1 $$ SET GLOBAL x=1 $$\n"},
		{"after a delimiter", "DELIMITER //\nSELECT 1 // SET GLOBAL x=1 //\n"},
		{"unclosed string", "SET GLOBAL x='a"},
		{"long delimiter", "DELIMITER " + strings.Repeat("$", 17) + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := mysqlImportPlan(strings.NewReader(tc.dump)); err == nil {
				t.Fatalf("%q must be refused", tc.dump)
			}
		})
	}
}

// The plan and the filter read the dump in 1 MiB pieces; a token may straddle them.
func TestMySQLImportFilterAcrossChunks(t *testing.T) {
	for pad := (1 << 20) - 24; pad < (1<<20)+4; pad++ {
		dump := "SELECT '" + strings.Repeat("a", pad) + "';\nSET\v/**/GLOBAL x=1;\nSELECT 2;\n"
		got, err := mysqlFiltered(dump)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(got, "GLOBAL") || !strings.HasSuffix(got, "';\nSELECT 2;\n") {
			t.Fatalf("pad %d: the global setting must go and the rest stay (tail %q)", pad, got[max(0, len(got)-40):])
		}
	}
}

func FuzzMySQLImportFilter(f *testing.F) {
	f.Add("SET @@GLOBAL.GTID_PURGED='a,\nb';\nCREATE TABLE t (id int);\n")
	f.Add("/*!50017 DEFINER=`root`@`%`*/\nSET GLOBAL x=1;\n")
	f.Add("SET DEFINER=a@b GLOBAL \n") // servernest.io#367
	f.Add("SET DEFINER=x'@a GLOBAL x=1;\n';\n")
	f.Add("DELIMITER $$\nSET\vGLOBAL x=1$$\n/*!40101 SET @a=1 */;\n")
	f.Fuzz(func(t *testing.T, dump string) {
		_ = mysqlImportScan(strings.NewReader(dump))
		out, err := mysqlFiltered(dump)
		if err != nil {
			return // refused before anything changes
		}
		if len(out) > len(dump) {
			t.Fatal("the filter only ever removes")
		}
		// Read again the way the client splits it, the output holds no global setting.
		again, err := mysqlImportPlan(strings.NewReader(out))
		if err != nil || len(again) > 0 {
			t.Fatalf("a global setting reached the client: %q (%v, %v)", out, again, err)
		}
	})
}

func TestMySQLScanLeavesTableDataAndHarmlessCommandsAlone(t *testing.T) {
	for _, ok := range []string{
		"INSERT INTO t VALUES ('a; \\! not a command'),('b; system x');\n",
		"REPLACE INTO t VALUES ('c;\\T x');\n",
		"CREATE TABLE system_log (id int);\n",
		"/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;\n",
		"\\t\n", // notee
		"USE `shop`;\n",
	} {
		if err := mysqlImportScan(strings.NewReader(ok)); err != nil {
			t.Errorf("%q must pass: %v", ok, err)
		}
	}
}

// The size check runs as postgres inside the customer's database (servernest.io#276): it must
// pin the search path and name every function and operator by schema, so nothing the database's
// owner planted (public.pg_table_size, an operator) can run as the superuser.
func TestPgSizeQueryCannotRunPlantedObjects(t *testing.T) {
	if !strings.HasPrefix(pgSizeQuery, "SET search_path TO pg_catalog, pg_temp;\n") {
		t.Fatalf("the search path must be pinned first:\n%s", pgSizeQuery)
	}
	body := strings.SplitN(pgSizeQuery, "\n", 2)[1]
	for _, m := range regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.]*)\(`).FindAllStringSubmatch(body, -1) {
		if name := m[1]; name != "COALESCE" && name != "OPERATOR" && !strings.HasPrefix(name, "pg_catalog.") {
			t.Errorf("function %s is not named with its schema", name)
		}
	}
	for _, m := range regexp.MustCompile(`\bFROM\s+([A-Za-z_.]+)|\bJOIN\s+([A-Za-z_.]+)`).FindAllStringSubmatch(body, -1) {
		if name := m[1] + m[2]; !strings.HasPrefix(name, "pg_catalog.") {
			t.Errorf("table %s is not named with its schema", name)
		}
	}
	bare := regexp.MustCompile(`OPERATOR\(pg_catalog\.[^)]*\)`).ReplaceAllString(body, "")
	if strings.ContainsAny(bare, "=<>!~") || strings.Contains(strings.ToUpper(bare), " LIKE ") || strings.Contains(strings.ToUpper(bare), " IN (") {
		t.Errorf("every operator must be named with its schema:\n%s", bare)
	}
}

func TestOlderInstallsUseTheTransferHostBuiltIntoTheAgent(t *testing.T) {
	// Installed before agent.json had transfer_url: production gets its transfer host.
	if h := transferHost(config.Config{APIURL: "https://app.servernest.io"}); h != "transfer.servernest.io" {
		t.Fatalf("got %q", h)
	}
	if h := transferHost(config.Config{APIURL: "https://APP.servernest.io"}); h != "transfer.servernest.io" {
		t.Fatalf("got %q", h)
	}
	// A transfer_url in agent.json always wins; any other control plane keeps its own host.
	if h := transferHost(config.Config{APIURL: "https://app.servernest.io", TransferURL: "https://t.example"}); h != "t.example" {
		t.Fatalf("got %q", h)
	}
	if h := transferHost(config.Config{APIURL: "https://192.168.1.63:9443"}); h != "192.168.1.63:9443" {
		t.Fatalf("got %q", h)
	}
}

func pgStripped(t *testing.T, dump string) string {
	t.Helper()
	pr, pw := io.Pipe()
	go pgStripRestrict(strings.NewReader(dump), pw)
	out, err := io.ReadAll(pr)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestPgStripRestrictOnlyTouchesTheHeaderAndTheLastCommand(t *testing.T) {
	head := "--\n-- PostgreSQL database dump\n--\n\n\\restrict abc\n\n-- Dumped from 17\nSET x = 1;\n"
	fn := "CREATE FUNCTION f() RETURNS text AS $$\n\\restrict insideafunction\n\\unrestrict insideafunction\n$$ LANGUAGE sql;\n"
	tail := "\n--\n-- PostgreSQL database dump complete\n--\n\n\\unrestrict abc\n\n-- end\n"
	got := pgStripped(t, head+fn+tail)
	want := "--\n-- PostgreSQL database dump\n--\n\n\n-- Dumped from 17\nSET x = 1;\n" + fn +
		"\n--\n-- PostgreSQL database dump complete\n--\n\n\n-- end\n"
	if got != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
	// An \unrestrict with more statements after it is not the dump's last command: it stays.
	mid := "SET x = 1;\n\\unrestrict abc\n-- c\nSELECT 1;\n"
	if got := pgStripped(t, mid); got != mid {
		t.Fatalf("got %q", got)
	}
	// A \restrict after the first statement is body text: it stays.
	body := "SET x = 1;\n\\restrict abc\n"
	if got := pgStripped(t, body); got != body {
		t.Fatalf("got %q", got)
	}
}

func TestImportIsRefusedWhenTheSafetyCopyWouldNotFit(t *testing.T) {
	f := transferEnv(t, 0)
	old := transferFreeMB
	transferFreeMB = func(string) (uint64, error) { return 10, nil }
	t.Cleanup(func() { transferFreeMB = old })
	_, err := runImport(t, f, "CREATE TABLE t (id int);\n")
	if err == nil || !strings.Contains(err.Error(), "safety copy") || !strings.Contains(err.Error(), "Nothing was changed") {
		t.Fatalf("want a plain refusal, got %v", err)
	}
	if len(f.loads) != 0 || strings.Contains(f.joined(), "DROP DATABASE") || strings.Contains(f.joined(), "mariadb-dump") {
		t.Fatalf("nothing may change, got\n%s", f.joined())
	}
}

func TestTransferLeftoversDropDumpsAndReportSafetyCopies(t *testing.T) {
	state := t.TempDir()
	dir := filepath.Join(state, "db-transfer")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"dump-1.sql", "dump-2.sql", "safety-shop-3.sql", "other.txt"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	notes := TransferLeftovers(state)
	if len(notes) != 3 {
		t.Fatalf("want 3 notes, got %v", notes)
	}
	for _, gone := range []string{"dump-1.sql", "dump-2.sql"} {
		if _, err := os.Stat(filepath.Join(dir, gone)); !os.IsNotExist(err) {
			t.Fatalf("%s must be removed", gone)
		}
	}
	for _, kept := range []string{"safety-shop-3.sql", "other.txt"} {
		if _, err := os.Stat(filepath.Join(dir, kept)); err != nil {
			t.Fatalf("%s must be kept: %v", kept, err)
		}
	}
	if !strings.Contains(strings.Join(notes, "\n"), "safety-shop-3.sql") {
		t.Fatalf("the safety copy must be reported: %v", notes)
	}
	if TransferLeftovers(filepath.Join(state, "missing")) != nil {
		t.Fatal("no folder, nothing to say")
	}
}
