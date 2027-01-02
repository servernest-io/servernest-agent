// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"servernest.io/agent/internal/config"
	"servernest.io/agent/internal/ops"
)

// Database import and export for the dashboard (servernest.io#265).
//
// The dump never travels over an open port. For an export the helper runs the
// engine's own dump tool against localhost, writes a dump to a private,
// root-only staging file, then opens an *outbound* HTTPS connection to the
// control plane and streams that file up. For an import it streams the file
// *down* from the control plane to a staging file and loads it with the
// engine's client against localhost. Same outbound-only posture as the agent's
// gateway connection and the WordPress downloader: the server listens for
// nothing.
//
// An uploaded dump is untrusted. It is loaded with the database's own login,
// which has rights on this one database only, with the client's own commands
// turned off, after a scan that refuses what that login can't run (see
// dbtransfer_guard.go). Before the database is replaced a safety dump of it is
// made, and if the load fails that safety dump is put back, so a failed import
// never leaves the database empty or half loaded. The transfer address must be
// on the transfer host this agent was installed for (agent.json transfer_url). The
// staging files are removed whatever happens.

const (
	// dbTransferHardMax is the largest dump this agent will ever move, whatever
	// the control plane asks for. It caps both directions so a dump can never
	// fill the disk or run without end.
	dbTransferHardMax = int64(5) << 30 // 5 GiB

	// transferPath is the only path a transfer address may have.
	transferPath = "/api/v1/agent/db-transfer/dbt_"

	// transferRetries is how often a busy control plane (429/503: other transfers are
	// moving data) is asked again before the operation gives up, about 15 minutes.
	transferRetries = 30
)

// DBTransferActions returns the import/export handlers.
func DBTransferActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"db.export": e.dbExport,
		"db.import": e.dbImport,
	}
}

// transferMax clamps the control plane's requested cap to a sane range.
func transferMax(requested int64) (int64, error) {
	if requested <= 0 {
		return 0, errors.New("the transfer size limit is missing")
	}
	if requested > dbTransferHardMax {
		return dbTransferHardMax, nil
	}
	return requested, nil
}

// transferDir is the root-only staging folder for dumps on their way in or out.
func (e *AppEnv) transferDir() string { return filepath.Join(e.StateDir, "db-transfer") }

// stagingFile makes a fresh, private, root-only staging file.
func (e *AppEnv) stagingFile(pattern string) (*os.File, error) {
	if err := os.MkdirAll(e.transferDir(), 0o700); err != nil {
		return nil, err
	}
	return os.CreateTemp(e.transferDir(), pattern)
}

func (e *AppEnv) stream(ctx context.Context, stdin io.Reader, stdout io.Writer, env []string, name string, args ...string) (string, error) {
	if e.Stream != nil {
		return e.Stream(ctx, stdin, stdout, env, name, args...)
	}
	return SystemStream(ctx, stdin, stdout, env, name, args...)
}

func (e *AppEnv) dbExport(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Database  string `json:"database"`
		UploadURL string `json:"upload_url"`
		Token     string `json:"upload_token"`
		MaxBytes  int64  `json:"max_bytes"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	max, err := transferMax(p.MaxBytes)
	if err != nil {
		return nil, err
	}
	if err := e.checkTransferURL(p.UploadURL); err != nil {
		return nil, err
	}
	// The engine comes from the server's own record, never from the payload.
	rec, err := e.transferDBRecord(p.Database)
	if err != nil {
		return nil, err
	}
	// Refuse up front when the data alone is already over the limit (indexes are not counted,
	// so a dump that would fit is not refused). The capped writer below is the real limit.
	if est := e.transferDataBytes(ctx, rec); est > max {
		return nil, fmt.Errorf("the database holds about %d MB of data, over the %d MB limit for a dashboard export; use a backup to copy it instead", est>>20, max>>20)
	}

	f, err := e.stagingFile("dump-*.sql")
	if err != nil {
		return nil, errors.New("could not make a staging file for the dump")
	}
	defer func() { _ = os.Remove(f.Name()) }()
	defer func() { _ = f.Close() }()

	// The dump tool writes to us, not to a file of its own: past the limit the writer
	// fails and stops the tool, so a dump can never fill the disk.
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cw := &capWriter{w: f, max: max, cancel: cancel}
	name, args := e.exportCommand(rec)
	if name == "" {
		return nil, errors.New("PostgreSQL is not installed on this server")
	}
	stderr, derr := e.stream(dctx, nil, cw, nil, name, args...)
	if cw.over {
		return nil, fmt.Errorf("the dump grew past the %d MB limit for a dashboard export and was stopped; use a backup to copy it instead", max>>20)
	}
	if derr != nil {
		return nil, fmt.Errorf("could not export the database: %s", scrubSecret(lastLine(stderr, derr)))
	}
	if cw.n == 0 {
		return nil, errors.New("the dump came out empty")
	}
	if err := f.Sync(); err != nil {
		return nil, errors.New("the dump could not be saved")
	}
	n, err := e.transferUpload(ctx, p.UploadURL, p.Token, f.Name(), cw.n)
	if err != nil {
		return nil, err
	}
	return map[string]any{"bytes": n}, nil
}

// exportCommand is the dump tool for the database, writing to standard output.
func (e *AppEnv) exportCommand(rec dbRecord) (string, []string) {
	if rec.postgres() {
		v := e.pgVersion()
		if v == "" {
			return "", nil
		}
		return pgBinDir(v) + "/pg_dump", []string{"-U", "postgres", "--no-owner", "--no-privileges", "--quote-all-identifiers", rec.Name}
	}
	// Same flags as the nightly backup and a migration: one named database only.
	eng := e.dbEngine()
	args := []string{"--single-transaction", "--quick", "--triggers", "--routines", "--events", rec.Name}
	if eng.MySQL {
		args = append([]string{"--set-gtid-purged=OFF"}, args...)
	}
	return eng.Dump, args
}

// pgSizeQuery sums the tables' data (no indexes) of the current database, safe to run as a
// superuser inside a database whose owner may have planted objects (see transferDataBytes).
const pgSizeQuery = `SET search_path TO pg_catalog, pg_temp;
SELECT COALESCE(pg_catalog.sum(pg_catalog.pg_table_size(c.oid)), 0) FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) c.relnamespace
WHERE pg_catalog.strpos('rm', c.relkind::pg_catalog.text) OPERATOR(pg_catalog.>) 0
AND n.nspname OPERATOR(pg_catalog.<>) 'information_schema' AND n.nspname OPERATOR(pg_catalog.!~~) 'pg\_%';`

// transferDataBytes estimates the database's data (tables, no indexes), or 0 if unknown.
func (e *AppEnv) transferDataBytes(ctx context.Context, rec dbRecord) int64 {
	if e.RunInput == nil {
		return 0
	}
	var out string
	var err error
	if rec.postgres() {
		if e.pgVersion() == "" {
			return 0
		}
		// This runs as postgres inside the customer's database, where the app login can create
		// functions and operators. So the search path is pinned to the system catalog first (and
		// pg_temp, which only this session can fill, last), and every function, operator and
		// table is named with its schema: nothing the customer planted can run (CVE-2018-1058,
		// servernest.io#276).
		out, err = e.pgSQL(ctx, rec.Name, pgSizeQuery)
	} else {
		// The name passed validDBName (letters, digits, underscore).
		out, err = e.RunInput(ctx, "SELECT COALESCE(SUM(DATA_LENGTH), 0) FROM information_schema.TABLES WHERE TABLE_SCHEMA='"+rec.Name+"';\n",
			e.dbEngine().Client, "--batch", "--skip-column-names")
	}
	if err != nil {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func (e *AppEnv) dbImport(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Database    string `json:"database"`
		DownloadURL string `json:"download_url"`
		Token       string `json:"download_token"`
		MaxBytes    int64  `json:"max_bytes"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	max, err := transferMax(p.MaxBytes)
	if err != nil {
		return nil, err
	}
	if err := e.checkTransferURL(p.DownloadURL); err != nil {
		return nil, err
	}
	rec, err := e.transferDBRecord(p.Database)
	if err != nil {
		return nil, err
	}
	app, err := e.readApp(rec.App)
	if err != nil {
		return nil, errors.New("the app that owns this database is missing")
	}
	uid, gid, err := e.Lookup(app.SystemUser)
	if err != nil {
		return nil, errors.New("the app's Linux user is missing")
	}
	password, err := e.migrateDBPassword(ctx, rec.App, rec.Name, uid, gid)
	if err != nil {
		return nil, err
	}

	f, err := e.stagingFile("dump-*.sql")
	if err != nil {
		return nil, errors.New("could not make a staging file for the dump")
	}
	defer func() { _ = os.Remove(f.Name()) }()
	defer func() { _ = f.Close() }()

	n, err := e.transferDownload(ctx, p.DownloadURL, p.Token, f, max)
	if err != nil {
		return nil, err
	}

	// Everything that can be checked is checked before the database is touched.
	var load, putBack func(context.Context, string) error
	if rec.postgres() {
		if err := e.pgImportReady(ctx); err != nil {
			return nil, err
		}
		roles := map[string]bool{rec.owner(): true}
		for u := range rec.Users {
			if validDBName(u) {
				roles[u] = true
			}
		}
		if err := scanFile(f.Name(), func(r io.Reader) error { return pgImportScan(r, roles) }); err != nil {
			return nil, err
		}
		pgLoad := func(c context.Context, dump string) error {
			if err := e.pgLoadGuarded(c, uid, gid, rec.Name, rec.owner(), password, dump); err != nil {
				return err
			}
			return e.pgRegrantUsers(c, rec)
		}
		load, putBack = pgLoad, pgLoad
	} else {
		if err := scanFile(f.Name(), mysqlImportScan); err != nil {
			return nil, err
		}
		// The plan is made from the same text the filter reads (without the sandbox line).
		var drop mysqlDropPlan
		if err := scanFile(f.Name(), func(r io.Reader) (err error) {
			drop, err = mysqlImportPlan(withoutSandboxLine(r))
			return err
		}); err != nil {
			return nil, err
		}
		charset, collation, err := e.dbCharset(ctx, rec.Name)
		if err != nil {
			return nil, fmt.Errorf("could not read the database's settings: %v", err)
		}
		sandbox := e.mysqlSandbox(ctx)
		load = func(c context.Context, dump string) error {
			return e.replaceDB(c, rec.Name, charset, collation, dump, func(r io.Reader) error {
				return e.mysqlLoadGuarded(c, uid, gid, rec.Name, rec.owner(), password, sandbox, drop, r)
			})
		}
		// The safety dump was made by this server a moment ago from this same database.
		putBack = func(c context.Context, dump string) error {
			return e.replaceDB(c, rec.Name, charset, collation, dump, func(r io.Reader) error { return e.mariadbAsRoot(c, rec.Name, r) })
		}
	}

	if err := e.checkSafetyRoom(ctx, rec); err != nil {
		return nil, err
	}
	safety, err := e.safetyDump(ctx, rec)
	if err != nil {
		return nil, fmt.Errorf("the import was not started, because the current data could not be saved first: %v. Nothing was changed", err)
	}
	if lerr := load(ctx, f.Name()); lerr != nil {
		// The operation's own time limit may be what failed, so putting the data back gets a fresh one.
		rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Hour)
		defer rcancel()
		if perr := putBack(rctx, safety); perr != nil {
			return nil, fmt.Errorf("the import failed (%s) and your previous data could NOT be put back automatically (%s). "+
				"A copy of it is kept on the server in %s; contact support", scrubSecret(lerr.Error()), scrubSecret(perr.Error()), safety)
		}
		_ = os.Remove(safety)
		return nil, fmt.Errorf("the import failed and your previous data was restored. What went wrong: %s", scrubSecret(lerr.Error()))
	}
	_ = os.Remove(safety)
	return map[string]any{"imported": true, "bytes": n}, nil
}

// transferFreeMB is the free space, in MB, where the staging files live (a variable for tests).
var transferFreeMB = freeMB

// checkSafetyRoom refuses an import before anything changes when the safety copy of the
// current data might not fit: about its data size, half again for the text form, and 512 MB
// to spare. When the free space can't be read, the dump itself is the check.
func (e *AppEnv) checkSafetyRoom(ctx context.Context, rec dbRecord) error {
	est := e.transferDataBytes(ctx, rec)
	need := uint64(est+est/2)>>20 + 512     // #nosec G115 -- est is never negative
	free, err := transferFreeMB(e.StateDir) // the staging folder lives here (it may not exist yet)
	if err != nil || free >= need {
		return nil
	}
	return fmt.Errorf("the server has %d MB of free disk space for a safety copy of the current data and needs about %d MB. Free some space and try again. Nothing was changed", free, need)
}

// TransferLeftovers looks, when the helper starts, at what an interrupted transfer left in the
// staging folder. Dump files are deleted: nothing needs them after the helper stopped. A
// safety copy (the database as it was before an import) is kept and reported: if the helper
// stopped in the middle of an import, it may be the only copy of that data.
func TransferLeftovers(stateDir string) []string {
	dir := filepath.Join(stateDir, "db-transfer")
	var notes []string
	dumps, _ := filepath.Glob(filepath.Join(dir, "dump-*.sql"))
	for _, d := range dumps {
		if os.Remove(d) == nil {
			notes = append(notes, "removed "+d+", a dump left by an interrupted transfer")
		}
	}
	safety, _ := filepath.Glob(filepath.Join(dir, "safety-*.sql"))
	for _, s := range safety {
		notes = append(notes, "kept "+s+": the data from before an import that was interrupted. Check the database; if it is damaged, load this file back")
	}
	return notes
}

// safetyDump saves the database as it is now, so a failed import can put it back.
func (e *AppEnv) safetyDump(ctx context.Context, rec dbRecord) (string, error) {
	sf, err := e.stagingFile("safety-" + rec.Name + "-*.sql")
	if err != nil {
		return "", err
	}
	path := sf.Name()
	_ = sf.Close()
	var out string
	if rec.postgres() {
		out, err = e.pgDump(ctx, rec.Name, path)
	} else {
		out, err = e.runDump(ctx, "--single-transaction", "--quick", "--routines", "--triggers", "--events", "--result-file="+path, rec.Name)
	}
	if err == nil {
		_, err = checkDump(path)
	} else {
		err = errors.New(scrubSecret(lastLine(out, err)))
	}
	if err != nil {
		_ = os.Remove(path)
		return "", err
	}
	_ = os.Chmod(path, 0o600)
	return path, nil
}

// pgImportReady refuses before anything changes when this server's psql can't be told
// to refuse client commands (\restrict came in 17.6, 16.10, 15.14, 14.19 and 13.22).
func (e *AppEnv) pgImportReady(ctx context.Context) error {
	v := e.pgVersion()
	if v == "" {
		return errors.New("PostgreSQL is not installed on this server")
	}
	out, err := e.Run(ctx, pgBinDir(v)+"/psql", "--version")
	if err != nil || !psqlCanRestrict(out) {
		return errors.New("this server's PostgreSQL is too old to load an uploaded dump safely. Install the PostgreSQL updates on the server, then try again. Nothing was changed")
	}
	return nil
}

// pgLoadGuarded empties the database and loads the dump as the app's own login, with
// psql's client commands turned off by our own \restrict line.
func (e *AppEnv) pgLoadGuarded(ctx context.Context, uid, gid int, db, user, password, dump string) error {
	if err := e.pgRecreate(ctx, db, user); err != nil {
		return err
	}
	src, err := os.OpenFile(dump, os.O_RDONLY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- a root-only staging file this helper wrote
	if err != nil {
		return errors.New("the dump could not be read back")
	}
	defer src.Close()
	r, err := pgRestricted(src)
	if err != nil {
		return err
	}
	return e.pgAsApp(ctx, uid, gid, db, user, password, r)
}

// mysqlLoadGuarded loads the dump as the app's Linux user and the database's own login,
// with the client's commands, local files and (where it can) program running turned off.
func (e *AppEnv) mysqlLoadGuarded(ctx context.Context, uid, gid int, db, user, password string, sandbox []string, drop mysqlDropPlan, dump io.Reader) error {
	pr, pw := io.Pipe()
	go mysqlImportFilter(dump, pw, drop)
	defer pr.Close()
	// --no-defaults must come first: no option file can turn the guards back on.
	args := append([]string{"--no-defaults", "--binary-mode", "--local-infile=0"}, sandbox...)
	args = append(args, "--batch", "--skip-column-names", "--max-allowed-packet=1G", "--default-character-set=utf8mb4",
		"--one-database", "--user="+user, db)
	name, full := setpriv(uid, gid, e.dbEngine().Client, args...)
	out, err := e.runStdin(ctx, []string{"MYSQL_PWD=" + password}, pr, name, full...)
	if err != nil {
		return errors.New(scrubSecret(lastLine(out, err)))
	}
	return nil
}

// scanFile runs a scanner over a root-only staging file.
func scanFile(path string, scan func(io.Reader) error) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- a root-only staging file this helper wrote
	if err != nil {
		return errors.New("the dump could not be read back")
	}
	defer f.Close()
	return scan(f)
}

// transferDBRecord loads and validates the database's record. The database must
// exist on this server and belong to an app; the engine is read from it.
func (e *AppEnv) transferDBRecord(name string) (dbRecord, error) {
	if !validDBName(name) {
		return dbRecord{}, errors.New("unknown database")
	}
	b, err := os.ReadFile(e.dbRecordPath(name))
	if err != nil {
		return dbRecord{}, errors.New("this server has no such database")
	}
	var rec dbRecord
	if json.Unmarshal(b, &rec) != nil || rec.Name != name || !validDBName(rec.owner()) || !appNameRe.MatchString(rec.App) {
		return dbRecord{}, errors.New("the database record on the server is damaged")
	}
	return rec, nil
}

// ControlHost reads the host database dumps may travel through from the agent config
// (agent.json, written by the installer): transfer_url's host; without it, see transferHost.
// The file must be root-owned and not writable by others, so the agent user can't point
// dumps elsewhere. "" if it can't be trusted.
func ControlHost(path string) string {
	if CheckRootOwned(path) != nil {
		return ""
	}
	c, err := config.Load(path)
	if err != nil {
		return ""
	}
	return transferHost(c)
}

// knownTransferHosts maps a control plane to its transfer host, for servers installed before
// agent.json had transfer_url (servernest.io#265 review). It is part of the signed agent
// binary: nothing on the server, and nothing in a claim, can change or add to it.
var knownTransferHosts = map[string]string{
	"app.servernest.io": "transfer.servernest.io",
}

// transferHost is the one host dumps may travel through: transfer_url's; else, for a server
// installed before transfer_url existed, the transfer host built into the agent for its
// api_url; else api_url's own host (a lab or staging setup on one host).
func transferHost(c config.Config) string {
	if c.TransferURL != "" {
		return httpsHost(c.TransferURL)
	}
	h := httpsHost(c.APIURL)
	if known, ok := knownTransferHosts[strings.ToLower(h)]; ok {
		return known
	}
	return h
}

func httpsHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return ""
	}
	return u.Host
}

// transferTLS is the TLS setup for dump transfers. It is a variable so tests can trust
// a local HTTPS test server; everything else about the client stays as in production.
var transferTLS = func() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }

// errTransferRedirect refuses every redirect: a dump goes to the address in the signed
// operation and nowhere else.
var errTransferRedirect = errors.New("the transfer address redirected, which is not allowed")

// newTransferClient builds the outbound HTTPS client for dump transfers: no proxy, no
// redirects, and the operation's own deadline, so a stuck transfer ends when the
// operation times out.
func newTransferClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{TLSClientConfig: transferTLS(), Proxy: nil, ForceAttemptHTTP2: true},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errTransferRedirect
		},
	}
}

// checkTransferURL allows only an HTTPS address on the transfer host this agent was
// installed for (agent.json transfer_url, or api_url), on the transfer path, with no user info. A
// claim is signed, so this is a second line: even a wrongly issued claim can't send
// a dump anywhere else.
func (e *AppEnv) checkTransferURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("the transfer address is not allowed")
	}
	if e.ControlHost == "" {
		return errors.New("the transfer address is not allowed: this server's ServerNest settings (agent.json) could not be read")
	}
	if !strings.EqualFold(u.Host, e.ControlHost) {
		return errors.New("the transfer address is not allowed: it is not this server's ServerNest transfer address (transfer_url in /etc/servernest/agent.json)")
	}
	if !strings.HasPrefix(u.EscapedPath(), transferPath) || strings.Contains(u.Path, "..") {
		return errors.New("the transfer address is not allowed")
	}
	return nil
}

// transferWait pauses before asking a busy control plane again. A variable for tests.
var transferWait = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// retryAfter reads Retry-After (seconds), kept between 5 and 60 seconds.
func retryAfter(v string) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		n = 30
	}
	return time.Duration(min(max(n, 5), 60)) * time.Second
}

// busy is true for an answer that means "other transfers are moving data, try again".
// The token is not spent on such an answer.
func busy(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusServiceUnavailable
}

// transferUpload streams the file at path up to the control plane with a PUT.
func (e *AppEnv) transferUpload(ctx context.Context, rawURL, token, path string, size int64) (int64, error) {
	if err := e.checkTransferURL(rawURL); err != nil {
		return 0, err
	}
	for attempt := 0; ; attempt++ {
		f, err := os.Open(path) // #nosec G304 -- a root-only staging file this helper just wrote
		if err != nil {
			return 0, errors.New("the dump could not be read back")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, rawURL, f)
		if err != nil {
			_ = f.Close()
			return 0, err
		}
		req.ContentLength = size
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/sql")
		req.Header.Set("User-Agent", "ServerNest-Agent (+https://servernest.io)")
		res, err := newTransferClient().Do(req)
		_ = f.Close()
		if err != nil {
			return 0, fmt.Errorf("the dump could not be sent to ServerNest: %v", errors.Unwrap(err))
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
		_ = res.Body.Close()
		switch {
		case res.StatusCode == http.StatusOK || res.StatusCode == http.StatusCreated || res.StatusCode == http.StatusNoContent:
			return size, nil
		case busy(res.StatusCode) && attempt < transferRetries:
			if err := transferWait(ctx, retryAfter(res.Header.Get("Retry-After"))); err != nil {
				return 0, errors.New("the dump could not be sent to ServerNest in time")
			}
		default:
			return 0, fmt.Errorf("ServerNest refused the dump (status %d)", res.StatusCode)
		}
	}
}

// transferDownload streams the dump down from the control plane into w, up to
// max bytes. A dump over the limit is refused without finishing.
func (e *AppEnv) transferDownload(ctx context.Context, rawURL, token string, w io.Writer, max int64) (int64, error) {
	if err := e.checkTransferURL(rawURL); err != nil {
		return 0, err
	}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("User-Agent", "ServerNest-Agent (+https://servernest.io)")
		res, err := newTransferClient().Do(req)
		if err != nil {
			return 0, fmt.Errorf("the dump could not be fetched from ServerNest: %v", errors.Unwrap(err))
		}
		if busy(res.StatusCode) && attempt < transferRetries {
			_ = res.Body.Close()
			if err := transferWait(ctx, retryAfter(res.Header.Get("Retry-After"))); err != nil {
				return 0, errors.New("the dump could not be fetched from ServerNest in time")
			}
			continue
		}
		if res.StatusCode != http.StatusOK {
			_ = res.Body.Close()
			return 0, fmt.Errorf("ServerNest did not return the dump (status %d)", res.StatusCode)
		}
		n, err := io.Copy(w, io.LimitReader(res.Body, max+1))
		_ = res.Body.Close()
		if err != nil {
			return 0, fmt.Errorf("the dump could not be saved: %v", err)
		}
		if n > max {
			return 0, fmt.Errorf("the dump is larger than the %d byte limit", max)
		}
		if n == 0 {
			return 0, errors.New("the dump was empty")
		}
		return n, nil
	}
}
