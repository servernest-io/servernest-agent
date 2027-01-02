// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"servernest.io/agent/internal/ops"
)

// Moving an app between two servers.
//
// No secret ever leaves a server. The source helper makes a one-time SSH key
// and keeps the private half in its root-only state folder; only the public
// half travels through the API. That is simpler and safer than making the key
// on the destination and sealing the private half to the source: there is
// nothing to seal, so nothing to leak.
//
// On the destination the key belongs to a temporary system user that exists
// for this one migration. The key can only run one fixed command (unpack a
// size-limited tar stream into a private staging folder), only from the
// source's address, and it stops working by itself at its expiry time. No
// forwarding, terminal or rc files.
//
// The source pins the destination's host key, received through the signed
// channel, so there is no trust on first use.
//
// Nothing the source sends is trusted. After the transfer the temporary user
// is removed, then the staging tree is cleaned without following links and
// handed to the app user. Files reach the app folder through tar running as
// that app user, and the database is imported with the app's own database
// login, which has no rights on any other database. The kernel and MariaDB
// enforce those limits, so a hostile dump or archive can't go past them.

// MariaDB and MySQL dumps don't load safely into each other.
var errMigrateEngine = errors.New("the two servers use different database software, so this database can't be moved. You can still move the app's files")

// The SSH service's name; Rocky uses another one.
var sshService = "ssh.service"

const (
	migrateKeysDir   = "/etc/servernest-migrate/keys"
	migrateDropIn    = "/etc/ssh/sshd_config.d/61-servernest-migrate.conf"
	migrateTTL       = 5 * time.Hour // longer than the longest operation (4 hours)
	migrateRecvLimit = 4 * 3600      // seconds one transfer may run
	migrateMinFree   = 512 << 20     // always leave this much disk free
	migrateMaxTables = 400           // keeps the result under the API's size limit
)

// Folders in an app that belong to the server the app runs on, never copied either way.
var migrateExcluded = []string{"tmp", "sessions", "logs", ".servernest", ".composer", ".cache"}

var (
	migrateIDRe     = regexp.MustCompile(`^[0-9a-hjkmnp-tv-z]{26}$`)
	migrateTableRe  = regexp.MustCompile(`^[A-Za-z0-9_$-]{1,64}$`)
	migrateHostRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	migrateUserRe   = regexp.MustCompile(`^snmig-[0-9a-hjkmnp-tv-z]{20}$`)
	migrateDefiner  = regexp.MustCompile("(?i)DEFINER=(`(?:[^`]|``)*`|'(?:[^']|'')*'|[^ @*/]+)@(`(?:[^`]|``)*`|'(?:[^']|'')*'|[^ */]+) ?")
	migrateInsertRe = regexp.MustCompile(`^(?i:INSERT|REPLACE) `)
)

// Streamer runs one command with a stream on stdin and/or stdout and returns the end of stderr.
type Streamer func(ctx context.Context, stdin io.Reader, stdout io.Writer, env []string, name string, args ...string) (string, error)

// SystemStream is the real Streamer.
func SystemStream(ctx context.Context, stdin io.Reader, stdout io.Writer, env []string, name string, args ...string) (string, error) {
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- runs a program with an argument list and no shell; callers pass fixed program names
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- runs a program with an argument list and no shell; callers pass fixed program names
	cmd.Env = append([]string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"}, env...)
	cmd.Stdin, cmd.Stdout = stdin, stdout
	contain(cmd) // the whole process group on cancel (servernest.io#520)
	cmd.WaitDelay = 5 * time.Second
	var errb bytes.Buffer
	cmd.Stderr = &capped{b: &errb, max: 16 << 10}
	err := runContained(ctx, cmd)
	return errb.String(), err
}

// migrateRecord is what the helper remembers about an open migration, so it can always be cleaned up.
type migrateRecord struct {
	ID      string    `json:"id"`
	Side    string    `json:"side"` // source | dest
	App     string    `json:"app"`
	User    string    `json:"user,omitempty"`
	Expires time.Time `json:"expires"`
}

func (e *AppEnv) migrateDir() string { return filepath.Join(e.StateDir, "migrate") }
func (e *AppEnv) migrateRecordPath(id, side string) string {
	return filepath.Join(e.migrateDir(), id+"."+side+".json")
}
func (e *AppEnv) migrateSourceDir(id string) string { return filepath.Join(e.migrateDir(), id+"-src") }
func migrateStaging(id string) string               { return filepath.Join(appsDir, ".migrate-"+id) }
func migrateUser(id string) string                  { return "snmig-" + id[:20] }
func migrateKeyFile(user string) string             { return filepath.Join(migrateKeysDir, user) }

func validMigrateID(id string) bool { return migrateIDRe.MatchString(id) }

// MigrateActions returns the migration handlers.
func MigrateActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"migrate.source.prepare": e.migrateSourcePrepare,
		"migrate.source.send":    e.migrateSourceSend,
		"migrate.source.close":   e.migrateSourceClose,
		"migrate.dest.open":      e.migrateDestOpen,
		"migrate.dest.finish":    e.migrateDestFinish,
		"migrate.dest.close":     e.migrateDestClose,
		// The preview plugin on the new server (servernest.io#267).
		"migrate.preview.set": e.migratePreviewSet,
		// The old app's maintenance page during the switch-over (servernest.io#267).
		"app.maintenance.set": e.maintenanceSet,
	}
}

func (e *AppEnv) saveMigrateRecord(r migrateRecord) error {
	if err := os.MkdirAll(e.migrateDir(), 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(r)
	return writeAtomic(e.migrateRecordPath(r.ID, r.Side), string(b), 0o600)
}

func (e *AppEnv) loadMigrateRecord(id, side string) (migrateRecord, error) {
	var r migrateRecord
	b, err := os.ReadFile(e.migrateRecordPath(id, side))
	if err != nil {
		return r, err
	}
	if json.Unmarshal(b, &r) != nil || r.ID != id || r.Side != side {
		return r, errors.New("the migration record on the server is damaged")
	}
	return r, nil
}

func (e *AppEnv) migrateRecords() []migrateRecord {
	files, _ := filepath.Glob(filepath.Join(e.migrateDir(), "*.json"))
	var out []migrateRecord
	for _, f := range files {
		var r migrateRecord
		if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &r) == nil && validMigrateID(r.ID) {
			out = append(out, r)
		}
	}
	return out
}

// migrateBusy refuses a second migration of the same app on this server.
func (e *AppEnv) migrateBusy(id, side, app string) error {
	for _, r := range e.migrateRecords() {
		if r.Side == side && r.App == app && r.ID != id {
			return errors.New("another migration for this app is still running on this server")
		}
	}
	return nil
}

// setpriv runs a command as one user, with no other groups, no capabilities and no way to gain any.
func setpriv(uid, gid int, name string, args ...string) (string, []string) {
	return "setpriv", append([]string{"--reuid=" + strconv.Itoa(uid), "--regid=" + strconv.Itoa(gid),
		"--clear-groups", "--inh-caps=-all", "--no-new-privs", "--", name}, args...)
}

// ---- Source side ----

// migrateAppSize sums the sizes of what will be copied, without following links.
func (e *AppEnv) migrateAppSize(app string) (bytes int64, files int64, err error) {
	root := e.path(filepath.Join(appsDir, app))
	skip := map[string]bool{}
	for _, x := range migrateExcluded {
		skip[filepath.Join(root, x)] = true
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			if errors.Is(werr, os.ErrNotExist) {
				return nil // files come and go on a running site
			}
			return werr
		}
		if skip[p] {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() {
			if fi, ierr := d.Info(); ierr == nil {
				bytes += fi.Size()
				files++
			}
		}
		return nil
	})
	return bytes, files, err
}

func (e *AppEnv) migrateDBBytes(ctx context.Context, db string) int64 {
	out, err := e.RunInput(ctx, "SELECT COALESCE(SUM(data_length+index_length),0) FROM information_schema.tables WHERE table_schema='"+db+"';\n",
		e.dbEngine().Client, "--batch", "--skip-column-names")
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	return n
}

// migrateDBOwned checks the database belongs to the app, by ServerNest's own record.
func (e *AppEnv) migrateDBOwned(name, app string) (dbRecord, error) {
	var r dbRecord
	if !validDBName(name) {
		return r, errors.New("unknown database")
	}
	b, err := os.ReadFile(e.dbRecordPath(name))
	if err != nil {
		return r, errors.New("this server has no such database")
	}
	if json.Unmarshal(b, &r) != nil || r.Name != name || r.App != app || !validDBName(r.owner()) {
		return dbRecord{}, errors.New("this database does not belong to this app")
	}
	return r, nil
}

func (e *AppEnv) migrateSourcePrepare(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		ID       string `json:"id"`
		App      string `json:"app"`
		Files    bool   `json:"files"`
		Database string `json:"database"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !validMigrateID(p.ID) || !appNameRe.MatchString(p.App) {
		return nil, errors.New("unknown app or migration")
	}
	if !p.Files && p.Database == "" {
		return nil, errors.New("choose what to copy")
	}
	rec, err := e.composerApp(p.App) // PHP apps only in this version
	if err != nil {
		return nil, err
	}
	var dbRec dbRecord
	if p.Database != "" {
		if dbRec, err = e.migrateDBOwned(p.Database, p.App); err != nil {
			return nil, err
		}
		if dbRec.postgres() && e.pgVersion() == "" {
			return nil, errors.New("PostgreSQL is not installed on this server")
		}
	}
	if err := e.migrateBusy(p.ID, "source", p.App); err != nil {
		return nil, err
	}
	if _, err := os.Stat(e.path("/usr/bin/ssh")); err != nil {
		if err := aptInstall(ctx, e.Run, "openssh-client"); err != nil {
			return nil, err
		}
	}
	if err := e.ensureTar(ctx); err != nil {
		return nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "servernest-migrate")
	if err != nil {
		return nil, err
	}
	dir := e.migrateSourceDir(p.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := writeAtomic(filepath.Join(dir, "id_key"), string(pem.EncodeToMemory(block)), 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	if err := e.saveMigrateRecord(migrateRecord{ID: p.ID, Side: "source", App: rec.Name, Expires: time.Now().Add(migrateTTL)}); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"public_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))), "files_bytes": int64(0), "files_count": int64(0), "database_bytes": int64(0)}
	if p.Files {
		b, n, err := e.migrateAppSize(p.App)
		if err != nil {
			e.closeMigrateSource(p.ID)
			return nil, errors.New("could not read the app's files")
		}
		out["files_bytes"], out["files_count"] = b, n
	}
	if dbRec.postgres() {
		// The destination needs this version or a newer one.
		out["database_bytes"], out["postgresql_version"] = e.pgDBBytes(ctx, p.Database), e.pgVersion()
	} else if p.Database != "" {
		out["database_bytes"] = e.migrateDBBytes(ctx, p.Database)
	}
	return out, nil
}

func (e *AppEnv) closeMigrateSource(id string) {
	_ = os.RemoveAll(e.migrateSourceDir(id))
	_ = os.Remove(e.migrateRecordPath(id, "source"))
}

func (e *AppEnv) migrateSourceClose(_ context.Context, op *ops.Operation) (any, error) {
	var p struct {
		ID string `json:"id"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !validMigrateID(p.ID) {
		return nil, errors.New("unknown migration")
	}
	e.closeMigrateSource(p.ID)
	return map[string]any{"closed": true}, nil
}

type migrateTarget struct {
	Host    string
	Port    int
	User    string
	HostKey string
}

func validMigrateTarget(t migrateTarget) error {
	if net.ParseIP(t.Host) == nil && !migrateHostRe.MatchString(t.Host) {
		return errors.New("invalid destination address")
	}
	if t.Port < 1 || t.Port > 65535 {
		return errors.New("invalid destination SSH port")
	}
	if !migrateUserRe.MatchString(t.User) {
		return errors.New("invalid destination login")
	}
	// Refuse control characters first: Go's base64 decoder skips \r and \n inside the key, so
	// ParseAuthorizedKey alone would accept a key with a hidden line break, and the key is written
	// as given into the known-hosts file.
	if strings.ContainsFunc(t.HostKey, unicode.IsControl) {
		return errors.New("the destination did not give a valid ed25519 host key")
	}
	pk, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(t.HostKey))
	if err != nil || len(opts) > 0 || len(rest) > 0 || pk.Type() != ssh.KeyAlgoED25519 {
		return errors.New("the destination did not give a valid ed25519 host key")
	}
	return nil
}

// migrateSSHArgs builds the fixed ssh command: pinned host key, this key only, nothing inherited from any config.
func migrateSSHArgs(keyFile, knownHosts string, t migrateTarget) []string {
	return []string{"-F", "/dev/null", "-i", keyFile, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + knownHosts, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=6",
		"-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "PermitLocalCommand=no", "-o", "ProxyCommand=none",
		"-o", "HostKeyAlias=servernest-migrate-destination", "-p", strconv.Itoa(t.Port), "-T", "-l", t.User, "--", t.Host}
}

// pipeCommands runs src | dst and returns both errors, with the dst's stderr.
func (e *AppEnv) pipeCommands(ctx context.Context, srcName string, srcArgs []string, dstName string, dstArgs []string) (srcErr, dstErr error, stderr string) {
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		_, err := e.Stream(ctx, nil, pw, nil, srcName, srcArgs...)
		_ = pw.CloseWithError(err)
		done <- err
	}()
	var out string
	out, dstErr = e.Stream(ctx, pr, nil, nil, dstName, dstArgs...)
	_ = pr.CloseWithError(errors.New("receiver stopped"))
	srcErr = <-done
	return srcErr, dstErr, out
}

// tarSoftFail is GNU tar's "some files changed while being read" exit code, normal on a running site.
func tarSoftFail(err error) bool {
	var ee *exec.ExitError
	return errors.As(err, &ee) && ee.ExitCode() == 1
}

func migrateSSHError(stderr string, err error) error {
	s := strings.ToLower(stderr)
	switch {
	case strings.Contains(s, "host key verification failed"), strings.Contains(s, "remote host identification has changed"):
		return errors.New("the destination server's identity did not match what ServerNest expected, so nothing was sent")
	case strings.Contains(s, "permission denied"):
		return errors.New("the destination refused the one-time login. Its SSH settings may block it, or this server reaches it from a different address")
	case strings.Contains(s, "connection timed out"), strings.Contains(s, "no route to host"), strings.Contains(s, "connection refused"), strings.Contains(s, "could not resolve"):
		return errors.New("this server could not connect to the destination's SSH port. Check its firewall")
	}
	return fmt.Errorf("the transfer stopped: %s", lastLine(stderr, err))
}

func (e *AppEnv) migrateSourceSend(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		ID         string   `json:"id"`
		App        string   `json:"app"`
		Files      bool     `json:"files"`
		Database   string   `json:"database"`
		Host       string   `json:"host"`
		Port       int      `json:"port"`
		User       string   `json:"user"`
		HostKey    string   `json:"host_key"`
		Test       bool     `json:"test"`
		Skip       bool     `json:"skip"`
		SkipTables []string `json:"skip_tables"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !validMigrateID(p.ID) || !appNameRe.MatchString(p.App) {
		return nil, errors.New("unknown app or migration")
	}
	target := migrateTarget{Host: p.Host, Port: p.Port, User: p.User, HostKey: strings.TrimSpace(p.HostKey)}
	if err := validMigrateTarget(target); err != nil {
		return nil, err
	}
	if len(p.SkipTables) > migrateMaxTables {
		return nil, errors.New("too many tables")
	}
	for _, t := range p.SkipTables {
		if !migrateTableRe.MatchString(t) {
			return nil, errors.New("invalid table name")
		}
	}
	rec, err := e.loadMigrateRecord(p.ID, "source")
	if err != nil || rec.App != p.App {
		return nil, errors.New("this migration was not prepared on this server, or it has expired")
	}
	// Used once: the key and the known-hosts file are gone when this returns, whatever happened.
	defer e.closeMigrateSource(p.ID)

	var dbRec dbRecord
	if p.Database != "" {
		if dbRec, err = e.migrateDBOwned(p.Database, p.App); err != nil {
			return nil, err
		}
	}
	addr := net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
	// The destination may be on the same private network, but never this server, link-local or a
	// metadata address. ssh then connects to the checked address, not the name (servernest.io#281).
	dest, err := e.egressResolve(ctx, p.Host, true)
	if err != nil {
		return nil, egressMessage(p.Host, "destination", err)
	}
	target.Host = dest.String()
	if e.Dial != nil {
		dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		c, derr := e.Dial(dctx, "tcp", net.JoinHostPort(target.Host, strconv.Itoa(p.Port)))
		cancel()
		if derr != nil {
			return nil, fmt.Errorf("this server could not connect to the destination on %s. Allow SSH from this server in the destination's firewall", addr)
		}
		_ = c.Close()
	}
	dir := e.migrateSourceDir(p.ID)
	known := filepath.Join(dir, "known_hosts")
	// HostKeyAlias makes ssh look the key up by this fixed name, so the line can't be confused with any other host.
	if err := writeAtomic(known, "servernest-migrate-destination "+target.HostKey+"\n", 0o600); err != nil {
		return nil, err
	}
	sshArgs := migrateSSHArgs(filepath.Join(dir, "id_key"), known, target)

	send := func(tarName string, tarArgs []string) error {
		srcErr, dstErr, stderr := e.pipeCommands(ctx, tarName, tarArgs, "ssh", sshArgs)
		if dstErr != nil {
			return migrateSSHError(stderr, dstErr)
		}
		if srcErr != nil && !tarSoftFail(srcErr) {
			return fmt.Errorf("could not read everything to send: %v", srcErr)
		}
		return nil
	}

	if p.Test {
		// An empty archive proves the connection, the pinned host key, the one-time login and the receive command.
		if err := send("tar", []string{"-c", "-T", "/dev/null", "-f", "-"}); err != nil {
			return nil, err
		}
		return map[string]any{"connected": true}, nil
	}

	var sent []string
	if p.Files {
		ar, err := e.composerApp(p.App)
		if err != nil {
			return nil, err
		}
		uid, gid, err := e.Lookup(ar.SystemUser)
		if err != nil {
			return nil, errors.New("the app's Linux user is missing")
		}
		args := []string{"-c", "--one-file-system", "--anchored", "--no-wildcards", "--warning=no-file-changed", "--warning=no-file-removed",
			`--transform=s,^\.,files,S`}
		for _, x := range migrateExcluded {
			args = append(args, "--exclude=./"+x)
		}
		args = append(args, "-C", filepath.Join(appsDir, p.App), "-f", "-", ".")
		// Read as the app user: files it can't read can't be sent, whatever links are in the folder.
		name, full := setpriv(uid, gid, "tar", args...)
		if err := send(name, full); err != nil {
			return nil, err
		}
		sent = append(sent, "files")
	}
	if p.Database != "" {
		dump := filepath.Join(dir, "dump")
		if err := os.MkdirAll(dump, 0o700); err != nil {
			return nil, err
		}
		if dbRec.postgres() {
			if err := e.migratePGDump(ctx, p.Database, filepath.Join(dump, "database.sql")); err != nil {
				return nil, err
			}
			if err := send("tar", []string{"-c", "-C", dump, "-f", "-", "database.sql"}); err != nil {
				return nil, err
			}
			return map[string]any{"sent": append(sent, "database")}, nil
		}
		// Same flags as the nightly backup, no --databases: the dump names no database of its own.
		args := []string{"--single-transaction", "--quick", "--triggers", "--result-file=" + filepath.Join(dump, "database.sql")}
		if !p.Skip {
			args = append(args, "--routines", "--events")
		}
		for _, t := range p.SkipTables {
			args = append(args, "--ignore-table="+p.Database+"."+t)
		}
		args = append(args, p.Database)
		if out, err := e.runDump(ctx, args...); err != nil {
			return nil, fmt.Errorf("could not dump the database: %s", lastLine(out, err))
		}
		if err := send("tar", []string{"-c", "-C", dump, "-f", "-", "database.sql"}); err != nil {
			return nil, err
		}
		sent = append(sent, "database")
	}
	return map[string]any{"sent": sent}, nil
}

// ---- Destination side ----

func (e *AppEnv) migrateHostKey() (string, error) {
	b, err := os.ReadFile(e.path("/etc/ssh/ssh_host_ed25519_key.pub"))
	if err != nil || len(b) > 4096 {
		return "", errors.New("the destination has no ed25519 SSH host key")
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil || pk.Type() != ssh.KeyAlgoED25519 {
		return "", errors.New("the destination has no valid ed25519 SSH host key")
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))), nil
}

func migrateForcedCommand(staging string, limit int64) string {
	return fmt.Sprintf("ulimit -f %d; head -c %d | timeout %d tar -x -C %s --no-same-owner --no-same-permissions --delay-directory-restore --no-overwrite-dir --warning=no-timestamp",
		limit/512+1, limit, migrateRecvLimit, staging)
}

// migrateKeyLine is the key's single line. expiry-time makes sshd itself refuse the key after that moment.
func migrateKeyLine(pubKey, sourceIP, staging string, limit int64, expires time.Time) string {
	return fmt.Sprintf(`restrict,from="%s",expiry-time="%s",command="%s" %s servernest-migrate`,
		sourceIP, expires.Local().Format("200601021504"), migrateForcedCommand(staging, limit), pubKey)
}

func migrateSSHDConfig(users []string) string {
	if len(users) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("# Managed by ServerNest. Temporary logins for moving an app between servers.\n")
	for _, u := range users {
		fmt.Fprintf(&b, "Match User %s\n", u)
		for _, l := range []string{"AuthorizedKeysFile " + migrateKeysDir + "/%u", "AuthorizedKeysCommand none", "AuthorizedPrincipalsFile none",
			"PubkeyAuthentication yes", "PasswordAuthentication no", "KbdInteractiveAuthentication no", "HostbasedAuthentication no",
			"AllowTcpForwarding no", "AllowStreamLocalForwarding no", "AllowAgentForwarding no", "X11Forwarding no",
			"PermitTunnel no", "PermitTTY no", "PermitUserRC no", "GatewayPorts no", "MaxAuthTries 2", "MaxSessions 2"} {
			b.WriteString("\t" + l + "\n")
		}
	}
	return b.String()
}

// writeMigrateSSHD rewrites the sshd drop-in from the open destination sessions, minus exclude.
// sshd checks it first, so a bad change can never lock people out.
func (e *AppEnv) writeMigrateSSHD(ctx context.Context, exclude string) error {
	var users []string
	for _, r := range e.migrateRecords() {
		if r.Side == "dest" && r.User != "" && r.ID != exclude {
			users = append(users, r.User)
		}
	}
	conf := migrateSSHDConfig(users)
	path := e.path(migrateDropIn)
	old, readErr := os.ReadFile(path)
	if readErr == nil && string(old) == conf {
		return nil
	}
	if conf == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := writeAtomic(path, conf, 0o644); err != nil {
			return err
		}
	}
	if err := e.ensureHostKeys(ctx); err != nil {
		return err
	}
	if out, err := e.Run(ctx, "sshd", "-t"); err != nil {
		if readErr == nil {
			_ = writeAtomic(path, string(old), 0o644)
		} else {
			_ = os.Remove(path)
		}
		return fmt.Errorf("the SSH server rejected the settings, nothing was changed: %s", lastLine(out, err))
	}
	if out, err := e.Run(ctx, "systemctl", "try-reload-or-restart", sshService); err != nil {
		return fmt.Errorf("could not reload the SSH server: %s", lastLine(out, err))
	}
	return nil
}

// ensureTar installs tar when missing: small Rocky installs don't have it.
func (e *AppEnv) ensureTar(ctx context.Context) error {
	if _, err := os.Stat(e.path("/usr/bin/tar")); err == nil {
		return nil
	}
	return aptInstall(ctx, e.Run, "tar")
}

func (e *AppEnv) diskFree() (uint64, error) {
	var st syscall.Statfs_t
	// A new server has no apps folder yet, so measure the folder that will hold it.
	dir := appsDir
	if _, err := os.Stat(e.path(dir)); err != nil {
		dir = filepath.Dir(appsDir)
	}
	if err := syscall.Statfs(e.path(dir), &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil // #nosec G115 -- disk and file sizes, never negative and far below the type limit
}

func (e *AppEnv) migrateDBTables(ctx context.Context, db string) ([]string, error) {
	out, err := e.RunInput(ctx, "SELECT table_name FROM information_schema.tables WHERE table_schema='"+db+"';\n", e.dbEngine().Client, "--batch", "--skip-column-names")
	if err != nil {
		return nil, errors.New("could not read the destination's tables")
	}
	tables := []string{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		if !migrateTableRe.MatchString(l) {
			return nil, fmt.Errorf("the destination has a table with an unusual name (%q), so it can't be skipped safely", clip(l, 64))
		}
		tables = append(tables, l)
	}
	if len(tables) > migrateMaxTables {
		return nil, errors.New("the destination database has too many tables to skip one by one")
	}
	return tables, nil
}

func (e *AppEnv) migrateDestOpen(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		ID        string `json:"id"`
		App       string `json:"app"`
		Database  string `json:"database"`
		SourceIP  string `json:"source_ip"`
		PublicKey string `json:"public_key"`
		NeedBytes int64  `json:"need_bytes"`
		Test      bool   `json:"test"`
		Skip      bool   `json:"skip"`
		// Which software made the dump. Empty means MariaDB.
		SourceEngine string `json:"source_engine"`
		// PostgreSQL only: the source's major version. The destination needs the same or a newer one.
		SourceVersion string `json:"source_version"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !validMigrateID(p.ID) || !appNameRe.MatchString(p.App) {
		return nil, errors.New("unknown app or migration")
	}
	ip := net.ParseIP(p.SourceIP)
	if ip == nil {
		return nil, errors.New("invalid source address")
	}
	k, err := parseSSHKey(p.PublicKey)
	if err != nil || k.Type != ssh.KeyAlgoED25519 {
		return nil, errors.New("invalid one-time key")
	}
	if p.NeedBytes < 0 || p.NeedBytes > 1<<50 {
		return nil, errors.New("invalid size")
	}
	if p.Database != "" && !validDBName(p.Database) {
		return nil, errors.New("unknown database")
	}
	pg := p.SourceEngine == "PostgreSQL"
	switch {
	case p.SourceEngine != "" && p.SourceEngine != "MariaDB" && p.SourceEngine != "MySQL" && !pg:
		return nil, errors.New("unknown database software")
	case pg != pgVersions[p.SourceVersion]: // a version for PostgreSQL only, and always one
		return nil, errors.New("unknown PostgreSQL version")
	}
	if pg && p.Database != "" {
		if err := e.migratePGVersionOK(p.SourceVersion); err != nil {
			return nil, err
		}
	} else if p.Database != "" && e.dbInstalled() && e.dbEngine().MySQL != (p.SourceEngine == "MySQL") {
		// A server with no database yet gets the right software when the move creates it.
		return nil, errMigrateEngine
	}
	if err := e.migrateBusy(p.ID, "dest", p.App); err != nil {
		return nil, err
	}
	if !e.hasSSHD() {
		return nil, errors.New("the destination has no SSH server (openssh-server). Install it first")
	}
	hostKey, err := e.migrateHostKey()
	if err != nil {
		return nil, err
	}
	if err := e.ensureTar(ctx); err != nil {
		return nil, err
	}
	// A new server has no apps folder yet. Same mode as when an app is created.
	if err := os.MkdirAll(e.path(appsDir), 0o711); err != nil {
		return nil, err
	}
	free, err := e.diskFree()
	if err != nil {
		return nil, errors.New("could not read the free disk space")
	}
	// Staging needs a full copy next to what is already there.
	need := uint64(p.NeedBytes) + uint64(p.NeedBytes)/10 + migrateMinFree
	fits := free >= need
	if !fits && !p.Test {
		return nil, fmt.Errorf("not enough disk space on the destination: %d MB free, %d MB needed", free>>20, need>>20)
	}
	appExists := false
	if _, err := e.readApp(p.App); err == nil {
		appExists = true
	}
	var tables []string
	dbExists := false
	if p.Database != "" {
		if rec, err := e.migrateDBOwned(p.Database, p.App); err == nil {
			dbExists = true
			switch {
			case rec.postgres() != pg:
				return nil, errMigrateEngine
			case pg && p.Skip:
				// PostgreSQL loads the whole database in one step, so there is nothing to skip table by table.
				if full, err := e.pgHasTables(ctx, p.Database); err != nil {
					return nil, err
				} else if full {
					return nil, errors.New("the destination's PostgreSQL database already has tables. To keep them, this move can't copy the database. To replace them, choose to overwrite")
				}
			case p.Skip:
				if tables, err = e.migrateDBTables(ctx, p.Database); err != nil {
					return nil, err
				}
			}
		} else if !p.Test {
			return nil, err
		}
	}

	// Left over from an earlier attempt that never closed: start clean.
	if old, err := e.loadMigrateRecord(p.ID, "dest"); err == nil {
		if err := e.closeMigrateDest(ctx, old); err != nil {
			return nil, fmt.Errorf("could not clear an earlier attempt: %v", err)
		}
	}

	user := migrateUser(p.ID)
	staging := migrateStaging(p.ID)
	expires := time.Now().Add(migrateTTL)
	rec := migrateRecord{ID: p.ID, Side: "dest", App: p.App, User: user, Expires: expires}
	// The record comes first, so the clean-up knows about everything below even if a step fails.
	if err := e.saveMigrateRecord(rec); err != nil {
		return nil, err
	}
	fail := func(cause error) (any, error) {
		if cerr := e.closeMigrateDest(ctx, rec); cerr != nil {
			return nil, fmt.Errorf("%v (and the clean-up will be tried again automatically)", cause)
		}
		return nil, cause
	}
	if out, err := e.Run(ctx, "useradd", "--system", "--user-group", "--no-create-home", "--home-dir", staging, "--shell", "/bin/sh", user); err != nil {
		return fail(fmt.Errorf("could not create the temporary login: %s", lastLine(out, err)))
	}
	uid, gid, err := e.Lookup(user)
	if err != nil {
		return fail(errors.New("the temporary login was not found"))
	}
	if err := os.Mkdir(e.path(staging), 0o700); err != nil {
		return fail(err)
	}
	if err := os.Chown(e.path(staging), uid, gid); err != nil {
		return fail(err)
	}
	for _, d := range []string{filepath.Dir(migrateKeysDir), migrateKeysDir} {
		if err := os.MkdirAll(e.path(d), 0o755); err != nil {
			return fail(err)
		}
		if err := os.Chmod(e.path(d), 0o755); err != nil {
			return fail(err)
		}
	}
	limit := p.NeedBytes + p.NeedBytes/10 + 64<<20
	if err := writeAtomic(e.path(migrateKeyFile(user)), migrateKeyLine(k.Key, ip.String(), staging, limit, expires)+"\n", 0o644); err != nil {
		return fail(err)
	}
	if err := e.writeMigrateSSHD(ctx, ""); err != nil {
		return fail(err)
	}
	out := map[string]any{"host_key": hostKey, "port": e.sftpSSHPort(ctx), "user": user,
		"disk_free_bytes": free, "disk_need_bytes": need, "fits": fits,
		"app_exists": appExists, "database_exists": dbExists}
	if tables != nil {
		out["existing_tables"] = tables
	}
	return out, nil
}

// closeMigrateDest removes everything a migration made on the destination. Safe to run twice.
// The key goes first, so from the first step nobody can log in with it.
func (e *AppEnv) closeMigrateDest(ctx context.Context, rec migrateRecord) error {
	var errs []error
	if !migrateUserRe.MatchString(rec.User) || !validMigrateID(rec.ID) {
		return errors.New("the migration record on the server is damaged")
	}
	if err := os.Remove(e.path(migrateKeyFile(rec.User))); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	if err := e.writeMigrateSSHD(ctx, rec.ID); err != nil {
		errs = append(errs, err)
	}
	_, _ = e.Run(ctx, "pkill", "-KILL", "-u", rec.User)
	if _, _, err := e.Lookup(rec.User); err == nil {
		if out, err := e.Run(ctx, "userdel", rec.User); err != nil {
			errs = append(errs, fmt.Errorf("could not remove the temporary login: %s", lastLine(out, err)))
		}
	}
	if err := os.RemoveAll(e.path(migrateStaging(rec.ID))); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return errors.Join(errs...) // the record stays, so the sweep tries again
	}
	return os.Remove(e.migrateRecordPath(rec.ID, "dest"))
}

func (e *AppEnv) migrateDestClose(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		ID string `json:"id"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !validMigrateID(p.ID) {
		return nil, errors.New("unknown migration")
	}
	rec, err := e.loadMigrateRecord(p.ID, "dest")
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{"closed": true}, nil
	}
	if err != nil {
		return nil, err
	}
	if err := e.closeMigrateDest(ctx, rec); err != nil {
		return nil, fmt.Errorf("the clean-up did not finish and will be tried again: %v", err)
	}
	return map[string]any{"closed": true}, nil
}

// cleanStaging walks the received tree, which only root can touch now, and removes anything unsafe:
// links that lead out of the tree, device files and fifos, and the folders that belong to the destination.
// Everything else gets the app user as owner and loses setuid and setgid bits. Nothing here follows a link.
func cleanStaging(root string, uid, gid int) (removed int, err error) {
	top := map[string]bool{}
	for _, x := range migrateExcluded {
		top[filepath.Join(root, x)] = true
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if p != root && top[p] {
			removed++
			if err := os.RemoveAll(p); err != nil { // #nosec G122 -- root-only staging folder no other user can write to while this runs; links are never followed
				return err
			}
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		switch t := d.Type(); {
		case t&os.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			if !safeLink(root, filepath.Dir(p), link) {
				removed++
				return os.Remove(p) // #nosec G122 -- root-only staging folder no other user can write to while this runs; links are never followed
			}
			return os.Lchown(p, uid, gid) // #nosec G122 -- root-only staging folder no other user can write to while this runs; links are never followed
		case t.IsDir():
		case t.IsRegular():
		default: // fifo, socket, device
			removed++
			return os.Remove(p) // #nosec G122 -- root-only staging folder no other user can write to while this runs; links are never followed
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if err := os.Lchown(p, uid, gid); err != nil { // #nosec G122 -- root-only staging folder no other user can write to while this runs; links are never followed
			return err
		}
		if perm := info.Mode(); perm&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return os.Chmod(p, perm.Perm()) // #nosec G122 -- root-only staging folder no other user can write to while this runs; links are never followed
		}
		return nil
	})
	return removed, err
}

// safeLink allows a link only if it is relative, stays inside root, and has ".." only at its start.
// A ".." after a name is refused because that name might itself be a link, which would make the check meaningless.
func safeLink(root, dir, target string) bool {
	if target == "" || filepath.IsAbs(target) {
		return false
	}
	seenName := false
	for _, seg := range strings.Split(target, "/") {
		switch seg {
		case "..":
			if seenName {
				return false
			}
		case "", ".":
		default:
			seenName = true
		}
	}
	res := filepath.Clean(filepath.Join(dir, target))
	return res == root || strings.HasPrefix(res, root+string(filepath.Separator))
}

// stripDefiners copies a SQL dump without DEFINER clauses, so objects are created by the importing user.
// Lines that are table data pass through untouched; only structure lines are rewritten.
func stripDefiners(r io.Reader, w *io.PipeWriter) {
	br := bufio.NewReaderSize(r, 1<<20)
	passthrough := false
	for {
		chunk, err := br.ReadSlice('\n')
		complete := err == nil
		if len(chunk) > 0 {
			line := chunk
			if !passthrough && complete && !migrateInsertRe.Match(line) && bytes.Contains(bytes.ToUpper(line), []byte("DEFINER=")) {
				line = migrateDefiner.ReplaceAll(line, nil)
			}
			if _, werr := w.Write(line); werr != nil {
				_ = w.CloseWithError(werr)
				return
			}
			passthrough = !complete && errors.Is(err, bufio.ErrBufferFull) // a very long line: send the rest as it comes
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			if errors.Is(err, io.EOF) {
				_ = w.Close()
			} else {
				_ = w.CloseWithError(err)
			}
			return
		}
	}
}

// tarModeArgs picks overwrite or keep-existing. GNU tar refuses --no-overwrite-dir together with either of these.
func tarModeArgs(skip bool) []string {
	if skip {
		return []string{"--skip-old-files"}
	}
	return []string{"--overwrite"}
}

// migrateDBPassword reads the app's own database password, as the app user so a planted link gets nothing.
func (e *AppEnv) migrateDBPassword(ctx context.Context, app, db string, uid, gid int) (string, error) {
	name, args := setpriv(uid, gid, "cat", "--", credFile(app, db))
	out, err := e.Run(ctx, name, args...)
	if err != nil {
		return "", errors.New("could not read the app's database login")
	}
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, "DB_PASSWORD="); ok && v != "" && len(v) <= 256 {
			return v, nil
		}
	}
	return "", errors.New("the app's database login is damaged")
}

func (e *AppEnv) migrateDestFinish(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		ID       string `json:"id"`
		App      string `json:"app"`
		Files    bool   `json:"files"`
		Database string `json:"database"`
		Skip     bool   `json:"skip"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !validMigrateID(p.ID) || !appNameRe.MatchString(p.App) {
		return nil, errors.New("unknown app or migration")
	}
	rec, err := e.loadMigrateRecord(p.ID, "dest")
	if err != nil || rec.App != p.App {
		return nil, errors.New("this migration was not opened on this server, or it has expired")
	}
	// Whatever happens below, the login, the key and the staging folder are gone afterwards.
	defer func() { _ = e.closeMigrateDest(context.WithoutCancel(ctx), rec) }()

	app, err := e.readApp(p.App)
	if err != nil {
		return nil, err
	}
	uid, gid, err := e.Lookup(app.SystemUser)
	if err != nil {
		return nil, errors.New("the app's Linux user is missing")
	}
	var dbRec dbRecord
	if p.Database != "" {
		if dbRec, err = e.migrateDBOwned(p.Database, p.App); err != nil {
			return nil, err
		}
	}
	// Close the door before touching anything received: no more logins, no running processes.
	_ = os.Remove(e.path(migrateKeyFile(rec.User)))
	_, _ = e.Run(ctx, "pkill", "-KILL", "-u", rec.User)

	staging := e.path(migrateStaging(p.ID))
	fi, err := os.Lstat(staging)
	if err != nil || !fi.IsDir() {
		return nil, errors.New("the received data is missing")
	}
	out := map[string]any{"files_removed": 0}
	if p.Files {
		src := filepath.Join(staging, "files")
		if fi, err := os.Lstat(src); err != nil || !fi.IsDir() {
			return nil, errors.New("the files did not arrive")
		}
		removed, err := cleanStaging(src, uid, gid)
		if err != nil {
			return nil, errors.New("could not check the received files")
		}
		out["files_removed"] = removed
		// The staging folder is root-only until now; the app user needs to read it for the copy.
		if err := os.Lchown(staging, uid, gid); err != nil {
			return nil, err
		}
		// tar as the app user does the copy, so the kernel keeps it inside what that user may write.
		srcName, srcArgs := setpriv(uid, gid, "tar", "-c", "-C", filepath.Join(migrateStaging(p.ID), "files"), "-f", "-", ".")
		dstName, dstArgs := setpriv(uid, gid, "tar", append([]string{"-x", "-C", filepath.Join(appsDir, p.App)}, append(tarModeArgs(p.Skip), "--no-same-owner", "--delay-directory-restore", "-f", "-")...)...)
		srcErr, dstErr, stderr := e.pipeCommands(ctx, srcName, srcArgs, dstName, dstArgs)
		if dstErr != nil || (srcErr != nil && !tarSoftFail(srcErr)) {
			return nil, fmt.Errorf("could not copy the files into the app: %s", lastLine(stderr, errors.Join(srcErr, dstErr)))
		}
	}
	if p.Database != "" {
		sql := filepath.Join(staging, "database.sql")
		f, err := os.OpenFile(sql, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return nil, errors.New("the database copy did not arrive")
		}
		defer f.Close()
		password, err := e.migrateDBPassword(ctx, p.App, p.Database, uid, gid)
		if err != nil {
			return nil, err
		}
		if dbRec.postgres() {
			if err := e.migratePGLoad(ctx, f, uid, gid, p.Database, dbRec.owner(), password, !p.Skip); err != nil {
				return nil, err
			}
			if err := e.pgRegrantUsers(ctx, dbRec); err != nil {
				return nil, err
			}
			out["database_imported"] = true
			return e.moveConfigResult(ctx, out, app, p.Database, password), nil
		}
		pr, pw := io.Pipe()
		go stripDefiners(f, pw)
		// The app's own login has rights on this database only, so a dump that names others can't reach them.
		// The password goes in the environment, never argv. The client runs as the app user.
		name, args := setpriv(uid, gid, e.dbEngine().Client, "--batch", "--one-database", "--default-character-set=utf8mb4",
			"--user="+dbRec.owner(), "--host=localhost", p.Database)
		stderr, err := e.Stream(ctx, pr, nil, []string{"MYSQL_PWD=" + password}, name, args...)
		_ = pr.Close()
		if err != nil {
			return nil, fmt.Errorf("the database import failed: %s", scrubSecret(lastLine(stderr, err)))
		}
		out["database_imported"] = true
		return e.moveConfigResult(ctx, out, app, p.Database, password), nil
	}
	return out, nil
}

// moveConfigResult adds what movePointConfig did to the finish result (servernest.io#267).
func (e *AppEnv) moveConfigResult(ctx context.Context, out map[string]any, app appRecord, db, password string) map[string]any {
	for k, v := range e.movePointConfig(ctx, app, db, password) {
		out[k] = v
	}
	return out
}

// SweepMigrations cleans up migrations whose time ran out, so a lost server or API can't leave a login behind.
func SweepMigrations(ctx context.Context, e *AppEnv, now time.Time) {
	for _, r := range e.migrateRecords() {
		if now.Before(r.Expires) {
			continue
		}
		if r.Side == "source" {
			e.closeMigrateSource(r.ID)
		} else {
			_ = e.closeMigrateDest(ctx, r)
		}
	}
}
