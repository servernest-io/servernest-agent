// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// Guards for a dump uploaded from the dashboard (servernest.io#265). Unlike a backup
// or a migration, the dump is written by whoever uploads it, so every line is
// untrusted. Three layers keep it to "change this one database":
//
//  1. The engine: the dump loads as the database's own login, which has rights on
//     this one database only. This is the real boundary.
//  2. The client: psql and mysql/mariadb also run *client* commands (\! runs a
//     program, \o | pipes, \copy and \i read files). psql gets our own \restrict
//     line first, with a fresh random key, so every later client command is refused
//     (the dump can't \unrestrict without the key). mysql/mariadb run with
//     --binary-mode (client commands off), --local-infile=0, and --sandbox
//     (MariaDB) or --system-command=OFF (MySQL 8.0.40+) where the client has them.
//  3. A scan before anything changes, so a dump that can't load is refused with a
//     plain reason instead of failing half way: statements only a superuser may run,
//     owners and grants for other roles, and client commands.
//
// The scanners read lines; they are a courtesy and an early stop, not the boundary.
// When a scanner and the client disagree (a line inside a quoted string, say) the
// result is a refused import, never a command that runs.

// ---- PostgreSQL ----

var (
	pgCopyStartRe    = regexp.MustCompile(`(?i)^COPY\s.*\sFROM\s+stdin\s*;\s*$`)
	pgRestrictLineRe = regexp.MustCompile(`^\\(?:un)?restrict\s+[A-Za-z0-9]+\s*$`)
	pgOwnerToRe      = regexp.MustCompile(`(?i)\bOWNER\s+TO\s+("(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*)`)
	pgForRoleRe      = regexp.MustCompile(`(?i)^\s*ALTER\s+DEFAULT\s+PRIVILEGES\s+FOR\s+(?:ROLE|USER)\s+("(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*)`)
	pgGrantRe        = regexp.MustCompile(`(?i)^\s*(GRANT|REVOKE)\s`)
	pgSuperRe        = regexp.MustCompile(`(?i)^\s*(CREATE\s+(?:ROLE|USER|GROUP|DATABASE|TABLESPACE)|ALTER\s+(?:ROLE|USER|GROUP|SYSTEM|DATABASE|TABLESPACE)|DROP\s+(?:ROLE|USER|GROUP|DATABASE|TABLESPACE|OWNED)|REASSIGN\s+OWNED|SET\s+(?:SESSION\s+|LOCAL\s+)?ROLE|SET\s+SESSION\s+AUTHORIZATION|RESET\s+(?:ROLE|SESSION\s+AUTHORIZATION)|COPY\s.*\s(?:TO|FROM)\s+PROGRAM|LOAD\s)`)
	pgGrantTailRe    = regexp.MustCompile(`(?i)\s+(?:WITH\s+(?:GRANT|ADMIN|INHERIT|SET)\s+OPTION|WITH\s|GRANTED\s+BY|CASCADE|RESTRICT)\b.*$`)
)

// pgRoleOK is true for a role a dump may name: the database's own login or one of its
// extra users (roles), everyone (PUBLIC), the owner of the database, or the current user.
func pgRoleOK(role string, roles map[string]bool) bool {
	role = strings.TrimSpace(role)
	if q, ok := strings.CutPrefix(role, `"`); ok {
		name := strings.ReplaceAll(strings.TrimSuffix(q, `"`), `""`, `"`)
		return roles[name] || name == "pg_database_owner"
	}
	name := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(role), "GROUP ")))
	switch name {
	case "public", "pg_database_owner", "current_user", "current_role", "session_user":
		return true
	}
	return roles[name]
}

var (
	pgGrantToRe     = regexp.MustCompile(`(?i)\sTO\s`)
	pgRevokeFromRe  = regexp.MustCompile(`(?i)\sFROM\s`)
	pgRevokeStartRe = regexp.MustCompile(`(?i)^\s*REVOKE`)
)

// pgGrantTargets reads the roles a one-line GRANT … TO or REVOKE … FROM names. Positions
// come from the line itself (upper-casing can change a string's length in bytes).
func pgGrantTargets(line string) ([]string, bool) {
	kw := pgGrantToRe
	if pgRevokeStartRe.MatchString(line) {
		kw = pgRevokeFromRe
	}
	all := kw.FindAllStringIndex(line, -1)
	if len(all) == 0 {
		return nil, false
	}
	rest, _, _ := strings.Cut(line[all[len(all)-1][1]:], ";")
	rest = pgGrantTailRe.ReplaceAllString(rest, "")
	var roles []string
	for _, r := range strings.Split(rest, ",") {
		if r = strings.TrimSpace(r); r != "" {
			roles = append(roles, r)
		}
	}
	return roles, len(roles) > 0
}

// pgLineProblem says what is wrong with one line outside COPY data, or "".
func pgLineProblem(line string, roles map[string]bool) string {
	t := strings.TrimLeft(line, " \t")
	if strings.HasPrefix(t, "--") {
		return ""
	}
	if strings.HasPrefix(t, `\`) {
		if pgRestrictLineRe.MatchString(t) {
			return ""
		}
		word, _, _ := strings.Cut(t, " ")
		return "a psql command (" + clipText(word, 20) + ")"
	}
	if m := pgSuperRe.FindStringSubmatch(t); m != nil {
		return "a statement only a superuser may run (" + clipText(strings.Join(strings.Fields(m[1]), " "), 40) + ")"
	}
	if strings.HasPrefix(strings.ToUpper(t), "ALTER") {
		for _, m := range pgOwnerToRe.FindAllStringSubmatch(t, -1) {
			if !pgRoleOK(m[1], roles) {
				return "a change of owner to another role (" + clipText(m[1], 40) + ")"
			}
		}
	}
	if m := pgForRoleRe.FindStringSubmatch(t); m != nil && !pgRoleOK(m[1], roles) {
		return "default privileges for another role (" + clipText(m[1], 40) + ")"
	}
	if pgGrantRe.MatchString(t) {
		if !strings.Contains(strings.ToUpper(t), " ON ") {
			return "a GRANT or REVOKE of a role (" + clipText(t, 40) + ")"
		}
		targets, ok := pgGrantTargets(t)
		if !ok {
			return "a GRANT or REVOKE split over several lines"
		}
		for _, r := range targets {
			if !pgRoleOK(r, roles) {
				return "a GRANT or REVOKE for another role (" + clipText(r, 40) + ")"
			}
		}
	}
	return ""
}

// pgImportScan reads the whole dump before anything is changed and refuses one the
// database's own login could not load. roles are the logins the dump may name.
func pgImportScan(r io.Reader, roles map[string]bool) error {
	return scanLines(r, func(n int, line string, inCopy *bool) error {
		if *inCopy {
			if line == `\.` {
				*inCopy = false
			}
			return nil
		}
		if what := pgLineProblem(line, roles); what != "" {
			return fmt.Errorf("the dump has %s on line %d, which this database's own login can't run. Nothing was changed. "+
				"Make the dump again with: pg_dump --no-owner --no-privileges", what, n)
		}
		if pgCopyStartRe.MatchString(line) {
			*inCopy = true
		}
		return nil
	})
}

// pgRestricted is the dump as psql must read it: our own \restrict line first, with a
// fresh random key, and the dump's own \restrict and \unrestrict lines left out (in
// restricted mode psql would refuse a second \restrict, and the dump's key is known to
// whoever wrote it). After our line psql refuses every client command.
func pgRestricted(r io.Reader) (io.Reader, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	go pgStripRestrict(r, pw)
	return io.MultiReader(strings.NewReader(`\restrict `+hex.EncodeToString(key)+"\n"), pr), nil
}

// pgStripRestrict copies the dump without its own \restrict and \unrestrict lines, which
// pg_dump writes only in its header (before the first statement) and as the last command of
// the dump. Only those are left out: the same text in the body (a function body, a
// multi-line string) is the dump's data and passes untouched, as does COPY data and every
// long line. psql runs under our own \restrict key, so a stray one in the body can only fail.
func pgStripRestrict(r io.Reader, w *io.PipeWriter) {
	br := bufio.NewReaderSize(r, 1<<20)
	inCopy, cont, header := false, false, true
	// An \unrestrict line waits here with the comment and blank lines after it: it is left out
	// only when nothing else follows it to the end of the dump.
	var held []byte
	holding := false
	write := func(b []byte) bool {
		if _, werr := w.Write(b); werr != nil {
			_ = w.CloseWithError(werr)
			return false
		}
		return true
	}
	release := func() bool {
		if !holding {
			return true
		}
		holding = false
		ok := write(held)
		held = nil
		return ok
	}
	for {
		chunk, err := br.ReadSlice('\n')
		if len(chunk) > 0 {
			first := !cont
			cont = errors.Is(err, bufio.ErrBufferFull)
			out := chunk
			if first && !cont && !inCopy {
				line := strings.TrimRight(string(chunk), "\r\n")
				blank := strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimLeft(line, " \t"), "--")
				switch {
				case header && pgRestrictLineRe.MatchString(line):
					out = nil // pg_dump's own, before the first statement
				case header && blank:
				case holding && blank && len(held) < 64<<10:
					held = append(held, chunk...)
					out = nil
				case !header && strings.HasPrefix(line, `\unrestrict`) && pgRestrictLineRe.MatchString(line):
					if !release() {
						return
					}
					holding = true
					held = append([]byte(nil), chunk...)
					out = nil
				default:
					header = false
					if !release() {
						return
					}
					inCopy = pgCopyStartRe.MatchString(line)
				}
			} else {
				if first && inCopy {
					inCopy = strings.TrimRight(string(chunk), "\r\n") != `\.`
				}
				header = false
				if !release() {
					return
				}
			}
			if out != nil && !write(out) {
				return
			}
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			if errors.Is(err, io.EOF) {
				if holding {
					// The dump's own closing \unrestrict: left out, the comments after it kept.
					_, rest, _ := bytes.Cut(held, []byte("\n"))
					if !write(rest) {
						return
					}
				}
				_ = w.Close()
			} else {
				_ = w.CloseWithError(err)
			}
			return
		}
	}
}

// psqlRestrictMin is the first release of each PostgreSQL line whose psql knows \restrict.
var psqlRestrictMin = map[int]int{13: 22, 14: 19, 15: 14, 16: 10, 17: 6}

var psqlVersionRe = regexp.MustCompile(`\(PostgreSQL\)\s+(\d+)(?:\.(\d+))?`)

// psqlCanRestrict reads `psql --version` and says whether it knows \restrict.
func psqlCanRestrict(version string) bool {
	m := psqlVersionRe.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if major >= 18 {
		return true
	}
	min, ok := psqlRestrictMin[major]
	return ok && minor >= min
}

// ---- MySQL / MariaDB ----

var (
	// Client commands that reach outside the database: run a program, read a file.
	// Client commands the mysql tool would run itself: a shell (\! system), another file
	// (\. source), output to a file or a program (\T tee, \P pager), another connection
	// (\r connect) and the editor (\e edit). --binary-mode already turns these off when
	// they don't start a line; refusing them anywhere is the second guard.
	mysqlClientCmdRe = regexp.MustCompile(`^\s*(\\[!.TPre]|(?i:system|source|tee|pager|connect|edit)(\s|;|$))`)
	// The same commands after a statement on the same line ("SELECT 1; \! id").
	mysqlInlineCmdRe = regexp.MustCompile(`;\s*(\\[!.TPre]|(?i:system|source|tee|pager|connect|edit)\s)`)
)

// mysqlImportScan reads the whole dump before anything is changed and refuses client
// commands, whatever the client version (the client also has them turned off).
func mysqlImportScan(r io.Reader) error {
	return scanLines(r, func(n int, line string, _ *bool) error {
		m := mysqlClientCmdRe.FindStringSubmatch(line)
		// Table data (INSERT/REPLACE rows) may hold any text after a ";", so only other lines are looked through.
		if m == nil && !migrateInsertRe.MatchString(line) {
			m = mysqlInlineCmdRe.FindStringSubmatch(line)
		}
		if m != nil {
			return fmt.Errorf("the dump has a client command (%s) on line %d, which ServerNest never runs. Nothing was changed", clipText(strings.TrimSpace(m[1]), 10), n)
		}
		return nil
	})
}

// mysqlSandboxFlags are the client options that turn off running programs, if this
// client has them: MariaDB's --sandbox (10.5.25, 10.6.18, 10.11.8, 11.4.2 and newer)
// and MySQL's --system-command=OFF (8.0.40, 8.4.3, 9.1 and newer). Each is tried with
// --version: an option the client doesn't know fails before anything runs.
var mysqlSandboxFlags = []string{"--sandbox", "--system-command=OFF"}

func (e *AppEnv) mysqlSandbox(ctx context.Context) []string {
	var flags []string
	client := e.dbEngine().Client
	for _, f := range mysqlSandboxFlags {
		if _, err := e.Run(ctx, client, "--no-defaults", f, "--version"); err == nil {
			flags = append(flags, f)
		}
	}
	return flags
}

// ---- shared ----

// scanLines calls fn with each line (its first 64 KiB) and its number. inCopy is state
// the PostgreSQL scan keeps between lines.
func scanLines(r io.Reader, fn func(n int, line string, inCopy *bool) error) error {
	br := bufio.NewReaderSize(r, 64<<10)
	n, cont, inCopy := 0, false, false
	for {
		chunk, err := br.ReadSlice('\n')
		if len(chunk) > 0 {
			first := !cont
			cont = errors.Is(err, bufio.ErrBufferFull)
			if first {
				n++
				if ferr := fn(n, strings.TrimRight(string(chunk), "\r\n"), &inCopy); ferr != nil {
					return ferr
				}
			}
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func clipText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// errDumpTooBig stops a dump that grew past the limit.
var errDumpTooBig = errors.New("the dump is over the size limit")

// capWriter writes at most max bytes. Past that it fails and cancels the dump tool, so
// a dump can never fill the disk.
type capWriter struct {
	w      io.Writer
	n, max int64
	over   bool
	cancel context.CancelFunc
}

func (c *capWriter) Write(p []byte) (int, error) {
	if c.n+int64(len(p)) > c.max {
		c.over = true
		c.cancel()
		return 0, errDumpTooBig
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
