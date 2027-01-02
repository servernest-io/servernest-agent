// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

// Package sqlread runs read-only statements on a database ServerNest manages, for the
// database data browser (servernest.io#265 part 2, step A).
//
// It is the only package that imports the database drivers (pgx and go-sql-driver/mysql); a
// test checks that. Values always travel as bound parameters in the driver protocol, never as
// part of the SQL text: on MySQL and MariaDB as server-side prepared statement parameters
// (InterpolateParams stays off), on PostgreSQL through the extended query protocol. Every
// session:
//   - logs in with the database's own read-only login (sn_ro_...), never root or postgres;
//   - sets a 5 second statement timeout and a 2 second lock wait before anything else;
//   - runs inside a read-only transaction, which is rolled back at the end;
//   - on PostgreSQL pins search_path=pg_catalog,pg_temp as a startup option (servernest.io#276).
//
// Errors are reduced to a few kinds (ErrTimeout, ErrLocked, ...). The engine's own text is never
// passed on, because it can echo values from the table.
package sqlread

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits shared by both engines.
const (
	// StatementTimeout is enforced by the engine for every statement.
	StatementTimeout = 5 * time.Second
	// LockWait is the longest a statement waits for a lock another session holds.
	LockWait = 2 * time.Second
	// ConnectTimeout bounds the login.
	ConnectTimeout = 3 * time.Second
	// MaxRows is the most rows one query may return to the caller.
	MaxRows = 600
)

// The kinds of failure a caller can tell apart. Anything else is ErrFailed.
var (
	ErrTimeout = errors.New("the statement took too long and was stopped")
	ErrLocked  = errors.New("the table is locked by another session")
	ErrUnknown = errors.New("a table or column is not there")
	ErrValue   = errors.New("the value does not fit the column")
	ErrDenied  = errors.New("the read-only login was refused")
	ErrDown    = errors.New("the database is not answering")
	ErrFailed  = errors.New("the database could not run the statement")
	ErrTarget  = errors.New("invalid connection target")
)

// Target says where and how to log in.
type Target struct {
	Postgres bool
	// MySQL is true for Oracle MySQL and false for MariaDB. Ignored for PostgreSQL.
	MySQL bool
	// Socket is the MySQL/MariaDB socket file, or the PostgreSQL socket directory.
	Socket   string
	Port     int // PostgreSQL only
	User     string
	Password string
	Database string
}

// Session is one read-only transaction on one connection. Query may be called several
// times; Close rolls the transaction back and closes the connection.
type Session interface {
	// Query runs one statement with bound string values. Each cell is nil for NULL.
	Query(ctx context.Context, query string, args ...string) ([][]*string, error)
	Close()
}

// Open logs in and starts the read-only transaction.
func Open(ctx context.Context, t Target) (Session, error) {
	if err := t.check(); err != nil {
		return nil, err
	}
	if t.Postgres {
		return openPostgres(ctx, t)
	}
	return openMySQL(ctx, t)
}

// LoginPrefix starts every read-only login name. Logins with other names are refused, so
// a mistake can never make the browser log in as root, postgres or an app's own user.
const LoginPrefix = "sn_ro_"

func (t Target) check() error { return t.checkWith(LoginPrefix) }

// checkWith checks the target for a login that must start with prefix (read or write).
func (t Target) checkWith(prefix string) error {
	if !strings.HasPrefix(t.User, prefix) || !plainName(t.User) || len(t.User) > 32 {
		return ErrTarget
	}
	if !plainName(t.Database) || t.Password == "" || strings.ContainsAny(t.Password, "\x00\n") {
		return ErrTarget
	}
	if !strings.HasPrefix(t.Socket, "/") || strings.Contains(t.Socket, "..") || len(t.Socket) > 200 {
		return ErrTarget
	}
	if t.Postgres && (t.Port < 1 || t.Port > 65535) {
		return ErrTarget
	}
	return nil
}

// plainName is a lower-case name of letters, digits and underscores, as ServerNest makes them.
func plainName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return false
		}
	}
	return true
}

// cell copies one raw value into a string; nil stays nil (NULL). Invalid UTF-8 is replaced,
// so the result always encodes as JSON text.
func cell(b []byte, null bool) *string {
	if null {
		return nil
	}
	s := string(b)
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	return &s
}
