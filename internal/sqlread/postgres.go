// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package sqlread

import (
	"context"
	"errors"
	"net"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// PgSearchPath is pinned for every session (servernest.io#276): a function or operator a
// database owner planted in a schema (public.lower(), a public "=") is never picked.
const PgSearchPath = "pg_catalog,pg_temp"

// pgRuntimeParams are sent in the startup message, so they hold before the first statement
// and outrank any ALTER DATABASE / ALTER ROLE ... SET the database's owner made.
func pgRuntimeParams() map[string]string {
	return map[string]string{
		"search_path":                         PgSearchPath,
		"client_encoding":                     "UTF8",
		"statement_timeout":                   strconv.Itoa(int(StatementTimeout.Milliseconds())),
		"lock_timeout":                        strconv.Itoa(int(LockWait.Milliseconds())),
		"idle_in_transaction_session_timeout": strconv.Itoa(int((StatementTimeout + 5e9).Milliseconds())),
		"default_transaction_read_only":       "on",
		"application_name":                    "servernest-data",
	}
}

// pgReadOnly is the transaction every session runs in.
var pgReadOnly = pgx.TxOptions{AccessMode: pgx.ReadOnly}

// pgConfig builds the connection settings. pgx can only build a config by parsing a
// connection string, which also reads PG* environment variables, the password file and the
// service file. Everything that matters is set again afterwards, so none of those can change
// the host, the login, TLS, fallbacks or the session settings.
func pgConfig(t Target) (*pgx.ConnConfig, error) {
	c, err := pgx.ParseConfig("sslmode=disable")
	if err != nil {
		return nil, ErrTarget
	}
	c.Host = t.Socket
	c.Port = uint16(t.Port) // #nosec G115 -- Target.check keeps the port within 1-65535
	c.User = t.User
	c.Password = t.Password
	c.Database = t.Database
	c.TLSConfig = nil
	c.Fallbacks = nil
	c.ValidateConnect = nil
	c.AfterConnect = nil
	c.KerberosSrvName = ""
	c.KerberosSpn = ""
	c.ConnectTimeout = ConnectTimeout
	c.MaxProtocolMessageBodyLen = 4 << 20
	c.RuntimeParams = pgRuntimeParams()
	c.Tracer = nil
	return c, nil
}

type pgSession struct {
	conn *pgx.Conn
	tx   pgx.Tx
}

func openPostgres(ctx context.Context, t Target) (Session, error) {
	cfg, err := pgConfig(t)
	if err != nil {
		return nil, err
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, pgErr(err)
	}
	tx, err := conn.BeginTx(ctx, pgReadOnly)
	if err != nil {
		_ = conn.Close(context.WithoutCancel(ctx))
		return nil, pgErr(err)
	}
	return &pgSession{conn: conn, tx: tx}, nil
}

// Query asks for every result column in text format, so each value comes back as the
// server writes it. String arguments are sent in text format too; the server casts them to
// the column's type, and a value that doesn't fit is an error (ErrValue), not a guess.
func (s *pgSession) Query(ctx context.Context, query string, args ...string) ([][]*string, error) {
	vals := make([]any, 0, len(args)+1)
	vals = append(vals, pgx.QueryResultFormats{pgx.TextFormatCode})
	for _, a := range args {
		vals = append(vals, a)
	}
	rows, err := s.tx.Query(ctx, query, vals...)
	if err != nil {
		return nil, pgErr(err)
	}
	defer rows.Close()
	out := [][]*string{}
	for rows.Next() {
		if len(out) >= MaxRows {
			break
		}
		raw := rows.RawValues()
		row := make([]*string, len(raw))
		for i, b := range raw {
			row[i] = cell(b, b == nil)
		}
		out = append(out, row)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, pgErr(err)
	}
	return out, nil
}

func (s *pgSession) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), ConnectTimeout)
	defer cancel()
	_ = s.tx.Rollback(ctx)
	_ = s.conn.Close(ctx)
}

// pgErr reduces an error to one of the kinds by its SQLSTATE class. The message is dropped.
func pgErr(err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return ErrTimeout
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pgState(pe.Code)
	}
	var ne net.Error
	var ce *pgconn.ConnectError
	if errors.As(err, &ne) || errors.As(err, &ce) {
		return ErrDown
	}
	return ErrFailed
}

// pgState maps a SQLSTATE (PostgreSQL appendix A) to a kind.
func pgState(code string) error {
	switch code {
	case "57014": // query_canceled: statement_timeout
		return ErrTimeout
	case "55P03": // lock_not_available: lock_timeout
		return ErrLocked
	case "42P01", "42703", "3F000", "3D000": // undefined table, column, schema, database
		return ErrUnknown
	case "42501", "28000", "28P01": // insufficient privilege, login refused
		return ErrDenied
	case "23514": // check_violation: a CHECK refused the value (servernest.io#495)
		return ErrValue
	case "42883", "42804", "42846": // no such operator for this type, type mismatch, cannot cast
		return ErrValue
	case "53300", "57P01", "57P02", "57P03": // too many connections, shutting down
		return ErrDown
	}
	if len(code) == 5 {
		switch code[:2] {
		case "22": // data exception: a value that doesn't fit the type
			return ErrValue
		case "08": // connection exception
			return ErrDown
		}
	}
	return ErrFailed
}
