// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package sqlread

import (
	"context"
	"database/sql"
	"database/sql/driver"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
)

// The write session for "edit one row" in the data browser (servernest.io#265 part 2, step B).
//
// It differs from the read session in three ways only: the login must be a per-change write
// login (WriteLoginPrefix), the transaction is read-write, and the caller decides whether to
// commit. Everything else is the same: values are bound in the driver protocol, the 5 second
// statement timeout and the 2 second lock wait are set before anything else, and PostgreSQL
// pins search_path=pg_catalog,pg_temp in the startup message (servernest.io#276). MySQL and
// MariaDB also run in strict mode, so a value that doesn't fit is refused instead of being cut
// or turned into 0.

// WriteLoginPrefix starts every write login name. OpenWrite refuses any other login, and Open
// refuses this one, so a read can never run with write rights and a write never as root.
const WriteLoginPrefix = "sn_wr_"

// WriteSession is one read-write transaction on one connection. Nothing is kept unless
// Commit succeeds; Close rolls back whatever was not committed.
type WriteSession interface {
	// Query runs one statement with bound string values (SELECT ... FOR UPDATE).
	Query(ctx context.Context, query string, args ...*string) ([][]*string, error)
	// Exec runs one statement with bound values (nil is NULL) and returns the rows it hit.
	Exec(ctx context.Context, query string, args ...*string) (int64, error)
	Commit(ctx context.Context) error
	Close()
}

// OpenWrite logs in with a write login and starts a read-write transaction.
func OpenWrite(ctx context.Context, t Target) (WriteSession, error) {
	if err := t.checkWith(WriteLoginPrefix); err != nil {
		return nil, err
	}
	if t.Postgres {
		return openPostgresWrite(ctx, t)
	}
	return openMySQLWrite(ctx, t)
}

// mysqlStrict is the session's sql_mode for writes: refuse a value that doesn't fit instead
// of cutting it, and refuse a silent change of storage engine. Fixed text, no input.
const mysqlStrict = "SET SESSION sql_mode = 'STRICT_ALL_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'"

// mysqlWriteSetup are the read session's limits plus strict mode.
func mysqlWriteSetup(isMySQL bool) []string {
	return append(mysqlSetup(isMySQL), mysqlStrict)
}

// mysqlWriteConfig is the read configuration, except that affected rows count the rows
// found, not only the rows whose bytes changed, so "exactly one row" holds even when a value
// is set to what it already was.
func mysqlWriteConfig(t Target) *mysql.Config {
	c := mysqlConfig(t)
	c.ClientFoundRows = true
	return c
}

func openMySQLWrite(ctx context.Context, t Target) (WriteSession, error) {
	conn, err := mysql.NewConnector(mysqlWriteConfig(t))
	if err != nil {
		return nil, ErrTarget
	}
	return openSQLWrite(ctx, conn, mysqlWriteSetup(t.MySQL))
}

type sqlWriteSession struct {
	db   *sql.DB
	conn *sql.Conn
	tx   *sql.Tx
	done bool
}

// openSQLWrite takes one connection, applies setup in order, then starts a read-write
// transaction. Tests pass a fake connector.
func openSQLWrite(ctx context.Context, c driver.Connector, setup []string) (WriteSession, error) {
	db := sql.OpenDB(c)
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		return nil, mysqlErr(err)
	}
	fail := func(err error) (WriteSession, error) {
		_ = conn.Close()
		_ = db.Close()
		return nil, mysqlErr(err)
	}
	for _, s := range setup {
		if _, err := conn.ExecContext(ctx, s); err != nil {
			return fail(err)
		}
	}
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: false})
	if err != nil {
		return fail(err)
	}
	return &sqlWriteSession{db: db, conn: conn, tx: tx}, nil
}

func anyArgs(args []*string) []any {
	vals := make([]any, len(args))
	for i, a := range args {
		if a == nil {
			vals[i] = nil
		} else {
			vals[i] = *a
		}
	}
	return vals
}

func (s *sqlWriteSession) Query(ctx context.Context, query string, args ...*string) ([][]*string, error) {
	rows, err := s.tx.QueryContext(ctx, query, anyArgs(args)...)
	if err != nil {
		return nil, mysqlErr(err)
	}
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		return nil, mysqlErr(err)
	}
	out := [][]*string{}
	raw := make([]sql.RawBytes, len(cols))
	ptrs := make([]any, len(cols))
	for i := range raw {
		ptrs[i] = &raw[i]
	}
	for rows.Next() {
		if len(out) >= MaxRows {
			break
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, mysqlErr(err)
		}
		row := make([]*string, len(cols))
		for i, b := range raw {
			row[i] = cell(b, b == nil)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, mysqlErr(err)
	}
	return out, nil
}

func (s *sqlWriteSession) Exec(ctx context.Context, query string, args ...*string) (int64, error) {
	res, err := s.tx.ExecContext(ctx, query, anyArgs(args)...)
	if err != nil {
		return 0, mysqlErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, mysqlErr(err)
	}
	return n, nil
}

func (s *sqlWriteSession) Commit(context.Context) error {
	if err := s.tx.Commit(); err != nil {
		return mysqlErr(err)
	}
	s.done = true
	return nil
}

func (s *sqlWriteSession) Close() {
	if !s.done {
		_ = s.tx.Rollback()
	}
	_ = s.conn.Close()
	_ = s.db.Close()
}

// pgWriteParams are the read session's startup settings without the read-only default.
func pgWriteParams() map[string]string {
	p := pgRuntimeParams()
	delete(p, "default_transaction_read_only")
	p["application_name"] = "servernest-data-edit"
	return p
}

var pgReadWrite = pgx.TxOptions{AccessMode: pgx.ReadWrite}

type pgWriteSession struct {
	conn *pgx.Conn
	tx   pgx.Tx
	done bool
}

func openPostgresWrite(ctx context.Context, t Target) (WriteSession, error) {
	cfg, err := pgConfig(t)
	if err != nil {
		return nil, err
	}
	cfg.RuntimeParams = pgWriteParams()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, pgErr(err)
	}
	tx, err := conn.BeginTx(ctx, pgReadWrite)
	if err != nil {
		_ = conn.Close(context.WithoutCancel(ctx))
		return nil, pgErr(err)
	}
	return &pgWriteSession{conn: conn, tx: tx}, nil
}

// pgArgs sends every value in text format; the server casts it to the column's type. nil is NULL.
func pgArgs(args []*string) []any {
	vals := make([]any, 0, len(args)+1)
	vals = append(vals, pgx.QueryResultFormats{pgx.TextFormatCode})
	for _, a := range args {
		if a == nil {
			vals = append(vals, nil)
		} else {
			vals = append(vals, *a)
		}
	}
	return vals
}

func (s *pgWriteSession) Query(ctx context.Context, query string, args ...*string) ([][]*string, error) {
	rows, err := s.tx.Query(ctx, query, pgArgs(args)...)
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

func (s *pgWriteSession) Exec(ctx context.Context, query string, args ...*string) (int64, error) {
	vals := pgArgs(args)[1:] // Exec takes no result format
	tag, err := s.tx.Exec(ctx, query, vals...)
	if err != nil {
		return 0, pgErr(err)
	}
	return tag.RowsAffected(), nil
}

func (s *pgWriteSession) Commit(ctx context.Context) error {
	if err := s.tx.Commit(ctx); err != nil {
		return pgErr(err)
	}
	s.done = true
	return nil
}

func (s *pgWriteSession) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), ConnectTimeout)
	defer cancel()
	if !s.done {
		_ = s.tx.Rollback(ctx)
	}
	_ = s.conn.Close(ctx)
}
