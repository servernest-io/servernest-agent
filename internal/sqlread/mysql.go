// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package sqlread

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net"
	"strconv"

	"github.com/go-sql-driver/mysql"
)

// mysqlSetup are the session settings, run before the transaction starts. The limits are
// enforced by the server: max_execution_time (MySQL, milliseconds) or max_statement_time
// (MariaDB, seconds) stops a slow statement; lock_wait_timeout (table metadata locks) and
// innodb_lock_wait_timeout (row locks) stop a wait behind another session's change.
func mysqlSetup(isMySQL bool) []string {
	lock := strconv.Itoa(int(LockWait.Seconds()))
	stmts := []string{
		"SET SESSION lock_wait_timeout = " + lock,
		"SET SESSION innodb_lock_wait_timeout = " + lock,
	}
	if isMySQL {
		return append([]string{"SET SESSION max_execution_time = " + strconv.Itoa(int(StatementTimeout.Milliseconds()))}, stmts...)
	}
	return append([]string{"SET SESSION max_statement_time = " + strconv.Itoa(int(StatementTimeout.Seconds()))}, stmts...)
}

// mysqlConfig is the driver's configuration: the local socket only, values bound by the
// server (InterpolateParams off), one statement per call (MultiStatements off), no
// LOAD DATA LOCAL, no cleartext or old password methods, and the driver's log off.
func mysqlConfig(t Target) *mysql.Config {
	c := mysql.NewConfig()
	c.Net = "unix"
	c.Addr = t.Socket
	c.User = t.User
	c.Passwd = t.Password
	c.DBName = t.Database
	c.Timeout = ConnectTimeout
	c.ReadTimeout = StatementTimeout + 5e9
	c.WriteTimeout = StatementTimeout + 5e9
	c.InterpolateParams = false
	c.MultiStatements = false
	c.AllowAllFiles = false
	c.AllowCleartextPasswords = false
	c.AllowOldPasswords = false
	c.ParseTime = false // dates come back as the server writes them
	c.MaxAllowedPacket = 4 << 20
	c.Logger = quietLogger{}
	return c
}

type quietLogger struct{}

func (quietLogger) Print(...any) {}

func openMySQL(ctx context.Context, t Target) (Session, error) {
	conn, err := mysql.NewConnector(mysqlConfig(t))
	if err != nil {
		return nil, ErrTarget
	}
	return openSQL(ctx, conn, mysqlSetup(t.MySQL))
}

// sqlSession is a read-only transaction on one database/sql connection.
type sqlSession struct {
	db   *sql.DB
	conn *sql.Conn
	tx   *sql.Tx
}

// openSQL takes one connection, applies setup in order, then starts a read-only
// transaction ("START TRANSACTION READ ONLY" on MySQL and MariaDB). Tests pass a fake
// connector to see exactly what reaches the driver.
func openSQL(ctx context.Context, c driver.Connector, setup []string) (Session, error) {
	db := sql.OpenDB(c)
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		return nil, mysqlErr(err)
	}
	fail := func(err error) (Session, error) {
		_ = conn.Close()
		_ = db.Close()
		return nil, mysqlErr(err)
	}
	for _, s := range setup {
		if _, err := conn.ExecContext(ctx, s); err != nil {
			return fail(err)
		}
	}
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fail(err)
	}
	return &sqlSession{db: db, conn: conn, tx: tx}, nil
}

func (s *sqlSession) Query(ctx context.Context, query string, args ...string) ([][]*string, error) {
	vals := make([]any, len(args))
	for i, a := range args {
		vals[i] = a
	}
	rows, err := s.tx.QueryContext(ctx, query, vals...)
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

func (s *sqlSession) Close() {
	_ = s.tx.Rollback()
	_ = s.conn.Close()
	_ = s.db.Close()
}

// MySQL and MariaDB error numbers we tell apart (server error reference).
const (
	erQueryTimeout     = 3024 // MySQL: max_execution_time exceeded
	erStatementTimeout = 1969 // MariaDB: max_statement_time exceeded
	erQueryInterrupted = 1317
	erLockWaitTimeout  = 1205
	erNoSuchTable      = 1146
	erBadField         = 1054
	erBadDB            = 1049
	erDBAccessDenied   = 1044
	erAccessDenied     = 1045
	erTableAccess      = 1142
	erColumnAccess     = 1143
	erCollationMix     = 1267
	erCollationMix3    = 1270
	erCollationMixN    = 1271
	erTruncatedValue   = 1292
	erIncorrectValue   = 1366
	erTooManyUserConns = 1203
	erConCount         = 1040
	erCheckMySQL       = 3819 // MySQL: a CHECK constraint refused the value
	erCheckMariaDB     = 4025 // MariaDB: a CHECK refused the value (json_valid on a JSON column, servernest.io#495)
)

// mysqlErr reduces a driver error to one of the kinds. The message is dropped.
func mysqlErr(err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return ErrTimeout
	}
	var me *mysql.MySQLError
	if errors.As(err, &me) {
		switch me.Number {
		case erQueryTimeout, erStatementTimeout, erQueryInterrupted:
			return ErrTimeout
		case erLockWaitTimeout:
			return ErrLocked
		case erNoSuchTable, erBadField, erBadDB:
			return ErrUnknown
		case erDBAccessDenied, erAccessDenied, erTableAccess, erColumnAccess:
			return ErrDenied
		case erCollationMix, erCollationMix3, erCollationMixN, erTruncatedValue, erIncorrectValue, erCheckMySQL, erCheckMariaDB:
			return ErrValue
		case erTooManyUserConns, erConCount:
			return ErrDown
		}
		return ErrFailed
	}
	var ne net.Error
	if errors.As(err, &ne) || errors.Is(err, driver.ErrBadConn) || errors.Is(err, mysql.ErrInvalidConn) {
		return ErrDown
	}
	return ErrFailed
}
