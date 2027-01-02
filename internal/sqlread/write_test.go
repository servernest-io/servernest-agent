// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package sqlread

import (
	"context"
	"database/sql/driver"
	"errors"
	"slices"
	"testing"

	"github.com/go-sql-driver/mysql"
)

func strp(s string) *string { return &s }

// TestMySQLWriteSessionOrder is the guard for the write session: the limits and strict mode
// are set first, then a read-write transaction starts, the statements run inside it with their
// values bound (nil as NULL), and only Commit keeps the change.
func TestMySQLWriteSessionOrder(t *testing.T) {
	log := &fakeLog{cols: []string{"a"}, rows: [][]driver.Value{{[]byte("paid")}}, affected: 1}
	s, err := openSQLWrite(context.Background(), fakeConnector{log}, mysqlWriteSetup(true))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.Query(context.Background(), "SELECT a FROM t WHERE id = ? FOR UPDATE", strp("41"))
	if err != nil || len(rows) != 1 || *rows[0][0] != "paid" {
		t.Fatalf("rows %v, %v", rows, err)
	}
	n, err := s.Exec(context.Background(), "UPDATE t SET a = ?, b = ? WHERE id = ?", strp("x'; DROP TABLE t; --"), nil, strp("41"))
	if err != nil || n != 1 {
		t.Fatalf("exec %d, %v", n, err)
	}
	if err := s.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.Close()
	want := []string{"exec: SET SESSION max_execution_time = 5000", "exec: SET SESSION lock_wait_timeout = 2",
		"exec: SET SESSION innodb_lock_wait_timeout = 2", "exec: " + mysqlStrict, "begin ro=false",
		"query: SELECT a FROM t WHERE id = ? FOR UPDATE", "exec: UPDATE t SET a = ?, b = ? WHERE id = ?", "commit"}
	if !slices.Equal(log.calls, want) {
		t.Fatalf("calls %q, want %q", log.calls, want)
	}
	args := log.execArgs[len(log.execArgs)-1]
	if len(args) != 3 || args[0].Value != "x'; DROP TABLE t; --" || args[1].Value != nil || args[2].Value != "41" {
		t.Fatalf("exec args %+v", args)
	}
}

// TestWriteSessionRollsBackWithoutCommit: Close without Commit rolls back.
func TestWriteSessionRollsBackWithoutCommit(t *testing.T) {
	log := &fakeLog{affected: 1}
	s, err := openSQLWrite(context.Background(), fakeConnector{log}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exec(context.Background(), "UPDATE t SET a = ?", strp("x")); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if !slices.Equal(log.calls, []string{"begin ro=false", "exec: UPDATE t SET a = ?", "rollback"}) {
		t.Fatalf("calls %q", log.calls)
	}
}

// TestWriteErrorsMapped: a lock wait or a bad value comes back as its kind, not engine text.
func TestWriteErrorsMapped(t *testing.T) {
	log := &fakeLog{failOn: "exec: UPDATE", failErr: &mysql.MySQLError{Number: 1205}}
	s, err := openSQLWrite(context.Background(), fakeConnector{log}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.Exec(context.Background(), "UPDATE t SET a = ?", strp("x")); !errors.Is(err, ErrLocked) {
		t.Fatalf("err %v", err)
	}
}

// TestMySQLWriteConfig: found rows, plus everything the read configuration locks.
func TestMySQLWriteConfig(t *testing.T) {
	c := mysqlWriteConfig(Target{User: "sn_wr_x", Password: "p", Database: "shop", Socket: "/run/mysqld/mysqld.sock"})
	if !c.ClientFoundRows || c.InterpolateParams || c.MultiStatements || c.AllowAllFiles || c.Net != "unix" {
		t.Fatalf("config %+v", c)
	}
}

// TestPgWriteParams: the search_path stays pinned and the timeouts set; only the read-only
// default is gone.
func TestPgWriteParams(t *testing.T) {
	p := pgWriteParams()
	if p["search_path"] != PgSearchPath || p["statement_timeout"] != "5000" || p["lock_timeout"] != "2000" || p["idle_in_transaction_session_timeout"] == "" {
		t.Fatalf("params %v", p)
	}
	if _, ro := p["default_transaction_read_only"]; ro {
		t.Fatal("write session is read-only by default")
	}
	// The read session keeps its read-only default (the map is not shared).
	if pgRuntimeParams()["default_transaction_read_only"] != "on" {
		t.Fatal("read params changed")
	}
}

// TestWriteLoginsOnlyForWrites: OpenWrite refuses every login but sn_wr_ ones, and Open
// refuses sn_wr_ ones. Fails if either prefix check is removed.
func TestWriteLoginsOnlyForWrites(t *testing.T) {
	base := Target{Password: "p", Database: "shop", Socket: "/run/mysqld/mysqld.sock"}
	for _, u := range []string{"root", "postgres", "shop", "sn_ro_abc", "sn_wrx", "SN_WR_abc", ""} {
		tg := base
		tg.User = u
		if _, err := OpenWrite(context.Background(), tg); !errors.Is(err, ErrTarget) {
			t.Fatalf("OpenWrite as %q: %v", u, err)
		}
	}
	tg := base
	tg.User = "sn_wr_abc"
	if _, err := Open(context.Background(), tg); !errors.Is(err, ErrTarget) {
		t.Fatalf("Open as a write login: %v", err)
	}
	if err := tg.checkWith(WriteLoginPrefix); err != nil {
		t.Fatalf("write login refused: %v", err)
	}
}
