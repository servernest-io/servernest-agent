// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

func dbUsersEnv(t *testing.T) (*sqlLog, *AppEnv, string) {
	t.Helper()
	f, env := newFakeSys(t, true, true)
	l := withSQL(f, env, true)
	newApp(t, env, "shop")
	pub, _, _ := box.GenerateKey(rand.Reader)
	k := base64.StdEncoding.EncodeToString(pub[:])
	if _, err := DatabaseActions(env)["db.create"](context.Background(), dbOp(t, map[string]any{"app": "shop", "name": "shopdb", "reveal_key": k})); err != nil {
		t.Fatal(err)
	}
	l.stmts = nil
	return l, env, k
}

func TestDBUserLifecycle(t *testing.T) {
	l, env, k := dbUsersEnv(t)
	h := DatabaseActions(env)
	ctx := context.Background()
	out, err := h["db.user.create"](ctx, dbOp(t, map[string]any{"database": "shopdb", "user": "reporter", "access": "readonly", "reveal_key": k}))
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if m["sealed_password"] == "" || m["password"] != nil {
		t.Fatalf("password must leave only sealed: %v", m)
	}
	if !strings.Contains(strings.Join(l.stmts, "\n"), "GRANT SELECT ON `shopdb`.* TO 'reporter'@'localhost';") {
		t.Fatalf("stmts: %v", l.stmts)
	}
	if strings.Contains(strings.Join(l.stmts, "\n"), "GRANT OPTION") {
		t.Fatal("no user may grant access to others")
	}
	l.stmts = nil
	if _, err := h["db.user.access"](ctx, dbOp(t, map[string]any{"database": "shopdb", "user": "reporter", "access": "readwrite"})); err != nil {
		t.Fatal(err)
	}
	if len(l.stmts) != 2 || !strings.HasPrefix(l.stmts[0], "REVOKE") || !strings.Contains(l.stmts[1], "SELECT, INSERT, UPDATE, DELETE") {
		t.Fatalf("stmts: %v", l.stmts)
	}
	if _, err := h["db.user.password"](ctx, dbOp(t, map[string]any{"database": "shopdb", "user": "reporter", "reveal_key": k})); err != nil {
		t.Fatal(err)
	}
	if _, err := h["db.user.delete"](ctx, dbOp(t, map[string]any{"database": "shopdb", "user": "reporter"})); err != nil {
		t.Fatal(err)
	}
	rec, _ := env.readDB("shopdb")
	if len(rec.Users) != 0 {
		t.Fatalf("record: %v", rec.Users)
	}
}

func TestOnlyExtraUsersCanBeChanged(t *testing.T) {
	l, env, k := dbUsersEnv(t)
	h := DatabaseActions(env)
	ctx := context.Background()
	for _, u := range []string{"root", "shopdb", "someone", "a'b"} {
		if _, err := h["db.user.password"](ctx, dbOp(t, map[string]any{"database": "shopdb", "user": u, "reveal_key": k})); err == nil {
			t.Errorf("changed password of %q", u)
		}
		if _, err := h["db.user.access"](ctx, dbOp(t, map[string]any{"database": "shopdb", "user": u, "access": "full"})); err == nil {
			t.Errorf("changed access of %q", u)
		}
		if out, err := h["db.user.delete"](ctx, dbOp(t, map[string]any{"database": "shopdb", "user": u})); err == nil && out.(map[string]any)["removed"] != false {
			t.Errorf("removed %q", u)
		}
	}
	if len(l.stmts) != 0 {
		t.Fatalf("ran SQL: %v", l.stmts)
	}
}

func TestDBUserCreateRefusals(t *testing.T) {
	l, env, k := dbUsersEnv(t)
	h := DatabaseActions(env)["db.user.create"]
	ctx := context.Background()
	for _, c := range []map[string]any{
		{"database": "shopdb", "user": "root", "access": "full", "reveal_key": k},
		{"database": "shopdb", "user": "shopdb", "access": "full", "reveal_key": k},
		{"database": "shopdb", "user": "x'; DROP", "access": "full", "reveal_key": k},
		{"database": "shopdb", "user": "okname", "access": "super", "reveal_key": k},
		{"database": "nodb", "user": "okname", "access": "full", "reveal_key": k},
		{"database": "shopdb", "user": "okname", "access": "full", "reveal_key": k, "extra": 1},
	} {
		if _, err := h(ctx, dbOp(t, c)); err == nil {
			t.Errorf("accepted %v", c)
		}
	}
	if len(l.stmts) != 0 {
		t.Fatalf("ran SQL: %v", l.stmts)
	}
}

func TestDBUserGrantFailureRemovesUser(t *testing.T) {
	l, env, k := dbUsersEnv(t)
	l.fail = "GRANT"
	if _, err := DatabaseActions(env)["db.user.create"](context.Background(), dbOp(t, map[string]any{"database": "shopdb", "user": "reporter", "access": "full", "reveal_key": k})); err == nil {
		t.Fatal("must fail")
	}
	if !strings.Contains(strings.Join(l.stmts, "\n"), "DROP USER IF EXISTS 'reporter'") {
		t.Fatalf("user left behind: %v", l.stmts)
	}
	if rec, _ := env.readDB("shopdb"); len(rec.Users) != 0 {
		t.Fatal("recorded a failed user")
	}
}

func TestDeletingDatabaseRemovesExtraUsers(t *testing.T) {
	l, env, k := dbUsersEnv(t)
	h := DatabaseActions(env)
	ctx := context.Background()
	if _, err := h["db.user.create"](ctx, dbOp(t, map[string]any{"database": "shopdb", "user": "reporter", "access": "full", "reveal_key": k})); err != nil {
		t.Fatal(err)
	}
	if _, err := h["db.delete"](ctx, dbOp(t, map[string]any{"name": "shopdb"})); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(l.stmts, "\n"), "DROP USER IF EXISTS 'reporter'") {
		t.Fatalf("extra user left behind: %v", l.stmts)
	}
}
