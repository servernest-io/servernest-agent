// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

// The new-app wizard can give the main user its own name (servernest.io#329).

func TestCreateDatabaseWithOwnUser(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	l := withSQL(f, env, true)
	newApp(t, env, "shop")
	pub, _, _ := box.GenerateKey(rand.Reader)
	key := base64.StdEncoding.EncodeToString(pub[:])
	h := DatabaseActions(env)

	out, err := h["db.create"](context.Background(), dbOp(t, map[string]any{"app": "shop", "name": "shop_db", "user": "shop_app", "reveal_key": key}))
	if err != nil {
		t.Fatal(err)
	}
	if u := out.(map[string]any)["user"]; u != "shop_app" {
		t.Fatalf("result user %v", u)
	}
	all := strings.Join(l.stmts, "\n")
	for _, want := range []string{"CREATE USER 'shop_app'@'localhost' IDENTIFIED BY '", "GRANT ALL PRIVILEGES ON `shop\\_db`.* TO 'shop_app'@'localhost';"} {
		if !strings.Contains(all, want) {
			t.Fatalf("no %q in %s", want, all)
		}
	}
	if strings.Contains(all, "'shop_db'@") {
		t.Fatalf("a user named like the database was made: %s", all)
	}
	cred := f.read(t, "/srv/apps/shop/.servernest/database-shop_db.env")
	if !strings.Contains(cred, "DB_DATABASE=shop_db\nDB_USERNAME=shop_app\n") {
		t.Fatalf("credentials file: %s", cred)
	}
	var rec dbRecord
	_ = json.Unmarshal([]byte(f.read(t, filepath.Join("state", "databases", "shop_db.json"))), &rec)
	if rec.User != "shop_app" || rec.owner() != "shop_app" {
		t.Fatalf("record %+v", rec)
	}

	// The name is now taken: not for another database's user, and not for an extra user.
	if _, err := h["db.create"](context.Background(), dbOp(t, map[string]any{"app": "shop", "name": "other_db", "user": "shop_app", "reveal_key": key})); err == nil {
		t.Fatal("the same user name was given twice")
	}
	if _, err := h["db.user.create"](context.Background(), dbOp(t, map[string]any{"database": "shop_db", "user": "shop_app", "access": "readonly", "reveal_key": key})); err == nil {
		t.Fatal("an extra user took the main user's name")
	}

	// Rotation and removal work on the chosen user.
	l.stmts = nil
	if _, err := h["db.password.rotate"](context.Background(), dbOp(t, map[string]any{"name": "shop_db", "reveal_key": key})); err != nil {
		t.Fatal(err)
	}
	if last := l.stmts[len(l.stmts)-1]; !strings.HasPrefix(last, "ALTER USER 'shop_app'@'localhost' IDENTIFIED BY '") {
		t.Fatalf("rotate SQL: %s", last)
	}
	if !strings.Contains(f.read(t, "/srv/apps/shop/.servernest/database-shop_db.env"), "DB_USERNAME=shop_app\n") {
		t.Fatal("rotation lost the user name")
	}
	l.stmts = nil
	if _, err := h["db.delete"](context.Background(), dbOp(t, map[string]any{"name": "shop_db"})); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(l.stmts, "\n"); !strings.Contains(got, "DROP USER IF EXISTS 'shop_app'@'localhost';") || strings.Contains(got, "'shop_db'@") {
		t.Fatalf("drops: %s", got)
	}
}

func TestCreateDatabaseSameUserKeepsOldRecord(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	withSQL(f, env, true)
	newApp(t, env, "shop")
	pub, _, _ := box.GenerateKey(rand.Reader)
	if _, err := DatabaseActions(env)["db.create"](context.Background(), dbOp(t, map[string]any{"app": "shop", "name": "shop_db", "user": "shop_db",
		"reveal_key": base64.StdEncoding.EncodeToString(pub[:])})); err != nil {
		t.Fatal(err)
	}
	// Older agents read this record too: no user field when it is the database's own name.
	if rec := f.read(t, filepath.Join("state", "databases", "shop_db.json")); strings.Contains(rec, `"user"`) {
		t.Fatalf("record: %s", rec)
	}
}

func TestCreateDatabaseRefusesBadUser(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	l := withSQL(f, env, true)
	newApp(t, env, "shop")
	pub, _, _ := box.GenerateKey(rand.Reader)
	key := base64.StdEncoding.EncodeToString(pub[:])
	for _, u := range []any{"root", "mysql", "Shop", "ab", "a'@'%", "x`; DROP USER root; --", "shop-app", strings.Repeat("a", 33), 7} {
		if _, err := DatabaseActions(env)["db.create"](context.Background(), dbOp(t, map[string]any{"app": "shop", "name": "shop_db", "user": u, "reveal_key": key})); err == nil {
			t.Errorf("user %v accepted", u)
		}
	}
	if len(l.stmts) != 0 {
		t.Fatalf("no SQL may run: %v", l.stmts)
	}
}

func TestCreatePostgresDatabaseWithOwnUser(t *testing.T) {
	f, env, l := pgSys(t)
	if _, err := createDB(t, env, map[string]any{"postgresql_version": "18", "user": "shop_app"}); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(l.stmts, "\n")
	for _, want := range []string{`CREATE ROLE "shop_app" LOGIN PASSWORD '`, `CREATE DATABASE "shop_db" OWNER "shop_app"`} {
		if !strings.Contains(all, want) {
			t.Fatalf("no %q in %s", want, all)
		}
	}
	if !strings.Contains(f.read(t, "/srv/apps/shop/.servernest/database-shop_db.env"), "DB_USERNAME=shop_app\n") {
		t.Fatal("credentials file has the wrong user")
	}
	// An extra login hands what it made to the chosen main login.
	if got := pgGrantSQL("shop_db", "shop_app", "shop_ro", "full"); !strings.Contains(got, `FOR ROLE "shop_app" GRANT`) || !strings.Contains(got, `ON DATABASE "shop_db" TO "shop_ro"`) {
		t.Fatalf("grant: %s", got)
	}
	l.stmts = nil
	if _, err := DatabaseActions(env)["db.delete"](context.Background(), dbOp(t, map[string]any{"name": "shop_db"})); err != nil {
		t.Fatal(err)
	}
	if all := strings.Join(l.stmts, "\n"); !strings.Contains(all, `DROP ROLE IF EXISTS "shop_app";`) {
		t.Fatalf("delete SQL: %s", all)
	}
	// Names PostgreSQL keeps for itself can't be the user either.
	if _, err := createDB(t, env, map[string]any{"postgresql_version": "18", "name": "shop_two", "user": "pg_shop"}); err == nil {
		t.Fatal("a pg_ user was allowed")
	}
}
