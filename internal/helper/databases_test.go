// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

type sqlLog struct {
	stmts []string
	fail  string
}

func withSQL(f *fakeSys, env *AppEnv, mariadb bool) *sqlLog {
	l := &sqlLog{}
	if mariadb {
		_ = os.WriteFile(filepath.Join(f.root, "/usr/sbin/mariadbd"), nil, 0o755)
	}
	env.RunInput = func(_ context.Context, stdin, name string, args ...string) (string, error) {
		f.calls = append(f.calls, name+" "+strings.Join(args, " ")) // argv only: never the SQL
		l.stmts = append(l.stmts, strings.TrimSpace(stdin))
		if l.fail != "" && strings.HasPrefix(stdin, l.fail) {
			return "ERROR 1396 (HY000) at line 1: Operation failed", errors.New("exit 1")
		}
		return "", nil
	}
	return l
}

func newApp(t *testing.T, env *AppEnv, name string) {
	t.Helper()
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"`+name+`","domain":"`+name+`.example.com","runtime":"php"}`)); err != nil {
		t.Fatal(err)
	}
}

func dbOp(t *testing.T, payload map[string]any) *ops.Operation {
	b, _ := json.Marshal(payload)
	return &ops.Operation{ID: "op_db", Payload: b}
}

func TestCreateDatabase(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	l := withSQL(f, env, false)
	newApp(t, env, "shop")
	pub, priv, _ := box.GenerateKey(rand.Reader)
	h := DatabaseActions(env)

	out, err := h["db.create"](context.Background(), dbOp(t, map[string]any{"app": "shop", "name": "shop_db",
		"reveal_key": base64.StdEncoding.EncodeToString(pub[:])}))
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)

	// MariaDB was installed, locked to localhost.
	if !strings.Contains(strings.Join(f.calls, "|"), "apt-get install -y --no-install-recommends mariadb-server") {
		t.Error("mariadb not installed")
	}
	if !strings.Contains(f.read(t, mariadbConf), "bind-address = 127.0.0.1") {
		t.Error("not bound to localhost")
	}

	// The grant is limited to exactly this database (underscore escaped).
	all := strings.Join(l.stmts, "\n")
	if !strings.Contains(all, "GRANT ALL PRIVILEGES ON `shop\\_db`.* TO 'shop_db'@'localhost';") {
		t.Errorf("grant: %s", all)
	}

	// The password: only sealed in the result, readable with the private key, and the same as on disk.
	sealed, _ := base64.StdEncoding.DecodeString(m["sealed_password"].(string))
	pw, ok := box.OpenAnonymous(nil, sealed, pub, priv)
	if !ok || len(pw) != 32 {
		t.Fatal("sealed password did not open")
	}
	b, _ := json.Marshal(m)
	if strings.Contains(string(b), string(pw)) {
		t.Fatal("plain password in the result")
	}
	for _, c := range f.calls {
		if strings.Contains(c, string(pw)) {
			t.Fatal("password in a command line")
		}
	}
	cred := f.read(t, "/srv/apps/shop/.servernest/database-shop_db.env")
	if !strings.Contains(cred, "DB_PASSWORD="+string(pw)+"\n") {
		t.Fatal("credentials file wrong")
	}
	if fi, _ := os.Stat(filepath.Join(f.root, "/srv/apps/shop/.servernest/database-shop_db.env")); fi.Mode().Perm() != 0o600 {
		t.Errorf("credentials mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Join(f.root, "/srv/apps/shop/.servernest")); fi.Mode().Perm() != 0o700 {
		t.Errorf("credentials dir mode %v", fi.Mode().Perm())
	}

	// Rotation: new password in the file and in the sealed result, via ALTER USER on stdin.
	pub2, priv2, _ := box.GenerateKey(rand.Reader)
	rot, err := h["db.password.rotate"](context.Background(), dbOp(t, map[string]any{"name": "shop_db",
		"reveal_key": base64.StdEncoding.EncodeToString(pub2[:])}))
	if err != nil {
		t.Fatal(err)
	}
	sealed2, _ := base64.StdEncoding.DecodeString(rot.(map[string]any)["sealed_password"].(string))
	pw2, ok := box.OpenAnonymous(nil, sealed2, pub2, priv2)
	if !ok || string(pw2) == string(pw) {
		t.Fatal("rotation did not produce a new sealed password")
	}
	if !strings.Contains(f.read(t, "/srv/apps/shop/.servernest/database-shop_db.env"), "DB_PASSWORD="+string(pw2)+"\n") {
		t.Fatal("credentials file not updated")
	}
	if last := l.stmts[len(l.stmts)-1]; !strings.HasPrefix(last, "ALTER USER 'shop_db'@'localhost' IDENTIFIED BY '") {
		t.Fatalf("rotate SQL: %s", last)
	}
	if _, err := h["db.password.rotate"](context.Background(), dbOp(t, map[string]any{"name": "legacy_db",
		"reveal_key": base64.StdEncoding.EncodeToString(pub2[:])})); err == nil {
		t.Fatal("rotated a database we did not create")
	}

	// The app can't be removed while it has a database.
	if _, err := AppActions(env)["app.delete"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{"name":"shop"}`)}); err == nil ||
		!strings.Contains(err.Error(), "shop_db") {
		t.Fatalf("app delete with database: %v", err)
	}

	// Delete drops database and user and removes the file.
	l.stmts = nil
	if _, err := h["db.delete"](context.Background(), dbOp(t, map[string]any{"name": "shop_db"})); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(l.stmts, "\n"); !strings.Contains(got, "DROP DATABASE IF EXISTS `shop_db`;") || !strings.Contains(got, "DROP USER IF EXISTS 'shop_db'@'localhost';") {
		t.Errorf("drops: %s", got)
	}
	if f.exists("/srv/apps/shop/.servernest/database-shop_db.env") {
		t.Error("credentials left behind")
	}
	if _, err := AppActions(env)["app.delete"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{"name":"shop"}`)}); err != nil {
		t.Fatalf("app delete after db removal: %v", err)
	}
}

func TestDatabaseUserClashRollsBack(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	l := withSQL(f, env, true)
	newApp(t, env, "shop")
	l.fail = "CREATE USER"
	pub, _, _ := box.GenerateKey(rand.Reader)
	_, err := DatabaseActions(env)["db.create"](context.Background(), dbOp(t, map[string]any{"app": "shop", "name": "wpdb",
		"reveal_key": base64.StdEncoding.EncodeToString(pub[:])}))
	if err == nil {
		t.Fatal("expected failure")
	}
	all := strings.Join(l.stmts, "\n")
	if !strings.Contains(all, "DROP DATABASE IF EXISTS `wpdb`;") || strings.Contains(all, "DROP USER") {
		t.Errorf("rollback must drop our database but not someone else's user: %s", all)
	}
	if f.exists("state/databases/wpdb.json") {
		t.Error("record left behind")
	}
	if strings.Contains(strings.Join(f.calls, "|"), "apt-get") {
		t.Error("mariadb already installed")
	}
}

func TestDatabaseBadInput(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	l := withSQL(f, env, true)
	newApp(t, env, "shop")
	pub, _, _ := box.GenerateKey(rand.Reader)
	key := base64.StdEncoding.EncodeToString(pub[:])
	h := DatabaseActions(env)
	for _, p := range []map[string]any{
		{"app": "shop", "name": "mysql", "reveal_key": key},
		{"app": "shop", "name": "a`; DROP DATABASE x; --", "reveal_key": key},
		{"app": "shop", "name": "x%", "reveal_key": key},
		{"app": "shop", "name": "Shop", "reveal_key": key},
		{"app": "shop", "name": "ok_db", "reveal_key": "short"},
		{"app": "nope", "name": "ok_db", "reveal_key": key},
		{"app": "../x", "name": "ok_db", "reveal_key": key},
		{"app": "shop", "name": "ok_db", "reveal_key": key, "grant": "ALL"},
	} {
		if _, err := h["db.create"](context.Background(), dbOp(t, p)); err == nil {
			t.Errorf("accepted %v", p)
		}
	}
	if len(l.stmts) != 0 {
		t.Fatalf("no SQL may run: %v", l.stmts)
	}
	// Databases ServerNest didn't create are never dropped.
	out, err := h["db.delete"](context.Background(), dbOp(t, map[string]any{"name": "legacy_db"}))
	if err != nil || out.(map[string]any)["removed"] != false || len(l.stmts) != 0 {
		t.Fatalf("legacy: %v %v %v", out, err, l.stmts)
	}
}
