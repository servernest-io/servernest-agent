// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

// Extra users on a database. Only users listed in the database's root-owned
// record can be changed, so these actions can never touch root, another
// database's user, or anything ServerNest did not create. Passwords are made on
// the server and leave it only sealed, like the main user's.

// dbAccess maps each level to fixed privileges. None can grant access to others.
var dbAccess = map[string]string{
	"full":      "ALL PRIVILEGES",
	"readwrite": "SELECT, INSERT, UPDATE, DELETE",
	"readonly":  "SELECT",
}

func grantStmt(db, user, access string) string {
	return "GRANT " + dbAccess[access] + " ON `" + grantName(db) + "`.* TO '" + user + "'@'localhost';"
}

func revokeStmt(db, user string) string {
	return "REVOKE ALL PRIVILEGES ON `" + grantName(db) + "`.* FROM '" + user + "'@'localhost';"
}

func (e *AppEnv) readDB(name string) (dbRecord, error) {
	var rec dbRecord
	if !validDBName(name) {
		return rec, errors.New("unknown database")
	}
	b, err := os.ReadFile(e.dbRecordPath(name))
	if err != nil {
		return rec, errors.New("ServerNest did not create a database with this name on this server")
	}
	if json.Unmarshal(b, &rec) != nil || rec.Name != name || !validDBName(rec.owner()) {
		return rec, errors.New("the database record on the server is damaged")
	}
	return rec, nil
}

func (e *AppEnv) saveDB(rec dbRecord) error {
	b, _ := json.Marshal(rec)
	if err := os.MkdirAll(filepath.Dir(e.dbRecordPath(rec.Name)), 0o700); err != nil {
		return err
	}
	return writeAtomic(e.dbRecordPath(rec.Name), string(b), 0o600)
}

// userNameTaken is true for a name ServerNest already uses for a database or one of its
// users: a database's name, its main user (which can have its own name, servernest.io#329)
// or an extra user.
func (e *AppEnv) userNameTaken(user string) bool {
	// The data browser's read-only and per-change write logins (servernest.io#265).
	if strings.HasPrefix(user, dataLoginPrefix) || strings.HasPrefix(user, editLoginPrefix) {
		return true
	}
	if _, err := os.Stat(e.dbRecordPath(user)); err == nil {
		return true
	}
	files, _ := filepath.Glob(filepath.Join(e.StateDir, "databases", "*.json"))
	for _, f := range files {
		var r dbRecord
		b, err := os.ReadFile(f) // #nosec G304 -- root-owned records in the helper's own state folder
		if err != nil || json.Unmarshal(b, &r) != nil {
			continue
		}
		if _, extra := r.Users[user]; extra || r.owner() == user {
			return true
		}
	}
	return false
}

func sealPassword(password string, key *[32]byte) (string, error) {
	sealed, err := box.SealAnonymous(nil, []byte(password), key, rand.Reader)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func (e *AppEnv) dbUserCreate(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Database  string `json:"database"`
		User      string `json:"user"`
		Access    string `json:"access"`
		RevealKey string `json:"reveal_key"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !validDBName(p.User) {
		return nil, errors.New("user names use 3-32 lowercase letters, digits and underscores, starting with a letter")
	}
	if _, ok := dbAccess[p.Access]; !ok {
		return nil, errors.New("unknown access level")
	}
	key, err := parseRevealKey(p.RevealKey)
	if err != nil {
		return nil, err
	}
	rec, err := e.readDB(p.Database)
	if err != nil {
		return nil, err
	}
	if _, ok := rec.Users[p.User]; ok || e.userNameTaken(p.User) {
		return nil, errors.New("this user name is already in use on this server")
	}
	password, err := newPassword()
	if err != nil {
		return nil, err
	}
	var undo func(cause error) (any, error)
	if rec.postgres() {
		if err := e.pgUserCreate(ctx, rec, p.User, p.Access, password); err != nil {
			return nil, err
		}
		undo = func(cause error) (any, error) {
			_ = e.pgUserDrop(context.WithoutCancel(ctx), rec, p.User)
			return nil, cause
		}
	} else {
		// Plain CREATE USER fails if the user exists, so an existing user is never taken over.
		if err := e.sql(ctx, "CREATE USER '"+p.User+"'@'localhost' IDENTIFIED BY '"+password+"';"); err != nil {
			return nil, fmt.Errorf("could not create the user (the name may already be in use): %v", err)
		}
		undo = func(cause error) (any, error) {
			_ = e.sql(ctx, "DROP USER IF EXISTS '"+p.User+"'@'localhost';")
			return nil, cause
		}
		if err := e.sql(ctx, grantStmt(rec.Name, p.User, p.Access)); err != nil {
			return undo(fmt.Errorf("could not give access: %v", err))
		}
	}
	sealed, err := sealPassword(password, key)
	if err != nil {
		return undo(err)
	}
	if rec.Users == nil {
		rec.Users = map[string]string{}
	}
	rec.Users[p.User] = p.Access
	if err := e.saveDB(rec); err != nil {
		return undo(err)
	}
	return map[string]any{"database": rec.Name, "user": p.User, "access": p.Access, "sealed_password": sealed}, nil
}

// extraUser loads the database and checks the user is one of its extra users.
func (e *AppEnv) extraUser(db, user string) (dbRecord, error) {
	rec, err := e.readDB(db)
	if err != nil {
		return rec, err
	}
	if !validDBName(user) {
		return rec, errors.New("unknown user")
	}
	if _, ok := rec.Users[user]; !ok {
		return rec, errors.New("this database has no such extra user")
	}
	return rec, nil
}

func (e *AppEnv) dbUserAccess(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Database string `json:"database"`
		User     string `json:"user"`
		Access   string `json:"access"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if _, ok := dbAccess[p.Access]; !ok {
		return nil, errors.New("unknown access level")
	}
	rec, err := e.extraUser(p.Database, p.User)
	if err != nil {
		return nil, err
	}
	old := rec.Users[p.User]
	if old == p.Access {
		return map[string]any{"database": rec.Name, "user": p.User, "access": p.Access, "changed": false}, nil
	}
	if rec.postgres() {
		if err := e.pgUserAccess(ctx, rec, p.User, p.Access); err != nil {
			return nil, err
		}
		rec.Users[p.User] = p.Access
		if err := e.saveDB(rec); err != nil {
			_ = e.pgUserAccess(context.WithoutCancel(ctx), rec, p.User, old)
			return nil, err
		}
		return map[string]any{"database": rec.Name, "user": p.User, "access": p.Access, "changed": true}, nil
	}
	if err := e.sql(ctx, revokeStmt(rec.Name, p.User)); err != nil {
		return nil, fmt.Errorf("could not change access: %v", err)
	}
	if err := e.sql(ctx, grantStmt(rec.Name, p.User, p.Access)); err != nil {
		_ = e.sql(ctx, grantStmt(rec.Name, p.User, old))
		return nil, fmt.Errorf("could not change access, so the old access was put back: %v", err)
	}
	rec.Users[p.User] = p.Access
	if err := e.saveDB(rec); err != nil {
		_ = e.sql(ctx, revokeStmt(rec.Name, p.User))
		_ = e.sql(ctx, grantStmt(rec.Name, p.User, old))
		return nil, err
	}
	return map[string]any{"database": rec.Name, "user": p.User, "access": p.Access, "changed": true}, nil
}

func (e *AppEnv) dbUserPassword(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Database  string `json:"database"`
		User      string `json:"user"`
		RevealKey string `json:"reveal_key"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	key, err := parseRevealKey(p.RevealKey)
	if err != nil {
		return nil, err
	}
	rec, err := e.extraUser(p.Database, p.User)
	if err != nil {
		return nil, err
	}
	password, err := newPassword()
	if err != nil {
		return nil, err
	}
	// Seal first: never change a password that could then not be shown.
	sealed, err := sealPassword(password, key)
	if err != nil {
		return nil, err
	}
	if rec.postgres() {
		if err := e.pgSetPassword(ctx, p.User, password); err != nil {
			return nil, fmt.Errorf("could not change the password: %v", err)
		}
	} else if err := e.sql(ctx, "ALTER USER '"+p.User+"'@'localhost' IDENTIFIED BY '"+password+"';"); err != nil {
		return nil, fmt.Errorf("could not change the password: %v", err)
	}
	return map[string]any{"database": rec.Name, "user": p.User, "sealed_password": sealed}, nil
}

func (e *AppEnv) dbUserDelete(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Database string `json:"database"`
		User     string `json:"user"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !validDBName(p.User) {
		return nil, errors.New("unknown user")
	}
	rec, err := e.readDB(p.Database)
	if err != nil {
		return nil, err
	}
	if _, ok := rec.Users[p.User]; !ok {
		return map[string]any{"database": rec.Name, "user": p.User, "removed": false}, nil // not ours: touch nothing
	}
	if rec.postgres() {
		if err := e.pgUserDrop(ctx, rec, p.User); err != nil {
			return nil, err
		}
	} else if err := e.sql(ctx, "DROP USER IF EXISTS '"+p.User+"'@'localhost';"); err != nil {
		return nil, fmt.Errorf("could not remove the user: %v", err)
	}
	delete(rec.Users, p.User)
	if err := e.saveDB(rec); err != nil {
		return nil, err
	}
	return map[string]any{"database": rec.Name, "user": p.User, "removed": true}, nil
}
