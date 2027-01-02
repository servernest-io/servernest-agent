// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Extra logins on a PostgreSQL database. Like the main login, each one can only
// connect to its own database (CONNECT is revoked from everyone else), and its
// password reaches PostgreSQL already hashed. Rights are fixed lists per access
// level; none of them lets a login give rights to others or act as the app's
// main login.
//
// User and database names passed validDBName, so quoting them is safe. Schema
// names come from PostgreSQL's own catalog and are quoted with format('%I').
// These statements run as the superuser inside the app's database, so functions
// and catalogs name pg_catalog (servernest.io#276).

type pgLevel struct{ db, schema, tables, seqs string }

var pgAccess = map[string]pgLevel{
	"full":      {"CONNECT, TEMPORARY", "USAGE, CREATE", "ALL", "ALL"},
	"readwrite": {"CONNECT", "USAGE", "SELECT, INSERT, UPDATE, DELETE", "USAGE, SELECT, UPDATE"},
	"readonly":  {"CONNECT", "USAGE", "SELECT", "SELECT"},
}

// pgGrantSQL gives a login one access level on the database: on what is there now, and on
// what the app's main login (owner) creates later.
func pgGrantSQL(db, owner, user, access string) string {
	a := pgAccess[access]
	u, dbq := `"`+user+`"`, `"`+db+`"`
	owner = `"` + owner + `"`
	var b strings.Builder
	b.WriteString("GRANT " + a.db + " ON DATABASE " + dbq + " TO " + u + ";\n")
	b.WriteString("DO $sn$ DECLARE s name; BEGIN\n" +
		"FOR s IN SELECT nspname FROM pg_catalog.pg_namespace WHERE nspname <> 'information_schema' AND nspname NOT LIKE 'pg\\_%' LOOP\n" +
		"EXECUTE pg_catalog.format('GRANT " + a.schema + " ON SCHEMA %I TO " + u + "', s);\n" +
		"EXECUTE pg_catalog.format('GRANT " + a.tables + " ON ALL TABLES IN SCHEMA %I TO " + u + "', s);\n" +
		"EXECUTE pg_catalog.format('GRANT " + a.seqs + " ON ALL SEQUENCES IN SCHEMA %I TO " + u + "', s);\n" +
		"END LOOP; END $sn$;\n")
	b.WriteString("ALTER DEFAULT PRIVILEGES FOR ROLE " + owner + " GRANT " + a.schema + " ON SCHEMAS TO " + u + ";\n")
	b.WriteString("ALTER DEFAULT PRIVILEGES FOR ROLE " + owner + " GRANT " + a.tables + " ON TABLES TO " + u + ";\n")
	b.WriteString("ALTER DEFAULT PRIVILEGES FOR ROLE " + owner + " GRANT " + a.seqs + " ON SEQUENCES TO " + u + ";\n")
	if access == "full" {
		// What this login creates, the app's main login can use too.
		b.WriteString("ALTER DEFAULT PRIVILEGES FOR ROLE " + u + " GRANT ALL ON TABLES TO " + owner + ";\n")
		b.WriteString("ALTER DEFAULT PRIVILEGES FOR ROLE " + u + " GRANT ALL ON SEQUENCES TO " + owner + ";\n")
	}
	return b.String()
}

// pgRevokeSQL takes every right away from a login in this database. Anything it made goes to the main login (owner).
func pgRevokeSQL(owner, user string) string {
	return `REASSIGN OWNED BY "` + user + `" TO "` + owner + `";` + "\n" + `DROP OWNED BY "` + user + `";` + "\n"
}

// pgTx runs statements in the database in one transaction: all of them or none.
func (e *AppEnv) pgTx(ctx context.Context, db, stmts string) error {
	_, err := e.pgSQL(ctx, db, "BEGIN;\n"+stmts+"COMMIT;")
	return err
}

func (e *AppEnv) pgUserCreate(ctx context.Context, rec dbRecord, user, access, password string) error {
	if pgReserved(user) {
		return errors.New("this name is used by PostgreSQL itself; choose another")
	}
	verifier, err := scramVerifier(password)
	if err != nil {
		return err
	}
	// Plain CREATE ROLE fails if the role exists, so an existing login is never taken over.
	if err := e.pgExec(ctx, `CREATE ROLE "`+user+`" LOGIN PASSWORD '`+verifier+`';`); err != nil {
		return fmt.Errorf("could not create the user (the name may already be in use): %v", err)
	}
	if err := e.pgTx(ctx, rec.Name, pgGrantSQL(rec.Name, rec.owner(), user, access)); err != nil {
		_ = e.pgUserDrop(context.WithoutCancel(ctx), rec, user)
		return fmt.Errorf("could not give access: %v", err)
	}
	return nil
}

// pgUserAccess changes the level in one step: if it fails, the old access stays.
func (e *AppEnv) pgUserAccess(ctx context.Context, rec dbRecord, user, access string) error {
	if err := e.pgTx(ctx, rec.Name, pgRevokeSQL(rec.owner(), user)+pgGrantSQL(rec.Name, rec.owner(), user, access)); err != nil {
		return fmt.Errorf("could not change access, so the old access stays: %v", err)
	}
	return nil
}

func (e *AppEnv) pgUserDrop(ctx context.Context, rec dbRecord, user string) error {
	if err := e.pgTx(ctx, rec.Name, pgRevokeSQL(rec.owner(), user)); err != nil {
		return fmt.Errorf("could not remove the user's access: %v", err)
	}
	if err := e.pgExec(ctx, `DROP ROLE IF EXISTS "`+user+`";`); err != nil {
		return fmt.Errorf("could not remove the user: %v", err)
	}
	return nil
}

// pgRegrantUsers gives the extra logins their access again after the database was
// replaced (a restore or a move), since the old rights went with the old tables.
func (e *AppEnv) pgRegrantUsers(ctx context.Context, rec dbRecord) error {
	var b strings.Builder
	for u, access := range rec.Users {
		if validDBName(u) && pgAccess[access] != (pgLevel{}) {
			b.WriteString(pgGrantSQL(rec.Name, rec.owner(), u, access))
		}
	}
	if b.Len() == 0 {
		return nil
	}
	if err := e.pgTx(ctx, rec.Name, b.String()); err != nil {
		return fmt.Errorf("the database is back, but its extra users could not get their access again: %v", err)
	}
	return nil
}
