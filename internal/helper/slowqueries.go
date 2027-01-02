// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// Slowest queries per database (servernest.io#216). Read only: it reads the
// engine's own statistics counters and changes nothing. The query text comes
// from a source that normalises it, so customer values are already masked
// (shown as ? / $1), never raw literals.
//
//   MariaDB / MySQL: performance_schema.events_statements_summary_by_digest
//   PostgreSQL:      pg_stat_statements
//
// Neither source is guaranteed to be on. When it is off we say so (reason
// "not_enabled") instead of guessing; when the database does not answer we say
// "db_down". The database name is checked against validDBName before it ever
// reaches a statement, so it is safe to quote.

const (
	slowTopN       = 20   // most rows we ever return
	slowMaxTextLen = 2000 // most query-text characters we keep per row
)

type slowQuery struct {
	Query   string  `json:"query"`
	Calls   int64   `json:"calls"`
	TotalMs float64 `json:"total_ms"`
	MeanMs  float64 `json:"mean_ms"`
}

type slowResult struct {
	Available bool        `json:"available"`
	Source    string      `json:"source,omitempty"` // "performance_schema" | "pg_stat_statements"
	Reason    string      `json:"reason,omitempty"` // "not_enabled" | "db_down"
	Queries   []slowQuery `json:"queries"`
}

// SlowQueryActions returns the slow-query handlers.
func SlowQueryActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"db.slowqueries.status": e.slowQueriesStatus,
	}
}

func (e *AppEnv) slowQueriesStatus(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Database string `json:"database"`
		Postgres bool   `json:"postgres"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !validDBName(p.Database) {
		return nil, errors.New("unknown database")
	}
	if e.RunInput == nil {
		return &slowResult{Available: false, Reason: "db_down", Queries: []slowQuery{}}, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if p.Postgres {
		return e.slowQueriesPostgres(cctx, p.Database)
	}
	return e.slowQueriesMySQL(cctx, p.Database)
}

// slowQueriesMySQL reads the statement digest table. Timer values are in
// picoseconds, so dividing by 1e9 gives milliseconds.
func (e *AppEnv) slowQueriesMySQL(ctx context.Context, db string) (*slowResult, error) {
	res := &slowResult{Source: "performance_schema", Queries: []slowQuery{}}
	eng := e.dbEngine()
	if !e.dbInstalled() {
		res.Reason = "db_down"
		return res, nil
	}
	// Is Performance Schema, and the statement-digest consumer, actually on?
	on, err := e.mysqlRead(ctx, eng.Client, "SELECT @@performance_schema;")
	if err != nil {
		res.Reason = "db_down"
		return res, nil
	}
	if strings.TrimSpace(on) != "1" {
		res.Reason = "not_enabled"
		return res, nil
	}
	if c, err := e.mysqlRead(ctx, eng.Client,
		"SELECT ENABLED FROM performance_schema.setup_consumers WHERE NAME = 'statements_digest';"); err == nil {
		if v := strings.ToUpper(strings.TrimSpace(c)); v != "" && v != "YES" {
			res.Reason = "not_enabled"
			return res, nil
		}
	}
	// Numbers first, query text last; tabs and newlines are stripped in SQL so
	// each row splits into exactly four fields.
	stmt := "SELECT COUNT_STAR, ROUND(SUM_TIMER_WAIT/1000000000, 3), ROUND(AVG_TIMER_WAIT/1000000000, 3), " +
		"REPLACE(REPLACE(LEFT(DIGEST_TEXT, " + strconv.Itoa(slowMaxTextLen) + "), '\\t', ' '), '\\n', ' ') " +
		"FROM performance_schema.events_statements_summary_by_digest " +
		"WHERE SCHEMA_NAME = '" + db + "' AND DIGEST_TEXT IS NOT NULL " +
		"ORDER BY SUM_TIMER_WAIT DESC LIMIT " + strconv.Itoa(slowTopN) + ";"
	out, err := e.RunInput(ctx, stmt+"\n", eng.Client, "--batch", "--skip-column-names")
	if err != nil {
		res.Reason = "db_down"
		return res, nil
	}
	res.Available = true
	res.Queries = parseSlowRows(out)
	return res, nil
}

// mysqlRead runs a one-value read query and returns the trimmed output.
func (e *AppEnv) mysqlRead(ctx context.Context, client, stmt string) (string, error) {
	out, err := e.RunInput(ctx, stmt+"\n", client, "--batch", "--skip-column-names")
	if err != nil {
		return "", errors.New(lastLine(out, err))
	}
	return strings.TrimSpace(out), nil
}

// slowQueriesPostgres reads pg_stat_statements. total_exec_time and
// mean_exec_time are already in milliseconds.
func (e *AppEnv) slowQueriesPostgres(ctx context.Context, db string) (*slowResult, error) {
	res := &slowResult{Source: "pg_stat_statements", Queries: []slowQuery{}}
	if e.pgVersion() == "" {
		res.Reason = "db_down"
		return res, nil
	}
	if _, err := e.pgRead(ctx, "postgres", "SELECT 1;"); err != nil {
		res.Reason = "db_down"
		return res, nil
	}
	// The session's search_path is only pg_catalog (servernest.io#276), so the view is
	// named with the schema the extension lives in.
	ext, err := e.pgRead(ctx, "postgres", pgStatStatementsSchemaQuery)
	schema := strings.TrimSpace(ext)
	if err != nil || !pgPlainIdentRe.MatchString(schema) {
		res.Reason = "not_enabled"
		return res, nil
	}
	out, err := e.pgRead(ctx, "postgres", pgSlowQuery(schema, db))
	if err != nil {
		res.Reason = "db_down"
		return res, nil
	}
	res.Available = true
	res.Queries = parseSlowRows(out)
	return res, nil
}

// pgStatStatementsSchemaQuery finds the schema of the pg_stat_statements extension in the
// postgres database: quote_ident leaves a plain lower-case name as it is.
const pgStatStatementsSchemaQuery = "SELECT pg_catalog.quote_ident(n.nspname) FROM pg_catalog.pg_extension x " +
	"JOIN pg_catalog.pg_namespace n ON n.oid = x.extnamespace WHERE x.extname = 'pg_stat_statements';"

// pgPlainIdentRe is a schema name that needs no quoting.
var pgPlainIdentRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// pgSlowQuery reads the top statements of one database. One concatenated text column,
// tab-joined, so query text (which may hold a pipe) never confuses psql's column split.
// Tabs and newlines stripped. schema passed pgPlainIdentRe and db passed validDBName.
func pgSlowQuery(schema, db string) string {
	return "SELECT s.calls || E'\\t' || pg_catalog.round(s.total_exec_time::numeric, 3)::text || E'\\t' || " +
		"pg_catalog.round(s.mean_exec_time::numeric, 3)::text || E'\\t' || " +
		"pg_catalog.replace(pg_catalog.replace(pg_catalog.left(s.query, " + strconv.Itoa(slowMaxTextLen) + "), E'\\t', ' '), E'\\n', ' ') " +
		"FROM " + schema + ".pg_stat_statements s JOIN pg_catalog.pg_database d ON d.oid = s.dbid " +
		"WHERE d.datname = '" + db + "' ORDER BY s.total_exec_time DESC LIMIT " + strconv.Itoa(slowTopN) + ";"
}

// pgRead runs a read-only query as the postgres superuser, tuples only.
func (e *AppEnv) pgRead(ctx context.Context, db, stmt string) (string, error) {
	return e.pgSQL(ctx, db, stmt)
}

// parseSlowRows turns tab-separated rows (calls, total_ms, mean_ms, query) into
// the result list. Bad rows are skipped. The query text is already normalised
// by the source, so it holds no raw literals.
func parseSlowRows(out string) []slowQuery {
	rows := []slowQuery{}
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimRight(l, "\r")
		if strings.TrimSpace(l) == "" {
			continue
		}
		f := strings.SplitN(l, "\t", 4)
		if len(f) != 4 {
			continue
		}
		calls, err1 := strconv.ParseInt(strings.TrimSpace(f[0]), 10, 64)
		total, err2 := strconv.ParseFloat(strings.TrimSpace(f[1]), 64)
		mean, err3 := strconv.ParseFloat(strings.TrimSpace(f[2]), 64)
		query := strings.TrimSpace(f[3])
		if err1 != nil || err2 != nil || err3 != nil || query == "" || calls < 0 || total < 0 || mean < 0 {
			continue
		}
		if len(query) > slowMaxTextLen {
			query = query[:slowMaxTextLen]
		}
		rows = append(rows, slowQuery{Query: query, Calls: calls, TotalMs: total, MeanMs: mean})
		if len(rows) >= slowTopN {
			break
		}
	}
	return rows
}
