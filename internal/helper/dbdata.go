// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"servernest.io/agent/internal/ops"
	"servernest.io/agent/internal/sqlread"
)

// The database data browser, step A: read only (servernest.io#265 part 2).
//
// People pick a table, a column and a value from lists; no SQL from the payload ever runs.
// Every name is checked against the database's real catalog, read with the same read-only
// login, and must match exactly; only then is it quoted into a statement. Values are bound
// parameters in the driver protocol (internal/sqlread). Reads log in as the database's own
// read-only login (sn_ro_...), with SELECT on that one database only, inside a read-only
// transaction, with a 5 second statement timeout and a 2 second lock wait. So a view or
// function the app planted runs with no more rights than reading.
//
// Results stay under dataMaxResultBytes (the agent channel carries 64 KiB): 100 columns,
// cells cut at 500 characters, binary shown as its size, rows dropped from the end if needed.

const (
	dataCellChars      = 500
	dataMaxCols        = 100
	dataMaxTables      = 500
	dataMaxRowOffset   = 10000 // paging stops at row 10,000
	dataMaxResultBytes = 56000
	dataMaxValueBytes  = 1000
	dataMaxReveal      = 20
	dataDeadline       = 10 * time.Second
	dataLoginPrefix    = sqlread.LoginPrefix
)

var dataPageSizes = map[int]bool{25: true, 50: true, 100: true}

// The fixed messages people see. Engine text is never shown: it can echo values.
var (
	errDataTimeout = errors.New("That took longer than 5 seconds and was stopped. Try a filter, or sort by the primary key.")
	errDataLocked  = errors.New("The table is busy (another change is holding it). Try again in a moment.")
	errDataChanged = errors.New("This table changed since the list loaded. Reload the list.")
	errDataValue   = errors.New("That value doesn't fit this column. Check the filter.")
	errDataDown    = errors.New("The database isn't answering right now. Try again in a minute.")
	errDataLogin   = errors.New("ServerNest's read-only login for this database could not be set up.")
	errDataFailed  = errors.New("The database could not read this table.")
	errDataPayload = errors.New("invalid options for this action")
	errDataPaging  = errors.New("Paging stops at row 10,000. Use a filter or a sort to get further.")
)

// dataSecretRe finds column names that look like they hold a password or a token. Their
// values stay off the channel until someone presses Show (owner decision, #265).
var dataSecretRe = regexp.MustCompile(`(?i)(pass(word|wd)?|pwd|secret|token|api_?key|private_?key|credential|(^|_)(otp|totp|salt)($|_))`)

// DBDataActions returns the data browser's handlers.
func DBDataActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"db.data.tables": e.dataTables,
		"db.data.rows":   e.dataRows,
		"db.data.count":  e.dataCount,
		"db.data.update": e.dataUpdate, // step B, agent 0.51.0 (dbedit.go)
	}
}

// ---- payloads ----

type dataSort struct {
	Column string `json:"column"`
	Dir    string `json:"dir"`
}

type dataFilter struct {
	Column string `json:"column"`
	Op     string `json:"op"`
}

type dataTablesPayload struct {
	Database string `json:"database"`
	Postgres bool   `json:"postgres"`
}

// dataRowsPayload is db.data.rows. Value is the filter's value: the API sends it in the
// signed claim only, never in the stored operation.
type dataRowsPayload struct {
	Database string      `json:"database"`
	Postgres bool        `json:"postgres"`
	Schema   string      `json:"schema"`
	Table    string      `json:"table"`
	Sort     *dataSort   `json:"sort,omitempty"`
	Filter   *dataFilter `json:"filter,omitempty"`
	Value    *string     `json:"value,omitempty"`
	Page     int         `json:"page"`
	Size     int         `json:"size"`
	Reveal   []string    `json:"reveal,omitempty"`
}

type dataCountPayload struct {
	Database string      `json:"database"`
	Postgres bool        `json:"postgres"`
	Schema   string      `json:"schema"`
	Table    string      `json:"table"`
	Filter   *dataFilter `json:"filter,omitempty"`
	Value    *string     `json:"value,omitempty"`
}

var dataOps = map[string]bool{"eq": true, "contains": true, "starts": true, "gt": true, "lt": true, "empty": true}

// dataName is the shape check for a table, schema or column name: 1-64 bytes of valid
// UTF-8 without control characters. The catalog check that follows is the real one.
func dataName(s string) bool {
	if s == "" || len(s) > 64 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

// dataSystemSchema is a schema the browser never reads.
func dataSystemSchema(s string) bool {
	l := strings.ToLower(s)
	return l == "information_schema" || strings.HasPrefix(l, "pg_") || l == "mysql" || l == "sys" || l == "performance_schema"
}

// dataRecord finds the database: one ServerNest made on this server, of the engine the API
// said. External databases and databases ServerNest didn't make are refused.
func (e *AppEnv) dataRecord(name string, postgres bool) (dbRecord, error) {
	rec, err := e.readDB(name)
	if err != nil {
		return rec, errors.New("unknown database")
	}
	if rec.postgres() != postgres {
		return rec, errors.New("unknown database")
	}
	return rec, nil
}

func checkSchema(postgres bool, schema string) error {
	if !postgres {
		if schema != "" {
			return errDataPayload
		}
		return nil
	}
	if !dataName(schema) || dataSystemSchema(schema) {
		return errDataPayload
	}
	return nil
}

func checkFilter(f *dataFilter, v *string) error {
	if f == nil {
		if v != nil {
			return errDataPayload
		}
		return nil
	}
	if !dataName(f.Column) || !dataOps[f.Op] {
		return errDataPayload
	}
	if f.Op == "empty" {
		if v != nil {
			return errDataPayload
		}
		return nil
	}
	if v == nil || len(*v) > dataMaxValueBytes || !utf8.ValidString(*v) || strings.ContainsRune(*v, 0) {
		return errDataPayload
	}
	return nil
}

func parseRowsPayload(op *ops.Operation) (*dataRowsPayload, error) {
	var p dataRowsPayload
	if err := strictPayload(op, &p); err != nil {
		return nil, errDataPayload
	}
	if !validDBName(p.Database) || !dataName(p.Table) {
		return nil, errDataPayload
	}
	if err := checkSchema(p.Postgres, p.Schema); err != nil {
		return nil, err
	}
	if p.Sort != nil && (!dataName(p.Sort.Column) || (p.Sort.Dir != "asc" && p.Sort.Dir != "desc")) {
		return nil, errDataPayload
	}
	if err := checkFilter(p.Filter, p.Value); err != nil {
		return nil, err
	}
	if !dataPageSizes[p.Size] || p.Page < 0 {
		return nil, errDataPayload
	}
	if p.Page*p.Size+p.Size > dataMaxRowOffset {
		return nil, errDataPaging
	}
	if len(p.Reveal) > dataMaxReveal {
		return nil, errDataPayload
	}
	seen := map[string]bool{}
	for _, c := range p.Reveal {
		if !dataName(c) || seen[c] {
			return nil, errDataPayload
		}
		seen[c] = true
	}
	return &p, nil
}

func parseCountPayload(op *ops.Operation) (*dataCountPayload, error) {
	var p dataCountPayload
	if err := strictPayload(op, &p); err != nil {
		return nil, errDataPayload
	}
	if !validDBName(p.Database) || !dataName(p.Table) {
		return nil, errDataPayload
	}
	if err := checkSchema(p.Postgres, p.Schema); err != nil {
		return nil, err
	}
	if err := checkFilter(p.Filter, p.Value); err != nil {
		return nil, err
	}
	return &p, nil
}

// ---- results ----

type dataTable struct {
	Schema string `json:"schema"`
	Name   string `json:"name"`
	Kind   string `json:"kind"` // "table" | "view"
	Rows   int64  `json:"rows_estimate"`
	Bytes  int64  `json:"bytes"`
	HasPK  bool   `json:"has_pk"`
}

type dataTablesResult struct {
	Tables []dataTable `json:"tables"`
	More   bool        `json:"more"` // more than dataMaxTables
}

type dataColumn struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	PK       bool   `json:"pk"`
	Nullable bool   `json:"nullable"`
	Binary   bool   `json:"binary"`   // cells hold the size in bytes
	Hidden   bool   `json:"hidden"`   // looks secret and not revealed: cells are null
	Secret   bool   `json:"secret"`   // looks secret (can be revealed)
	Editable bool   `json:"editable"` // step B: the column can be changed (dbedit.go)
}

type dataRowsResult struct {
	Columns    []dataColumn `json:"columns"`
	Rows       [][]*string  `json:"rows"`
	Cut        [][2]int     `json:"cut"`         // [row, column] of cells cut at 500 characters
	More       bool         `json:"more"`        // another page follows
	End        bool         `json:"end"`         // paging limit reached
	Trimmed    bool         `json:"trimmed"`     // rows dropped from the end to fit the size cap
	ColumnsCut bool         `json:"columns_cut"` // only the first 100 columns
	Edit       *editMeta    `json:"edit"`        // step B: the row key, or why the table is read only
}

type dataCountResult struct {
	Count   *int64 `json:"count,omitempty"`
	Stopped bool   `json:"stopped,omitempty"`
}

// ---- handlers ----

func (e *AppEnv) dataTables(ctx context.Context, op *ops.Operation) (any, error) {
	var p dataTablesPayload
	if err := strictPayload(op, &p); err != nil || !validDBName(p.Database) {
		return nil, errDataPayload
	}
	rec, err := e.dataRecord(p.Database, p.Postgres)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, dataDeadline)
	defer cancel()
	// The table list is where new tables show up, so PostgreSQL grants are renewed here.
	s, err := e.dataSession(ctx, rec, true)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	q, args := dataTablesSQL(rec.postgres(), rec.Name)
	rows, err := s.Query(ctx, q, args...)
	if err != nil {
		return nil, dataErr(err)
	}
	return parseDataTables(rec.postgres(), rec.Name, rows), nil
}

func parseDataTables(postgres bool, db string, rows [][]*string) *dataTablesResult {
	res := &dataTablesResult{Tables: []dataTable{}}
	for _, r := range rows {
		if len(r) != 6 || r[0] == nil || r[1] == nil {
			continue
		}
		if len(res.Tables) >= dataMaxTables {
			res.More = true
			break
		}
		t := dataTable{Schema: *r[0], Name: *r[1], Rows: dataInt(r[3]), Bytes: dataInt(r[4]), HasPK: dataBool(r[5])}
		if !postgres {
			if t.Schema != db { // MySQL's catalog compares without case: keep this database's tables only
				continue
			}
			t.Schema = ""
		}
		if !dataName(t.Name) || (postgres && !dataName(t.Schema)) {
			continue // a name the browser can't ask for again
		}
		t.Kind = "table"
		if k := dataStr(r[2]); k == "VIEW" || k == "v" || k == "m" {
			t.Kind = "view"
		}
		res.Tables = append(res.Tables, t)
	}
	return res
}

func (e *AppEnv) dataRows(ctx context.Context, op *ops.Operation) (any, error) {
	p, err := parseRowsPayload(op)
	if err != nil {
		return nil, err
	}
	rec, err := e.dataRecord(p.Database, p.Postgres)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, dataDeadline)
	defer cancel()
	s, err := e.dataSession(ctx, rec, false)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	cols, err := dataColumns(ctx, s, rec, p.Schema, p.Table)
	if err != nil {
		return nil, err
	}
	// Step B: which key picks one row and which columns can be changed, read before the rows.
	info, err := dataEditInfo(ctx, s, rec, p.Schema, p.Table)
	if err != nil {
		return nil, err
	}
	q, args, shown, err := buildRowsSQL(rec, p, cols)
	if err != nil {
		return nil, err
	}
	annotateEdit(shown, info)
	rows, err := s.Query(ctx, q, args...)
	if err != nil {
		return nil, dataErr(err)
	}
	return shapeRows(shown, rows, p.Page, p.Size, len(cols) > dataMaxCols, info.meta()), nil
}

func (e *AppEnv) dataCount(ctx context.Context, op *ops.Operation) (any, error) {
	p, err := parseCountPayload(op)
	if err != nil {
		return nil, err
	}
	rec, err := e.dataRecord(p.Database, p.Postgres)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, dataDeadline)
	defer cancel()
	s, err := e.dataSession(ctx, rec, false)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	cols, err := dataColumns(ctx, s, rec, p.Schema, p.Table)
	if err != nil {
		return nil, err
	}
	q, args, err := buildCountSQL(rec, p, cols)
	if err != nil {
		return nil, err
	}
	rows, err := s.Query(ctx, q, args...)
	if errors.Is(err, sqlread.ErrTimeout) {
		return &dataCountResult{Stopped: true}, nil
	}
	if err != nil {
		return nil, dataErr(err)
	}
	if len(rows) != 1 || len(rows[0]) != 1 || rows[0][0] == nil {
		return nil, errDataFailed
	}
	n, err := strconv.ParseInt(*rows[0][0], 10, 64)
	if err != nil || n < 0 {
		return nil, errDataFailed
	}
	return &dataCountResult{Count: &n}, nil
}

// dataErr turns a session error into the fixed message people see.
func dataErr(err error) error {
	switch {
	case errors.Is(err, sqlread.ErrTimeout):
		return errDataTimeout
	case errors.Is(err, sqlread.ErrLocked):
		return errDataLocked
	case errors.Is(err, sqlread.ErrUnknown):
		return errDataChanged
	case errors.Is(err, sqlread.ErrValue):
		return errDataValue
	case errors.Is(err, sqlread.ErrDown):
		return errDataDown
	case errors.Is(err, sqlread.ErrDenied), errors.Is(err, sqlread.ErrTarget):
		return errDataLogin
	}
	return errDataFailed
}

// ---- catalog ----

// dataTablesSQL lists tables and views with the estimated rows, size and whether there is a
// primary key. One more than the cap is asked for, to know there are more.
func dataTablesSQL(postgres bool, db string) (string, []string) {
	limit := strconv.Itoa(dataMaxTables + 1)
	if postgres {
		return "SELECT n.nspname, c.relname, c.relkind, " +
			"CASE WHEN c.reltuples < 0 THEN 0 ELSE c.reltuples END::pg_catalog.int8, " +
			"pg_catalog.pg_total_relation_size(c.oid), " +
			"EXISTS (SELECT 1 FROM pg_catalog.pg_constraint k WHERE k.conrelid = c.oid AND k.contype = 'p') " +
			"FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace " +
			"WHERE c.relkind IN ('r', 'p', 'v', 'm') AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' " +
			"AND pg_catalog.has_table_privilege(c.oid, 'SELECT') " +
			"ORDER BY n.nspname, c.relname LIMIT " + limit, nil
	}
	return "SELECT t.TABLE_SCHEMA, t.TABLE_NAME, t.TABLE_TYPE, COALESCE(t.TABLE_ROWS, 0), " +
		"COALESCE(t.DATA_LENGTH, 0) + COALESCE(t.INDEX_LENGTH, 0), " +
		"(SELECT COUNT(*) FROM information_schema.TABLE_CONSTRAINTS k WHERE k.CONSTRAINT_SCHEMA = t.TABLE_SCHEMA " +
		"AND k.TABLE_NAME = t.TABLE_NAME AND k.CONSTRAINT_TYPE = 'PRIMARY KEY') " +
		"FROM information_schema.TABLES t WHERE t.TABLE_SCHEMA = ? ORDER BY t.TABLE_NAME LIMIT " + limit, []string{db}
}

// dataColumnsSQL reads one table's columns: name, type, nullable, primary key, binary.
// MySQL's catalog compares names without case and trailing spaces, so the table name comes
// back too and is compared exactly in Go.
func dataColumnsSQL(postgres bool, db, schema, table string) (string, []string) {
	if postgres {
		return "SELECT c.relname, a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), NOT a.attnotnull, " +
			"EXISTS (SELECT 1 FROM pg_catalog.pg_index i WHERE i.indrelid = c.oid AND i.indisprimary AND a.attnum = ANY (i.indkey)), " +
			"(a.atttypid = 'pg_catalog.bytea'::pg_catalog.regtype OR t.typbasetype = 'pg_catalog.bytea'::pg_catalog.regtype) " +
			"FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid " +
			"JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace JOIN pg_catalog.pg_type t ON t.oid = a.atttypid " +
			"WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind IN ('r', 'p', 'v', 'm') AND a.attnum > 0 AND NOT a.attisdropped " +
			"ORDER BY a.attnum", []string{schema, table}
	}
	return "SELECT TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE = 'YES', COLUMN_KEY = 'PRI', DATA_TYPE " +
		"FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION", []string{db, table}
}

// mysqlBinaryTypes are shown as their size only.
var mysqlBinaryTypes = map[string]bool{"binary": true, "varbinary": true, "tinyblob": true, "blob": true, "mediumblob": true, "longblob": true,
	"geometry": true, "point": true, "linestring": true, "polygon": true, "multipoint": true, "multilinestring": true,
	"multipolygon": true, "geometrycollection": true, "geomcollection": true}

// dataColumns reads the table's real columns. A table that isn't there (exactly) is errDataChanged.
func dataColumns(ctx context.Context, s sqlread.Session, rec dbRecord, schema, table string) ([]dataColumn, error) {
	q, args := dataColumnsSQL(rec.postgres(), rec.Name, schema, table)
	rows, err := s.Query(ctx, q, args...)
	if err != nil {
		return nil, dataErr(err)
	}
	cols := []dataColumn{}
	for _, r := range rows {
		if len(r) != 6 || r[0] == nil || r[1] == nil || *r[0] != table {
			continue
		}
		c := dataColumn{Name: *r[1], Type: cutRunes(dataStr(r[2]), 64), Nullable: dataBool(r[3]), PK: dataBool(r[4])}
		if rec.postgres() {
			c.Binary = dataBool(r[5])
		} else {
			c.Binary = mysqlBinaryTypes[strings.ToLower(dataStr(r[5]))]
			if strings.EqualFold(dataStr(r[5]), "bit") {
				c.Type = "bit"
			}
		}
		c.Secret = dataSecretRe.MatchString(c.Name)
		cols = append(cols, c)
	}
	if len(cols) == 0 {
		return nil, errDataChanged
	}
	return cols, nil
}

func findColumn(cols []dataColumn, name string) (dataColumn, bool) {
	for _, c := range cols {
		if c.Name == name { // exact: no case folding, no trimming
			return c, true
		}
	}
	return dataColumn{}, false
}

// ---- statements ----

// quoteIdent quotes a name the catalog check accepted: backticks on MySQL, double quotes
// on PostgreSQL, with the quote character doubled.
func quoteIdent(postgres bool, s string) string {
	if postgres {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return "`" + strings.ReplaceAll(s, "`", "``") + "`"
}

// likeEscape escapes the LIKE wildcards and the escape character itself.
func likeEscape(v string, esc rune) string {
	var b strings.Builder
	for _, r := range v {
		if r == '%' || r == '_' || r == esc {
			b.WriteRune(esc)
		}
		b.WriteRune(r)
	}
	return b.String()
}

// fromClause names the table with its schema (PostgreSQL) or database (MySQL).
func fromClause(rec dbRecord, schema, table string) string {
	pg := rec.postgres()
	if pg {
		return quoteIdent(true, schema) + "." + quoteIdent(true, table) + " AS t"
	}
	return quoteIdent(false, rec.Name) + "." + quoteIdent(false, table) + " AS t"
}

func colRef(pg bool, c dataColumn) string { return "t." + quoteIdent(pg, c.Name) }

// selectExpr reads one column: binary as its size, everything else as text cut to one more
// character than shown (to know it was cut). On PostgreSQL every function is pg_catalog's.
func selectExpr(pg bool, c dataColumn) string {
	ref := colRef(pg, c)
	n := strconv.Itoa(dataCellChars + 1)
	switch {
	case pg && c.Binary:
		return "pg_catalog.octet_length(" + ref + ")"
	case pg:
		return "pg_catalog.left(" + ref + "::pg_catalog.text, " + n + ")"
	case c.Binary:
		return "OCTET_LENGTH(" + ref + ")"
	case c.Type == "bit":
		return "BIN(" + ref + ")"
	}
	return "LEFT(" + ref + ", " + n + ")"
}

// whereClause builds the filter with the value as a bound parameter. The operator comes from
// a fixed list; on PostgreSQL it is named with OPERATOR(pg_catalog.x).
func whereClause(pg bool, cols []dataColumn, f *dataFilter, v *string) (string, []string, error) {
	if f == nil {
		return "", nil, nil
	}
	c, ok := findColumn(cols, f.Column)
	if !ok {
		return "", nil, errDataChanged
	}
	ref := colRef(pg, c)
	if f.Op == "empty" {
		switch {
		case pg && c.Binary:
			return " WHERE (" + ref + " IS NULL OR pg_catalog.octet_length(" + ref + ") OPERATOR(pg_catalog.=) 0)", nil, nil
		case pg:
			return " WHERE (" + ref + " IS NULL OR " + ref + "::pg_catalog.text OPERATOR(pg_catalog.=) '')", nil, nil
		case c.Binary:
			return " WHERE (" + ref + " IS NULL OR OCTET_LENGTH(" + ref + ") = 0)", nil, nil
		}
		return " WHERE (" + ref + " IS NULL OR CAST(" + ref + " AS CHAR) = '')", nil, nil
	}
	if c.Binary || v == nil {
		return "", nil, errDataValue // binary columns can only be checked for empty
	}
	val := *v
	param := "?"
	if pg {
		param = "$1"
	}
	switch f.Op {
	case "eq", "gt", "lt":
		sym := map[string]string{"eq": "=", "gt": ">", "lt": "<"}[f.Op]
		if pg {
			return " WHERE " + ref + " OPERATOR(pg_catalog." + sym + ") " + param, []string{val}, nil
		}
		return " WHERE " + ref + " " + sym + " " + param, []string{val}, nil
	case "contains", "starts":
		pre := "%"
		if f.Op == "starts" {
			pre = ""
		}
		if pg {
			// ~~* is ILIKE; its default escape character is the backslash.
			return " WHERE " + ref + "::pg_catalog.text OPERATOR(pg_catalog.~~*) " + param, []string{pre + likeEscape(val, '\\') + "%"}, nil
		}
		return " WHERE " + ref + " LIKE " + param + " ESCAPE '!'", []string{pre + likeEscape(val, '!') + "%"}, nil
	}
	return "", nil, errDataPayload
}

// buildRowsSQL builds one page. Hidden (secret-looking, not revealed) columns are not read at
// all, so their values never leave the server. Sorting is by the chosen column, then by the
// primary key so pages don't overlap.
func buildRowsSQL(rec dbRecord, p *dataRowsPayload, cols []dataColumn) (string, []string, []dataColumn, error) {
	pg := rec.postgres()
	reveal := map[string]bool{}
	for _, r := range p.Reveal {
		c, ok := findColumn(cols, r)
		if !ok {
			return "", nil, nil, errDataChanged
		}
		if !c.Secret {
			return "", nil, nil, errDataPayload
		}
		reveal[r] = true
	}
	// Filtering or sorting on a secret column that wasn't revealed would leak its value a bit at a
	// time (e.g. binary search with gt/lt) without ever reading it. Refuse both unless the same
	// column is in reveal (servernest.io#510).
	secretBlocked := func(name string) bool {
		c, ok := findColumn(cols, name)
		return ok && c.Secret && !reveal[name]
	}
	if p.Filter != nil && secretBlocked(p.Filter.Column) {
		return "", nil, nil, errDataPayload
	}
	if p.Sort != nil && secretBlocked(p.Sort.Column) {
		return "", nil, nil, errDataPayload
	}
	shown := cols
	if len(shown) > dataMaxCols {
		shown = shown[:dataMaxCols]
	}
	out := make([]dataColumn, len(shown))
	exprs := []string{}
	for i, c := range shown {
		c.Hidden = c.Secret && !reveal[c.Name]
		out[i] = c
		if !c.Hidden {
			exprs = append(exprs, selectExpr(pg, c))
		}
	}
	if len(exprs) == 0 {
		exprs = append(exprs, "1") // every shown column is hidden: still count the rows
	}
	where, args, err := whereClause(pg, cols, p.Filter, p.Value)
	if err != nil {
		return "", nil, nil, err
	}
	order := []string{}
	if p.Sort != nil {
		c, ok := findColumn(cols, p.Sort.Column)
		if !ok {
			return "", nil, nil, errDataChanged
		}
		dir := map[string]string{"asc": "ASC", "desc": "DESC"}[p.Sort.Dir]
		order = append(order, colRef(pg, c)+" "+dir)
	}
	for _, c := range cols {
		if c.PK && (p.Sort == nil || c.Name != p.Sort.Column) {
			order = append(order, colRef(pg, c)+" ASC")
		}
	}
	q := "SELECT " + strings.Join(exprs, ", ") + " FROM " + fromClause(rec, p.Schema, p.Table) + where
	if len(order) > 0 {
		q += " ORDER BY " + strings.Join(order, ", ")
	}
	q += " LIMIT " + strconv.Itoa(p.Size+1) + " OFFSET " + strconv.Itoa(p.Page*p.Size)
	return q, args, out, nil
}

func buildCountSQL(rec dbRecord, p *dataCountPayload, cols []dataColumn) (string, []string, error) {
	pg := rec.postgres()
	// Counting with a secret-column filter would leak its value by binary search (servernest.io#510).
	if p.Filter != nil {
		if c, ok := findColumn(cols, p.Filter.Column); ok && c.Secret {
			return "", nil, errDataPayload
		}
	}
	where, args, err := whereClause(pg, cols, p.Filter, p.Value)
	if err != nil {
		return "", nil, err
	}
	fn := "COUNT(*)"
	if pg {
		fn = "pg_catalog.count(*)"
	}
	return "SELECT " + fn + " FROM " + fromClause(rec, p.Schema, p.Table) + where, args, nil
}

// dataCellSteps are the cell lengths tried when not even one row fits the size cap with
// 500 characters per cell (a wide table of long texts).
var dataCellSteps = []int{dataCellChars, 200, 100, 50, 20}

// shapeRows fills in hidden cells, cuts long ones and keeps the answer under the size cap.
func shapeRows(cols []dataColumn, rows [][]*string, page, size int, colsCut bool, edit *editMeta) *dataRowsResult {
	var res *dataRowsResult
	for _, limit := range dataCellSteps {
		res = shapeRowsAt(cols, rows, page, size, colsCut, limit, edit)
		if len(res.Rows) > 0 || len(rows) == 0 {
			break
		}
	}
	return res
}

func shapeRowsAt(cols []dataColumn, rows [][]*string, page, size int, colsCut bool, limit int, edit *editMeta) *dataRowsResult {
	res := &dataRowsResult{Columns: cols, Rows: [][]*string{}, Cut: [][2]int{}, ColumnsCut: colsCut, Edit: edit}
	if len(rows) > size {
		rows = rows[:size]
		if (page+1)*size+1 > dataMaxRowOffset {
			res.End = true
		} else {
			res.More = true
		}
	}
	base, _ := json.Marshal(res)
	used := len(base) + 64 // room for the flags changing and the outer message
	for ri, r := range rows {
		out := make([]*string, len(cols))
		k := 0
		cut := [][2]int{}
		for ci, c := range cols {
			if c.Hidden {
				continue
			}
			if k < len(r) && r[k] != nil {
				v := *r[k]
				if !c.Binary && utf8.RuneCountInString(v) > limit {
					v = cutRunes(v, limit)
					cut = append(cut, [2]int{ri, ci})
				}
				out[ci] = &v
			}
			k++
		}
		b, _ := json.Marshal(out)
		cb, _ := json.Marshal(cut)
		if used+len(b)+len(cb)+2 > dataMaxResultBytes {
			res.Trimmed = true
			res.More = false
			break
		}
		used += len(b) + len(cb) + 2
		res.Rows = append(res.Rows, out)
		res.Cut = append(res.Cut, cut...)
	}
	return res
}

// ---- small helpers ----

func cutRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	i := 0
	for j := range s {
		if i == n {
			return s[:j]
		}
		i++
	}
	return s
}

func dataStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func dataInt(s *string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(dataStr(s)), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// dataBool reads a boolean as the engines write it in text: 1/0 (MySQL), t/f (PostgreSQL).
func dataBool(s *string) bool {
	switch dataStr(s) {
	case "1", "t", "true":
		return true
	}
	return false
}

// ---- the read-only login ----

// dataLoginName is the database's read-only login. A hash keeps it within MySQL's 32
// characters for every database name.
func dataLoginName(db string) string {
	h := sha256.Sum256([]byte(db))
	return dataLoginPrefix + hex.EncodeToString(h[:8])
}

// dataLoginPath holds the login's password: root only, in the helper's state folder.
func (e *AppEnv) dataLoginPath(db string) string {
	return filepath.Join(e.StateDir, "data-logins", db)
}

var dataPasswordRe = regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`)

// dataSession opens a read-only session as the database's read-only login, creating the
// login on first use. regrant renews PostgreSQL's per-table grants, so new tables show up.
func (e *AppEnv) dataSession(ctx context.Context, rec dbRecord, regrant bool) (sqlread.Session, error) {
	pw, err := e.ensureDataLogin(ctx, rec, regrant)
	if err != nil {
		return nil, err
	}
	t := sqlread.Target{Postgres: rec.postgres(), User: dataLoginName(rec.Name), Password: pw, Database: rec.Name}
	if rec.postgres() {
		t.Socket, t.Port, err = e.pgSocket(ctx)
	} else {
		t.MySQL = e.dbEngine().MySQL
		t.Socket, err = e.mysqlSocket(ctx)
	}
	if err != nil {
		return nil, errDataDown
	}
	open := e.DataOpen
	if open == nil {
		open = sqlread.Open
	}
	s, err := open(ctx, t)
	if err != nil {
		return nil, dataErr(err)
	}
	return s, nil
}

// ensureDataLogin returns the read-only login's password, setting the login up when the
// helper has no password for it yet. It runs one at a time.
func (e *AppEnv) ensureDataLogin(ctx context.Context, rec dbRecord, regrant bool) (string, error) {
	e.dataMu.Lock()
	defer e.dataMu.Unlock()
	login := dataLoginName(rec.Name)
	if e.dataLoginClash(login) {
		return "", errDataLogin
	}
	if b, err := os.ReadFile(e.dataLoginPath(rec.Name)); err == nil {
		if pw := strings.TrimSpace(string(b)); dataPasswordRe.MatchString(pw) {
			if regrant && rec.postgres() {
				if err := e.pgDataGrants(ctx, rec.Name, login); err != nil {
					return "", errDataLogin
				}
			}
			return pw, nil
		}
	}
	pw, err := newPassword()
	if err != nil {
		return "", errDataLogin
	}
	if rec.postgres() {
		err = e.pgDataLogin(ctx, rec.Name, login, pw)
	} else {
		err = e.mysqlDataLogin(ctx, rec.Name, login, pw)
	}
	if err != nil {
		return "", errDataLogin
	}
	dir := filepath.Dir(e.dataLoginPath(rec.Name))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", errDataLogin
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", errDataLogin
	}
	if err := writeAtomic(e.dataLoginPath(rec.Name), pw+"\n", 0o600); err != nil {
		return "", errDataLogin
	}
	return pw, nil
}

// dataLoginClash is true when a database or user ServerNest made already has the login's
// name. New names starting with sn_ro_ are refused (userNameTaken), so this only guards
// against names made before that rule.
func (e *AppEnv) dataLoginClash(login string) bool {
	files, _ := filepath.Glob(filepath.Join(e.StateDir, "databases", "*.json"))
	for _, f := range files {
		var r dbRecord
		b, err := os.ReadFile(f) // #nosec G304 -- root-owned records in the helper's own state folder
		if err != nil || json.Unmarshal(b, &r) != nil {
			continue
		}
		if _, extra := r.Users[login]; extra || r.owner() == login || r.Name == login {
			return true
		}
	}
	return false
}

// mysqlDataLogin creates (or resets) the read-only login: SELECT and SHOW VIEW on this one
// database, nothing else, at most 3 connections. Run as root through the client on stdin, so
// the password is never in argv; e.sql hides it in errors.
func (e *AppEnv) mysqlDataLogin(ctx context.Context, db, login, pw string) error {
	u := "'" + login + "'@'localhost'"
	return e.sql(ctx, "CREATE USER IF NOT EXISTS "+u+" IDENTIFIED BY '"+pw+"' WITH MAX_USER_CONNECTIONS 3;\n"+
		"ALTER USER "+u+" IDENTIFIED BY '"+pw+"' WITH MAX_USER_CONNECTIONS 3;\n"+
		"REVOKE ALL PRIVILEGES, GRANT OPTION FROM "+u+";\n"+
		"GRANT SELECT, SHOW VIEW ON `"+grantName(db)+"`.* TO "+u+";")
}

// pgDataLogin creates (or resets) the read-only login as the superuser (pgSuperuserCmd, pinned
// search_path): no rights of its own, read-only by default, at most 3 connections. Only a
// SCRAM verifier of the password is sent.
func (e *AppEnv) pgDataLogin(ctx context.Context, db, login, pw string) error {
	verifier, err := scramVerifier(pw)
	if err != nil {
		return err
	}
	attrs := `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT CONNECTION LIMIT 3 PASSWORD '` + verifier + `'`
	stmt := `DO $sn$ BEGIN IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '` + login + `') THEN ` +
		`ALTER ROLE "` + login + `" WITH ` + attrs + `; ELSE CREATE ROLE "` + login + `" WITH ` + attrs + `; END IF; END $sn$;` + "\n" +
		`ALTER ROLE "` + login + `" SET default_transaction_read_only = on;` + "\n" +
		`GRANT CONNECT ON DATABASE "` + db + `" TO "` + login + `";`
	if err := e.pgExec(ctx, stmt); err != nil {
		return err
	}
	return e.pgDataGrants(ctx, db, login)
}

// pgDataGrants gives the login USAGE on every user schema and SELECT on its tables and views,
// in the database itself. Names are quoted by pg_catalog.format('%I').
func (e *AppEnv) pgDataGrants(ctx context.Context, db, login string) error {
	_, err := e.pgSQL(ctx, db, `DO $sn$ DECLARE s pg_catalog.name; BEGIN `+
		`FOR s IN SELECT n.nspname FROM pg_catalog.pg_namespace n WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' LOOP `+
		`EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO %I', s, '`+login+`'); `+
		`EXECUTE pg_catalog.format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO %I', s, '`+login+`'); `+
		`END LOOP; END $sn$;`)
	return err
}

// dropDataLogin removes the read-only login and its password (with db.delete).
func (e *AppEnv) dropDataLogin(ctx context.Context, rec dbRecord) {
	login := dataLoginName(rec.Name)
	if e.dataLoginClash(login) {
		return
	}
	if rec.postgres() {
		_ = e.pgExec(ctx, `DROP ROLE IF EXISTS "`+login+`";`)
	} else {
		_ = e.sql(ctx, "DROP USER IF EXISTS '"+login+"'@'localhost';")
	}
	_ = os.Remove(e.dataLoginPath(rec.Name))
}

var dataSocketRe = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,200}$`)

// mysqlSocket asks the server where its socket file is.
func (e *AppEnv) mysqlSocket(ctx context.Context) (string, error) {
	if e.RunInput == nil || !e.dbInstalled() {
		return "", errDataDown
	}
	out, err := e.mysqlRead(ctx, e.dbEngine().Client, "SELECT @@socket;")
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(out)
	if !dataSocketRe.MatchString(s) || filepath.Clean(s) != s {
		return "", errDataDown
	}
	return s, nil
}

// pgSocket asks PostgreSQL for its first socket directory and its port.
func (e *AppEnv) pgSocket(ctx context.Context) (string, int, error) {
	if e.RunInput == nil {
		return "", 0, errDataDown
	}
	out, err := e.pgSQL(ctx, "postgres", "SELECT pg_catalog.current_setting('unix_socket_directories') || E'\\t' || pg_catalog.current_setting('port');")
	if err != nil {
		return "", 0, err
	}
	dirs, port, ok := strings.Cut(strings.TrimSpace(out), "\t")
	if !ok {
		return "", 0, errDataDown
	}
	dir, _, _ := strings.Cut(dirs, ",")
	dir = strings.TrimSpace(dir)
	n, err := strconv.Atoi(strings.TrimSpace(port))
	if err != nil || n < 1 || n > 65535 || !dataSocketRe.MatchString(dir) || filepath.Clean(dir) != dir {
		return "", 0, errDataDown
	}
	return dir, n, nil
}
