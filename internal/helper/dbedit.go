// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"servernest.io/agent/internal/ops"
	"servernest.io/agent/internal/sqlread"
)

// The database data browser, step B: edit one row (servernest.io#265 part 2).
//
// A change hits exactly one row, found by its full primary key (or, without one, a unique
// index whose columns are all NOT NULL). Every name is checked against the live catalog
// first, with the read-only login; the table must be a base table and every changed column
// must be of a type that can be shown and matched exactly. Then, in one transaction:
//
//  1. SELECT ... FOR UPDATE by the key (2 second lock wait), at most 2 rows;
//  2. the changed columns' current values must equal, byte for byte, what the person saw
//     (expect); otherwise ROW_CHANGED and nothing is written;
//  3. UPDATE ... WHERE key AND the old values;
//  4. exactly one row hit, else roll back;
//  5. commit.
//
// The statement runs as a dedicated write login (sn_wr_<hash>) made just before the change
// and dropped right after, also on failure. It may SELECT that one table and UPDATE only the
// changed columns, with one connection. Its random password lives only in this process and
// reaches the server on stdin (MySQL/MariaDB) or as a SCRAM verifier (PostgreSQL), never in
// argv or the payload. Names in the GRANTs travel hex-encoded, so the client never parses a
// hostile name. Values (key, set, expect) are bound parameters; the API sends them in the
// signed claim only, so they are never stored with the operation.

const (
	editMaxKey        = 16
	editMaxSet        = 20
	editMaxSetChars   = 2000 // a new value, in characters
	editMaxValueBytes = 32000
	editDeadline      = 20 * time.Second
	editLoginPrefix   = sqlread.WriteLoginPrefix
)

// The fixed messages people see. Each says that nothing was saved, when that is so.
var (
	errEditChanged = errors.New("This row changed since you opened it. Nothing was saved. Reload it and try again.")
	errEditGone    = errors.New("This row isn't there any more. Nothing was saved.")
	errEditNoKey   = errors.New("This table has no primary key, so a single row can't be picked safely. It stays read only.")
	errEditView    = errors.New("Views and this kind of table are read only.")
	errEditColumn  = errors.New("That column can't be edited here. Nothing was saved.")
	errEditValue   = errors.New("A value doesn't fit its column. Nothing was saved.")
	errEditNotOne  = errors.New("The change would not hit exactly one row, so nothing was saved.")
	errEditLogin   = errors.New("ServerNest's edit login for this database could not be set up. Nothing was saved.")
	errEditTimeout = errors.New("That took longer than 5 seconds and was stopped. Nothing was saved.")
	errEditLocked  = errors.New("The row is busy (another change is holding it). Nothing was saved. Try again in a moment.")
	errEditFailed  = errors.New("The database could not save this change. Nothing was saved.")
)

// dataUpdatePayload is db.data.update. Columns (the changed column names) and KeyColumns are
// in the stored operation (the audit names them); Key, Set and Expect hold values and come in
// the signed claim only.
type dataUpdatePayload struct {
	Database   string             `json:"database"`
	Postgres   bool               `json:"postgres"`
	Schema     string             `json:"schema"`
	Table      string             `json:"table"`
	Columns    []string           `json:"columns"`
	KeyColumns []string           `json:"key_columns"`
	Key        map[string]*string `json:"key"`
	Set        map[string]*string `json:"set"`
	Expect     map[string]*string `json:"expect"`
}

type dataUpdateResult struct {
	Changed int `json:"changed"`
}

// editValueOK: valid UTF-8, no NUL, at most max characters.
func editValueOK(v *string, max int) bool {
	if v == nil {
		return true
	}
	return utf8.ValidString(*v) && !strings.ContainsRune(*v, 0) && utf8.RuneCountInString(*v) <= max
}

func parseUpdatePayload(op *ops.Operation) (*dataUpdatePayload, error) {
	var p dataUpdatePayload
	if err := strictPayload(op, &p); err != nil {
		return nil, errDataPayload
	}
	if !validDBName(p.Database) || !dataName(p.Table) {
		return nil, errDataPayload
	}
	if err := checkSchema(p.Postgres, p.Schema); err != nil {
		return nil, err
	}
	if len(p.Key) < 1 || len(p.Key) > editMaxKey || len(p.Set) < 1 || len(p.Set) > editMaxSet ||
		len(p.Columns) != len(p.Set) || len(p.Expect) != len(p.Set) {
		return nil, errDataPayload
	}
	// The stored key column names must be exactly the claim's key.
	if len(p.KeyColumns) != len(p.Key) {
		return nil, errDataPayload
	}
	for i, k := range p.KeyColumns {
		if _, ok := p.Key[k]; !ok || slices.Contains(p.KeyColumns[:i], k) {
			return nil, errDataPayload
		}
	}
	total := 0
	for k, v := range p.Key {
		// Key columns are NOT NULL, and their values were shown in full (not cut).
		if !dataName(k) || v == nil || !editValueOK(v, dataCellChars) {
			return nil, errDataPayload
		}
		total += len(*v)
	}
	seen := map[string]bool{}
	for _, c := range p.Columns {
		if !dataName(c) || seen[c] {
			return nil, errDataPayload
		}
		seen[c] = true
		v, ok := p.Set[c]
		old, okOld := p.Expect[c]
		if !ok || !okOld {
			return nil, errDataPayload
		}
		if _, inKey := p.Key[c]; inKey {
			return nil, errEditColumn // a key column is never changed
		}
		if !editValueOK(v, editMaxSetChars) || !editValueOK(old, dataCellChars) {
			return nil, errDataPayload
		}
		if v != nil {
			total += len(*v)
		}
		if old != nil {
			total += len(*old)
		}
	}
	if total > editMaxValueBytes {
		return nil, errDataPayload
	}
	return &p, nil
}

// ---- the catalog: what can be edited ----

// editMeta goes with every page of rows (db.data.rows) from agent 0.51.0 on, so the dashboard
// knows which row key to send and which columns it may offer. Reason is "" when the table can
// be edited, "view" for views and other read-only kinds, "no_key" without a usable key.
type editMeta struct {
	Key    []string `json:"key"`
	Reason string   `json:"reason"`
}

type editCol struct {
	name     string
	notNull  bool
	kind     bool // the type can be shown and matched exactly
	computed bool // generated, or identity GENERATED ALWAYS
	num      int  // PostgreSQL attnum
}

func (c editCol) editable() bool { return c.kind && !c.computed }

type editInfo struct {
	table  bool // a base table (or partitioned table)
	cols   []editCol
	key    []string
	reason string
}

func (i *editInfo) col(name string) (editCol, bool) {
	for _, c := range i.cols {
		if c.name == name { // exact: no case folding, no trimming
			return c, true
		}
	}
	return editCol{}, false
}

func (i *editInfo) meta() *editMeta {
	m := &editMeta{Key: i.key, Reason: i.reason}
	if m.Key == nil {
		m.Key = []string{}
	}
	return m
}

// mysqlEditTypes can be shown as text and matched exactly. Floats are out: MySQL prints a
// FLOAT with 6 digits, so what was shown may not equal what is stored.
var mysqlEditTypes = map[string]bool{
	"char": true, "varchar": true, "tinytext": true, "text": true, "mediumtext": true, "longtext": true,
	"enum": true, "set": true, "tinyint": true, "smallint": true, "mediumint": true, "int": true, "integer": true,
	"bigint": true, "decimal": true, "numeric": true, "date": true, "datetime": true, "timestamp": true,
	"time": true, "year": true,
}

// pgEditCategories are pg_type.typcategory values that can be shown and matched exactly:
// strings, numbers, dates and times, booleans, enums, intervals and network addresses.
// User-defined types (json, jsonb, xml, bytea, tsvector) are out except uuid; arrays,
// composites, geometry, bit strings and ranges are out.
var pgEditCategories = map[string]bool{"S": true, "N": true, "D": true, "B": true, "E": true, "T": true, "I": true}

// pgEditType: by category, minus float4, float8 and money; plus uuid.
func pgEditType(category, base string) bool {
	switch base {
	case "float4", "float8", "money":
		return false
	case "uuid":
		return true
	}
	return pgEditCategories[category]
}

// editColsSQL reads the table's kind and its columns with what decides if they can be edited.
// MySQL's catalog compares without case, so the table name comes back and is compared in Go.
func editColsSQL(postgres bool, db, schema, table string) (string, []string) {
	if postgres {
		return "SELECT c.relname, c.relkind::pg_catalog.text, a.attname, a.attnum::pg_catalog.text, a.attnotnull, " +
			"bt.typcategory::pg_catalog.text, bt.typname::pg_catalog.text, (a.attgenerated <> '' OR a.attidentity = 'a') " +
			"FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid " +
			"JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace JOIN pg_catalog.pg_type t ON t.oid = a.atttypid " +
			"JOIN pg_catalog.pg_type bt ON bt.oid = CASE WHEN t.typtype = 'd' THEN t.typbasetype ELSE t.oid END " +
			"WHERE n.nspname = $1 AND c.relname = $2 AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum", []string{schema, table}
	}
	return "SELECT c.TABLE_NAME, t.TABLE_TYPE, c.COLUMN_NAME, c.ORDINAL_POSITION, c.IS_NULLABLE = 'NO', '', LOWER(c.DATA_TYPE), c.EXTRA " +
		"FROM information_schema.COLUMNS c JOIN information_schema.TABLES t ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME " +
		"WHERE c.TABLE_SCHEMA = ? AND c.TABLE_NAME = ? ORDER BY c.ORDINAL_POSITION", []string{db, table}
}

// editKeysSQL lists the unique indexes, the primary key first. PostgreSQL: one row per index,
// with its key column numbers; usable means no predicate, no expression, checked at once and
// valid. MySQL: one row per index column; a prefix or a functional part makes it unusable.
func editKeysSQL(postgres bool, db, schema, table string) (string, []string) {
	if postgres {
		return "SELECT ic.relname, i.indisprimary, i.indnkeyatts::pg_catalog.text, i.indkey::pg_catalog.text, " +
			"(i.indpred IS NULL AND i.indexprs IS NULL AND i.indimmediate AND i.indisvalid) " +
			"FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid = i.indrelid " +
			"JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid " +
			"WHERE n.nspname = $1 AND c.relname = $2 AND i.indisunique ORDER BY i.indisprimary DESC, ic.relname", []string{schema, table}
	}
	return "SELECT s.TABLE_NAME, s.INDEX_NAME, s.COLUMN_NAME, s.SUB_PART IS NULL FROM information_schema.STATISTICS s " +
		"WHERE s.TABLE_SCHEMA = ? AND s.TABLE_NAME = ? AND s.NON_UNIQUE = 0 ORDER BY s.INDEX_NAME, s.SEQ_IN_INDEX", []string{db, table}
}

// mysqlComputed: a generated column (VIRTUAL or STORED, PERSISTENT on old MariaDB). Not
// DEFAULT_GENERATED, which is a plain column with an expression default.
func mysqlComputed(extra string) bool {
	u := strings.ToUpper(extra)
	return strings.Contains(u, "VIRTUAL GENERATED") || strings.Contains(u, "STORED GENERATED") || strings.Contains(u, "PERSISTENT")
}

// dataEditInfo reads which columns can be edited and which key picks one row.
func dataEditInfo(ctx context.Context, s sqlread.Session, rec dbRecord, schema, table string) (*editInfo, error) {
	pg := rec.postgres()
	q, args := editColsSQL(pg, rec.Name, schema, table)
	rows, err := s.Query(ctx, q, args...)
	if err != nil {
		return nil, dataErr(err)
	}
	info := &editInfo{}
	kinds := map[string]bool{}
	for _, r := range rows {
		if len(r) != 8 || r[0] == nil || r[2] == nil || *r[0] != table {
			continue
		}
		kinds[dataStr(r[1])] = true
		num, _ := strconv.Atoi(dataStr(r[3]))
		c := editCol{name: *r[2], notNull: dataBool(r[4]), num: num}
		if pg {
			c.kind = pgEditType(dataStr(r[5]), dataStr(r[6]))
			c.computed = dataBool(r[7])
		} else {
			c.kind = mysqlEditTypes[dataStr(r[6])]
			c.computed = mysqlComputed(dataStr(r[7]))
		}
		info.cols = append(info.cols, c)
	}
	if len(info.cols) == 0 {
		return nil, errDataChanged
	}
	switch {
	case len(kinds) != 1:
		info.table = false // the look-alike filter above makes this one kind; anything else is odd
	case pg:
		info.table = kinds["r"] || kinds["p"]
	default:
		info.table = kinds["BASE TABLE"]
	}
	if !info.table {
		info.reason = "view"
		return info, nil
	}
	q, args = editKeysSQL(pg, rec.Name, schema, table)
	krows, err := s.Query(ctx, q, args...)
	if err != nil {
		return nil, dataErr(err)
	}
	if pg {
		info.key = pgPickKey(info, krows)
	} else {
		info.key = mysqlPickKey(info, krows, table)
	}
	if len(info.key) == 0 {
		info.reason = "no_key"
	}
	return info, nil
}

// keyUsable: every column exists, is NOT NULL and of a type that matches exactly.
func keyUsable(info *editInfo, names []string) bool {
	if len(names) == 0 || len(names) > editMaxKey {
		return false
	}
	for _, n := range names {
		c, ok := info.col(n)
		if !ok || !c.notNull || !c.kind {
			return false
		}
	}
	return true
}

// pgPickKey takes the primary key, else the first usable unique index by name.
func pgPickKey(info *editInfo, rows [][]*string) []string {
	byNum := map[int]string{}
	for _, c := range info.cols {
		byNum[c.num] = c.name
	}
	ordered := make([][]*string, 0, len(rows))
	for _, primary := range []bool{true, false} {
		for _, r := range rows {
			if len(r) == 5 && dataBool(r[1]) == primary {
				ordered = append(ordered, r)
			}
		}
	}
	for _, r := range ordered {
		if !dataBool(r[4]) {
			continue
		}
		nkey, err := strconv.Atoi(dataStr(r[2]))
		parts := strings.Fields(dataStr(r[3]))
		if err != nil || nkey < 1 || nkey > len(parts) {
			continue
		}
		names := []string{}
		ok := true
		for _, p := range parts[:nkey] {
			n, err := strconv.Atoi(p)
			name, found := byNum[n]
			if err != nil || n <= 0 || !found {
				ok = false
				break
			}
			names = append(names, name)
		}
		// A primary key that can't be matched exactly (a float or binary key) is passed
		// over: a unique index may still do.
		if ok && keyUsable(info, names) {
			return names
		}
	}
	return nil
}

// mysqlPickKey groups the index rows; PRIMARY first, then by name.
func mysqlPickKey(info *editInfo, rows [][]*string, table string) []string {
	type idx struct {
		cols []string
		ok   bool
	}
	order := []string{}
	all := map[string]*idx{}
	for _, r := range rows {
		if len(r) != 4 || r[0] == nil || *r[0] != table || r[1] == nil {
			continue
		}
		name := *r[1]
		x, seen := all[name]
		if !seen {
			x = &idx{ok: true}
			all[name] = x
			order = append(order, name)
		}
		if r[2] == nil || !dataBool(r[3]) {
			x.ok = false // a functional key part or a prefix index
			continue
		}
		x.cols = append(x.cols, *r[2])
	}
	sort.SliceStable(order, func(a, b int) bool { return order[a] == "PRIMARY" && order[b] != "PRIMARY" })
	for _, n := range order {
		if x := all[n]; x.ok && keyUsable(info, x.cols) {
			return x.cols
		}
	}
	return nil
}

// annotateEdit marks the columns that can be edited on a page of rows.
func annotateEdit(cols []dataColumn, info *editInfo) {
	for i := range cols {
		c, ok := info.col(cols[i].Name)
		cols[i].Editable = ok && info.reason == "" && c.editable() && !cols[i].Binary && !slices.Contains(info.key, c.name)
	}
}

// ---- the statements ----

// editTextExpr reads a column as it was shown on the page (dbdata.go selectExpr), so the old
// values compare byte for byte.
func editTextExpr(pg bool, name string) string {
	return selectExpr(pg, dataColumn{Name: name})
}

// editPlan is the change, with the names in a fixed order.
type editPlan struct {
	key []string
	set []string
}

func newEditPlan(p *dataUpdatePayload, info *editInfo) (*editPlan, error) {
	if !info.table {
		return nil, errEditView
	}
	if len(info.key) == 0 {
		return nil, errEditNoKey
	}
	// The key the person sent must be exactly the table's key, no more and no less.
	if len(p.Key) != len(info.key) {
		return nil, errEditNotOne
	}
	for _, k := range info.key {
		if _, ok := p.Key[k]; !ok {
			return nil, errEditNotOne
		}
	}
	for _, c := range p.Columns {
		col, ok := info.col(c)
		if !ok {
			return nil, errDataChanged
		}
		if !col.editable() || slices.Contains(info.key, c) {
			return nil, errEditColumn
		}
		if p.Set[c] == nil && col.notNull {
			return nil, errEditValue
		}
	}
	set := append([]string{}, p.Columns...)
	sort.Strings(set)
	return &editPlan{key: append([]string{}, info.key...), set: set}, nil
}

// editParam is the n-th (from 1) bound parameter.
func editParam(pg bool, n int) string {
	if pg {
		return "$" + strconv.Itoa(n)
	}
	return "?"
}

// keyWhere is "t.k1 = ? AND t.k2 = ?" with the key values as parameters.
func keyWhere(pg bool, plan *editPlan, p *dataUpdatePayload, args []*string) (string, []*string) {
	parts := []string{}
	for _, k := range plan.key {
		args = append(args, p.Key[k])
		eq := " = "
		if pg {
			eq = " OPERATOR(pg_catalog.=) "
		}
		parts = append(parts, "t."+quoteIdent(pg, k)+eq+editParam(pg, len(args)))
	}
	return strings.Join(parts, " AND "), args
}

// buildLockSQL locks the row by its key and reads the changed columns as they were shown.
func buildLockSQL(rec dbRecord, schema, table string, plan *editPlan, p *dataUpdatePayload) (string, []*string) {
	pg := rec.postgres()
	exprs := make([]string, len(plan.set))
	for i, c := range plan.set {
		exprs[i] = editTextExpr(pg, c)
	}
	where, args := keyWhere(pg, plan, p, nil)
	return "SELECT " + strings.Join(exprs, ", ") + " FROM " + fromClause(rec, schema, table) + " WHERE " + where + " LIMIT 2 FOR UPDATE", args
}

// buildUpdateSQL changes the row by its key and only while it still holds the old values.
func buildUpdateSQL(rec dbRecord, schema, table string, plan *editPlan, p *dataUpdatePayload) (string, []*string) {
	pg := rec.postgres()
	sets := []string{}
	var args []*string
	for _, c := range plan.set {
		target := quoteIdent(pg, c)
		if !pg {
			target = "t." + target // MySQL takes the alias; PostgreSQL refuses it in SET
		}
		if p.Set[c] == nil {
			sets = append(sets, target+" = NULL")
			continue
		}
		args = append(args, p.Set[c])
		sets = append(sets, target+" = "+editParam(pg, len(args)))
	}
	where, args := keyWhere(pg, plan, p, args)
	for _, c := range plan.set {
		old := p.Expect[c]
		if old == nil {
			where += " AND t." + quoteIdent(pg, c) + " IS NULL"
			continue
		}
		args = append(args, old)
		eq := " = "
		if pg {
			eq = " OPERATOR(pg_catalog.=) "
		}
		where += " AND " + editTextExpr(pg, c) + eq + editParam(pg, len(args))
	}
	return "UPDATE " + fromClause(rec, schema, table) + " SET " + strings.Join(sets, ", ") + " WHERE " + where, args
}

// sameValues compares the locked row with what the person saw, byte for byte.
func sameValues(plan *editPlan, p *dataUpdatePayload, row []*string) bool {
	if len(row) != len(plan.set) {
		return false
	}
	for i, c := range plan.set {
		want, got := p.Expect[c], row[i]
		if (want == nil) != (got == nil) {
			return false
		}
		if want != nil && *want != *got {
			return false
		}
	}
	return true
}

// editErr turns a write session error into the fixed message.
func editErr(err error) error {
	switch {
	case errors.Is(err, sqlread.ErrTimeout):
		return errEditTimeout
	case errors.Is(err, sqlread.ErrLocked):
		return errEditLocked
	case errors.Is(err, sqlread.ErrUnknown):
		return errDataChanged
	case errors.Is(err, sqlread.ErrValue):
		return errEditValue
	case errors.Is(err, sqlread.ErrDown):
		return errDataDown
	case errors.Is(err, sqlread.ErrDenied), errors.Is(err, sqlread.ErrTarget):
		return errEditLogin
	}
	return errEditFailed
}

// ---- the handler ----

func (e *AppEnv) dataUpdate(ctx context.Context, op *ops.Operation) (any, error) {
	p, err := parseUpdatePayload(op)
	if err != nil {
		return nil, err
	}
	rec, err := e.dataRecord(p.Database, p.Postgres)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, editDeadline)
	defer cancel()
	// One change at a time on this server: the write login's name is per database.
	e.dataEditMu.Lock()
	defer e.dataEditMu.Unlock()

	// 1. The catalog, read with the read-only login.
	rs, err := e.dataSession(ctx, rec, false)
	if err != nil {
		return nil, err
	}
	info, err := dataEditInfo(ctx, rs, rec, p.Schema, p.Table)
	rs.Close()
	if err != nil {
		return nil, err
	}
	plan, err := newEditPlan(p, info)
	if err != nil {
		return nil, err
	}

	// 2. The write login for this change only, dropped on every path.
	pw, err := newPassword()
	if err != nil {
		return nil, errEditLogin
	}
	login := dataWriteLoginName(rec.Name)
	if e.dataLoginClash(login) {
		return nil, errEditLogin
	}
	defer e.dropWriteLogin(context.WithoutCancel(ctx), rec)
	if err := e.makeWriteLogin(ctx, rec, login, pw, p.Schema, p.Table, plan.set); err != nil {
		return nil, errEditLogin
	}
	t := sqlread.Target{Postgres: rec.postgres(), User: login, Password: pw, Database: rec.Name}
	if rec.postgres() {
		t.Socket, t.Port, err = e.pgSocket(ctx)
	} else {
		t.MySQL = e.dbEngine().MySQL
		t.Socket, err = e.mysqlSocket(ctx)
	}
	if err != nil {
		return nil, errDataDown
	}
	open := e.DataOpenWrite
	if open == nil {
		open = sqlread.OpenWrite
	}
	ws, err := open(ctx, t)
	if err != nil {
		return nil, editErr(err)
	}
	defer ws.Close() // rolls back unless committed

	// 3. Lock the row and compare.
	q, args := buildLockSQL(rec, p.Schema, p.Table, plan, p)
	rows, err := ws.Query(ctx, q, args...)
	if err != nil {
		return nil, editErr(err)
	}
	switch {
	case len(rows) == 0:
		return nil, errEditGone
	case len(rows) > 1:
		return nil, errEditNotOne
	case !sameValues(plan, p, rows[0]):
		return nil, errEditChanged
	}

	// 4. Change it, only while it still holds the old values; exactly one row.
	q, args = buildUpdateSQL(rec, p.Schema, p.Table, plan, p)
	n, err := ws.Exec(ctx, q, args...)
	if err != nil {
		return nil, editErr(err)
	}
	if n == 0 {
		return nil, errEditChanged
	}
	if n != 1 {
		return nil, errEditNotOne
	}
	if err := ws.Commit(ctx); err != nil {
		return nil, editErr(err)
	}
	return &dataUpdateResult{Changed: 1}, nil
}

// ---- the write login ----

// dataWriteLoginName is the database's write login, made per change. A hash keeps it within
// MySQL's 32 characters.
func dataWriteLoginName(db string) string {
	h := sha256.Sum256([]byte(db))
	return editLoginPrefix + hex.EncodeToString(h[:8])
}

// editGrants are the write login's rights, built with names quoted like every statement:
// SELECT on the one table, UPDATE on the changed columns only.
func editGrants(rec dbRecord, login, schema, table string, set []string) []string {
	pg := rec.postgres()
	cols := make([]string, len(set))
	for i, c := range set {
		cols[i] = quoteIdent(pg, c)
	}
	if pg {
		tbl := quoteIdent(true, schema) + "." + quoteIdent(true, table)
		who := quoteIdent(true, login)
		return []string{
			"GRANT USAGE ON SCHEMA " + quoteIdent(true, schema) + " TO " + who,
			"GRANT SELECT ON TABLE " + tbl + " TO " + who,
			"GRANT UPDATE (" + strings.Join(cols, ", ") + ") ON TABLE " + tbl + " TO " + who,
		}
	}
	tbl := quoteIdent(false, rec.Name) + "." + quoteIdent(false, table)
	who := "'" + login + "'@'localhost'"
	return []string{
		"GRANT SELECT ON " + tbl + " TO " + who,
		"GRANT UPDATE (" + strings.Join(cols, ", ") + ") ON " + tbl + " TO " + who,
	}
}

// makeWriteLogin drops any old write login, then makes a new one with only editGrants. The
// grant statements are sent hex-encoded and run by the server (PREPARE on MySQL, EXECUTE in a
// DO block on PostgreSQL), so the client never parses a table or column name.
func (e *AppEnv) makeWriteLogin(ctx context.Context, rec dbRecord, login, pw, schema, table string, set []string) error {
	grants := editGrants(rec, login, schema, table, set)
	if rec.postgres() {
		verifier, err := scramVerifier(pw)
		if err != nil {
			return err
		}
		if err := e.pgDropWriteLogin(ctx, rec.Name, login); err != nil {
			return err
		}
		attrs := `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT CONNECTION LIMIT 1 PASSWORD '` + verifier + `'`
		if err := e.pgExec(ctx, `CREATE ROLE "`+login+`" WITH `+attrs+";\n"+
			`GRANT CONNECT ON DATABASE "`+rec.Name+`" TO "`+login+`";`); err != nil {
			return err
		}
		stmt := `DO $sn$ BEGIN `
		for _, g := range grants {
			stmt += `EXECUTE pg_catalog.convert_from(pg_catalog.decode('` + hex.EncodeToString([]byte(g)) + `', 'hex'), 'UTF8'); `
		}
		_, err = e.pgSQL(ctx, rec.Name, stmt+`END $sn$;`)
		return err
	}
	u := "'" + login + "'@'localhost'"
	stmt := "DROP USER IF EXISTS " + u + ";\n" +
		"CREATE USER " + u + " IDENTIFIED BY '" + pw + "' WITH MAX_USER_CONNECTIONS 1;\n"
	for _, g := range grants {
		stmt += "SET @sn_g = CONVERT(UNHEX('" + hex.EncodeToString([]byte(g)) + "') USING utf8mb4);\n" +
			"PREPARE sn_g FROM @sn_g;\nEXECUTE sn_g;\nDEALLOCATE PREPARE sn_g;\n"
	}
	return e.sql(ctx, strings.TrimSuffix(stmt, "\n"))
}

// pgDropWriteLogin removes the write login and its rights in the database (DROP OWNED BY also
// takes back CONNECT), when it is there.
func (e *AppEnv) pgDropWriteLogin(ctx context.Context, db, login string) error {
	_, err := e.pgSQL(ctx, db, `DO $sn$ BEGIN IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '`+login+`') THEN `+
		`DROP OWNED BY "`+login+`"; DROP ROLE "`+login+`"; END IF; END $sn$;`)
	return err
}

// dropWriteLogin removes the write login after a change, and with the database (db.delete).
func (e *AppEnv) dropWriteLogin(ctx context.Context, rec dbRecord) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	login := dataWriteLoginName(rec.Name)
	if e.dataLoginClash(login) {
		return
	}
	if rec.postgres() {
		_ = e.pgDropWriteLogin(ctx, rec.Name, login)
		return
	}
	_ = e.sql(ctx, "DROP USER IF EXISTS '"+login+"'@'localhost';")
}
