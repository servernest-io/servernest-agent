// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"servernest.io/agent/internal/ops"
)

// Database settings: a fixed list, integers only. No text from the request ever
// reaches the config file: names come from dbSpecs and values are numbers.
// The same list is checked by the API (config/servernest.php: db_settings).

var dbTuneConf = "/etc/mysql/mariadb.conf.d/61-servernest-tuning.cnf"

const (
	dbUnitMB    = "mb"
	dbUnitPlain = ""

	// Memory estimate, also used by the panel (DbSettingsPanel.tsx) to warn.
	dbBaseMB    = 128
	dbPerConnMB = 4
)

type dbSpec struct {
	Name     string
	Min, Max int
	Unit     string
	Restart  bool // only takes effect after a restart
}

// dbSpecs is the whole list of settings that can be changed.
var dbSpecs = []dbSpec{
	{"innodb_buffer_pool_size", 64, 1048576, dbUnitMB, true},
	{"innodb_log_file_size", 48, 16384, dbUnitMB, true},
	{"max_connections", 10, 5000, dbUnitPlain, false},
	{"tmp_table_size", 16, 4096, dbUnitMB, false},
	{"max_heap_table_size", 16, 4096, dbUnitMB, false},
	{"table_open_cache", 400, 20000, dbUnitPlain, false},
	{"long_query_time", 1, 600, dbUnitPlain, false},
	{"slow_query_log", 0, 1, dbUnitPlain, false},
}

// DBSettings holds one integer per name in dbSpecs. slow_query_log is 0 or 1.
type DBSettings map[string]int

// Validate is the only gate before values reach the config file: every setting
// on the list must be there, in range, and nothing else may be.
func (s DBSettings) Validate() error {
	if len(s) != len(dbSpecs) {
		return errors.New("all database settings are needed, and no others")
	}
	for _, sp := range dbSpecs {
		v, ok := s[sp.Name]
		if !ok {
			return errors.New("all database settings are needed, and no others")
		}
		if err := inRange(sp.Name, v, sp.Min, sp.Max); err != nil {
			return err
		}
	}
	return nil
}

func clampInt(v, lo, hi int) int { return max(lo, min(v, hi)) }

// RecommendDB works out settings for a server's size. Half the memory (at least
// 768 MB) is left for the system, PHP and the web server.
func RecommendDB(memMB, cpus int) DBSettings {
	if cpus < 1 {
		cpus = 1
	}
	avail := max(memMB-max(768, memMB/2), 256)
	pool := max(avail*7/10/128*128, 128)
	conns := clampInt(avail*3/10/dbPerConnMB, 30, min(cpus*75, 1000))
	tmp := clampInt(avail/32, 16, 256)
	return DBSettings{
		"innodb_buffer_pool_size": pool,
		"innodb_log_file_size":    clampInt(pool/4/2*2, 48, 2048),
		"max_connections":         conns,
		"tmp_table_size":          tmp,
		"max_heap_table_size":     tmp,
		"table_open_cache":        clampInt(conns*20, 400, 4000),
		"long_query_time":         2,
		"slow_query_log":          0,
	}
}

// dbMemoryNeed is a rough estimate of the most memory these settings could use.
func dbMemoryNeed(s DBSettings) int {
	return dbBaseMB + s["innodb_buffer_pool_size"] + s["max_connections"]*dbPerConnMB + s["tmp_table_size"]
}

// MySQL replaced innodb_log_file_size with one total for its two log files.
const (
	dbLogFileSize  = "innodb_log_file_size"
	mysqlRedoSize  = "innodb_redo_log_capacity"
	mysqlRedoFiles = 2
)

// dbConfig renders the file. Names come from dbSpecs and values are integers.
func dbConfig(s DBSettings, eng dbEngine) string {
	var b strings.Builder
	b.WriteString("# Managed by ServerNest. Change these in the panel; edits here are overwritten.\n[mysqld]\n")
	for _, sp := range dbSpecs {
		if eng.MySQL && sp.Name == dbLogFileSize {
			b.WriteString(mysqlRedoSize + " = " + strconv.Itoa(s[sp.Name]*mysqlRedoFiles) + "M\n")
			continue
		}
		b.WriteString(sp.Name + " = " + strconv.Itoa(s[sp.Name]))
		if sp.Unit == dbUnitMB {
			b.WriteString("M")
		}
		b.WriteString("\n")
	}
	return b.String()
}

type dbTuneState struct {
	Mode     string     `json:"mode"` // "recommended" or "custom"
	MemoryMB int        `json:"memory_mb"`
	CPUs     int        `json:"cpus"`
	Settings DBSettings `json:"settings"`
}

var (
	// One change at a time: a second one would save the first one's file as "old".
	dbTuneMu sync.Mutex
	// How long to wait for the database after a restart. Tests shorten it.
	dbUpRounds = 15
	dbUpWait   = 2 * time.Second
)

// DBSettingsActions returns the handlers.
func DBSettingsActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"db.settings.status": e.dbSettingsStatus,
		"db.settings.set":    e.dbSettingsSet,
	}
}

func (e *AppEnv) dbTuneStatePath() string { return filepath.Join(e.StateDir, "db-tuning.json") }

// loadDBTune returns the saved state, or nil if our file is not in place.
func (e *AppEnv) loadDBTune() *dbTuneState {
	if _, err := os.Stat(e.path(e.dbEngine().TuneConf)); err != nil {
		return nil
	}
	b, err := os.ReadFile(e.dbTuneStatePath())
	if err != nil {
		return nil
	}
	var st dbTuneState
	if json.Unmarshal(b, &st) != nil || st.Settings.Validate() != nil {
		return nil
	}
	return &st
}

func (e *AppEnv) saveDBTune(st dbTuneState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(e.StateDir, 0o700); err != nil {
		return err
	}
	return writeAtomic(e.dbTuneStatePath(), string(b), 0o600)
}

// sysSize reads the server's memory (MB) and CPU count.
func (e *AppEnv) sysSize() (int, int, error) {
	b, err := os.ReadFile(e.path("/proc/meminfo"))
	if err != nil {
		return 0, 0, errors.New("could not read the server's memory size")
	}
	memMB := 0
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "MemTotal:" {
			if kb, err := strconv.Atoi(f[1]); err == nil {
				memMB = kb / 1024
			}
			break
		}
	}
	if memMB <= 0 {
		return 0, 0, errors.New("could not read the server's memory size")
	}
	cpus := 0
	if c, err := os.ReadFile(e.path("/proc/cpuinfo")); err == nil {
		for _, l := range strings.Split(string(c), "\n") {
			if strings.HasPrefix(l, "processor") {
				cpus++
			}
		}
	}
	return memMB, max(cpus, 1), nil
}

// dbLive reads the running values with one fixed query. False if the database doesn't answer.
func (e *AppEnv) dbLive(ctx context.Context) (DBSettings, bool) {
	if e.RunInput == nil {
		return nil, false
	}
	eng := e.dbEngine()
	names := make([]string, len(dbSpecs))
	for i, sp := range dbSpecs {
		names[i] = "@@" + sp.Name
		if eng.MySQL && sp.Name == dbLogFileSize {
			names[i] = "@@" + mysqlRedoSize
		}
	}
	out, err := e.RunInput(ctx, "SELECT "+strings.Join(names, ", ")+";\n", eng.Client, "--batch", "--skip-column-names")
	if err != nil {
		return nil, false
	}
	f := strings.Fields(out)
	if len(f) != len(dbSpecs) {
		return nil, false
	}
	live := DBSettings{}
	for i, sp := range dbSpecs {
		v, err := strconv.ParseFloat(f[i], 64)
		if err != nil {
			return nil, false
		}
		if sp.Unit == dbUnitMB {
			v /= 1 << 20
		}
		if eng.MySQL && sp.Name == dbLogFileSize {
			v /= mysqlRedoFiles
		}
		live[sp.Name] = int(v)
	}
	return live, true
}

func (e *AppEnv) dbStatusMap(ctx context.Context) (map[string]any, error) {
	out, err := e.dbStatusMariaDB(ctx)
	if err == nil {
		if pg := e.pgStatus(ctx); pg != nil {
			out["postgresql"] = pg // runs next to MariaDB or MySQL; read only here
		}
	}
	return out, err
}

func (e *AppEnv) dbStatusMariaDB(ctx context.Context) (map[string]any, error) {
	if !e.dbInstalled() {
		return map[string]any{"installed": false}, nil
	}
	memMB, cpus, err := e.sysSize()
	if err != nil {
		return nil, err
	}
	rec := RecommendDB(memMB, cpus)
	out := map[string]any{"installed": true, "memory_mb": memMB, "cpus": cpus, "recommended": rec,
		"running": false, "mode": "none", "resized": false}
	if live, ok := e.dbLive(ctx); ok {
		out["running"], out["current"] = true, live
	}
	if st := e.loadDBTune(); st != nil {
		out["applied"], out["mode"] = st.Settings, st.Mode
		out["resized"] = !sameDB(RecommendDB(st.MemoryMB, st.CPUs), rec)
	}
	return out, nil
}

func sameDB(a, b DBSettings) bool {
	for _, sp := range dbSpecs {
		if a[sp.Name] != b[sp.Name] {
			return false
		}
	}
	return true
}

func (e *AppEnv) dbSettingsStatus(ctx context.Context, op *ops.Operation) (any, error) {
	if err := emptyPayload(op); err != nil {
		return nil, err
	}
	return e.dbStatusMap(ctx)
}

// dbTestConfig asks the database to read its config without starting. It reads no data.
func (e *AppEnv) dbTestConfig(ctx context.Context) error {
	out, err := e.Run(ctx, e.dbEngine().Daemon, "--user=mysql", "--verbose", "--help")
	if err == nil {
		return nil
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "[ERROR]") {
			if len(l) > 200 {
				l = l[:200]
			}
			return errors.New(strings.TrimSpace(l))
		}
	}
	return errors.New(lastLine(out, err))
}

// dbRestart restarts the database and waits until it answers.
func (e *AppEnv) dbRestart(ctx context.Context) error {
	if out, err := e.Run(ctx, "systemctl", "restart", e.dbEngine().Service); err != nil {
		return errors.New(lastLine(out, err))
	}
	var last error
	for i := 0; i < dbUpRounds; i++ {
		if last = e.sql(ctx, "SELECT 1;"); last == nil {
			return nil
		}
		time.Sleep(dbUpWait)
	}
	return fmt.Errorf("the database did not answer: %v", last)
}

func setGlobals(s DBSettings, names []string) string {
	var b strings.Builder
	for _, sp := range dbSpecs {
		for _, n := range names {
			if n != sp.Name {
				continue
			}
			v := s[sp.Name]
			if sp.Unit == dbUnitMB {
				v <<= 20
			}
			b.WriteString("SET GLOBAL " + sp.Name + " = " + strconv.Itoa(v) + ";\n")
		}
	}
	return b.String()
}

func (e *AppEnv) dbSettingsSet(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Recommended bool       `json:"recommended"`
		Settings    DBSettings `json:"settings"`
		AllowOver   bool       `json:"allow_over_memory"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if p.Recommended == (p.Settings != nil) {
		return nil, errors.New("send either settings or the recommended option")
	}
	if !dbTuneMu.TryLock() {
		return nil, errors.New("the database settings are already being changed")
	}
	defer dbTuneMu.Unlock()

	if !e.dbInstalled() {
		return nil, errors.New("the database is not installed on this server yet")
	}
	memMB, cpus, err := e.sysSize()
	if err != nil {
		return nil, err
	}
	next, mode := p.Settings, "custom"
	if p.Recommended {
		next, mode = RecommendDB(memMB, cpus), "recommended"
	}
	if err := next.Validate(); err != nil {
		return nil, err
	}
	if !p.Recommended {
		if next["innodb_buffer_pool_size"] >= memMB*9/10 {
			return nil, fmt.Errorf("innodb_buffer_pool_size must stay under 90%% of the server's memory (%d MB)", memMB)
		}
		if need := dbMemoryNeed(next); need > memMB && !p.AllowOver {
			return nil, fmt.Errorf("these settings could use about %d MB, but the server has %d MB", need, memMB)
		}
	}

	eng := e.dbEngine()
	path := e.path(eng.TuneConf)
	old, readErr := os.ReadFile(path)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return nil, readErr
	}
	content := dbConfig(next, eng)
	st := dbTuneState{Mode: mode, MemoryMB: memMB, CPUs: cpus, Settings: next}
	var prev DBSettings
	if s := e.loadDBTune(); s != nil {
		prev = s.Settings
	} else if live, ok := e.dbLive(ctx); ok {
		prev = live
	}
	if readErr == nil && string(old) == content {
		if err := e.saveDBTune(st); err != nil {
			return nil, err
		}
		return e.dbResult(ctx, false, false, prev, next)
	}

	// Rollback must still run if the operation has run out of time.
	calm := context.WithoutCancel(ctx)
	putBack := func() {
		if readErr == nil {
			_ = writeAtomic(path, string(old), 0o644)
		} else {
			_ = os.Remove(path)
		}
	}

	restart := prev == nil
	var changed []string
	for _, sp := range dbSpecs {
		if prev == nil || prev[sp.Name] != next[sp.Name] {
			changed = append(changed, sp.Name)
			restart = restart || sp.Restart
		}
	}

	if err := writeAtomic(path, content, 0o644); err != nil {
		return nil, err
	}
	if err := e.dbTestConfig(ctx); err != nil {
		putBack()
		return nil, errors.New(eng.Name + " rejected the settings, so nothing changed. Another config file on this server may have a mistake.")
	}

	if restart {
		if err := e.dbRestart(ctx); err != nil {
			putBack()
			if err2 := e.dbRestart(calm); err2 != nil {
				return nil, fmt.Errorf("the database did not start with the new settings, and it did not start again with the old ones. It needs attention: %v", err2)
			}
			return nil, fmt.Errorf("the database did not start with the new settings, so the old ones were put back: %v", err)
		}
	} else if stmts := setGlobals(next, changed); stmts != "" {
		if err := e.sql(ctx, strings.TrimSpace(stmts)); err != nil {
			putBack()
			_ = e.sql(calm, strings.TrimSpace(setGlobals(prev, changed)))
			return nil, fmt.Errorf("the database refused the new settings, so the old ones were put back: %v", err)
		}
	}
	if err := e.saveDBTune(st); err != nil {
		return nil, err
	}
	return e.dbResult(ctx, true, restart, prev, next)
}

func (e *AppEnv) dbResult(ctx context.Context, changed, restarted bool, prev, next DBSettings) (any, error) {
	out, err := e.dbStatusMap(ctx)
	if err != nil {
		return nil, err
	}
	out["changed"], out["restarted"], out["settings"] = changed, restarted, next
	if prev != nil {
		out["previous"] = prev
	}
	return out, nil
}

// writeInstallTuning sizes a freshly installed database. It returns true if the
// file was written. It never stops an install: the database works without it.
func (e *AppEnv) writeInstallTuning() bool {
	memMB, cpus, err := e.sysSize()
	if err != nil {
		return false
	}
	s := RecommendDB(memMB, cpus)
	eng := e.dbEngine()
	if writeAtomic(e.path(eng.TuneConf), dbConfig(s, eng), 0o644) != nil {
		return false
	}
	if e.saveDBTune(dbTuneState{Mode: "recommended", MemoryMB: memMB, CPUs: cpus, Settings: s}) != nil {
		_ = os.Remove(e.path(eng.TuneConf))
		return false
	}
	return true
}
