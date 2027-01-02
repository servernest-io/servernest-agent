// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// App usage, collected by the helper once a minute because only root can read
// the apps' folders and the web server logs. The result goes to a small file
// that only the agent's group can read; the agent adds it to its normal
// metrics. Nothing here changes the system, and nothing here is reachable
// through the socket, so this adds no new way to ask root for anything.

// StatsFile is where the helper writes app usage (inside the socket folder; the file is root:agent 0640).
const StatsFile = "/run/servernest-helper/app-stats.json"

const (
	logReadMax   = 32 << 20 // per log file and minute; beyond that, skip ahead
	diskEvery    = 10 * time.Minute
	diskMaxFiles = 2_000_000
	diskMaxTime  = 30 * time.Second
)

type AppStat struct {
	Name     string `json:"name"`
	Requests int    `json:"requests"` // since the previous sample
	S4xx     int    `json:"s4xx"`
	S5xx     int    `json:"s5xx"`
	Seconds  int    `json:"seconds"` // length of that period
	Workers  int    `json:"php_workers"`
	// Times the PHP pool was full in the period: PHP-FPM's "server reached pm.max_children" warnings,
	// or at least 1 when all workers were running at sample time. PHP-FPM warns only once until it starts
	// a new worker, so repeated overloads close together would otherwise count as one (or none).
	MaxedOut int `json:"php_maxed"`
	// Lines in the app's PHP error log in the period: fatal and parse errors, and warnings.
	PHPErrors   int `json:"php_errors"`
	PHPWarnings int `json:"php_warnings"`
	// The most frequent kinds of those, cleaned (see errorlog.go). Never raw log lines.
	ErrorTypes []ErrorType `json:"error_types,omitempty"`
	DiskMB     *int64      `json:"disk_mb,omitempty"`
	Files      *int64      `json:"files,omitempty"`
	Partial    bool        `json:"disk_partial,omitempty"` // too many files to count them all
	DBMB       *int64      `json:"db_mb,omitempty"`
	// What the app is built with; empty if unknown.
	Framework string `json:"framework"`
	// So the dashboard can offer apps it doesn't know about (after a server is reconnected).
	Domain     string `json:"domain,omitempty"`
	Runtime    string `json:"runtime,omitempty"`
	PHPVersion string `json:"php_version,omitempty"`
	// PHP apps (servernest.io#337): is the PHP-FPM socket the site config points at there and answering?
	// "ok", "missing" or "refused". A missing socket means every PHP page fails, often after PHP was
	// changed or stopped on the server outside ServerNest.
	PHPSocket string `json:"php_socket,omitempty"`
	// PHP apps (servernest.io#337): does the live PHP setup still match ServerNest's record? Reported
	// only after the same finding twice in a row, so ServerNest's own changes never show up.
	PHPDrift *PHPDrift `json:"php_drift,omitempty"`
}

// DBStat is the state of the server's MariaDB. Slow means slower than LongQuerySeconds.
type DBStat struct {
	Connections    int    `json:"connections"`
	MaxConnections int    `json:"max_connections"`
	Queries        int    `json:"queries"` // since the previous sample
	Slow           int    `json:"slow_queries"`
	Seconds        int    `json:"seconds"`
	LongQuerySecs  int    `json:"long_query_seconds"`
	Engine         string `json:"engine,omitempty"`
	Version        string `json:"version,omitempty"`
}

type logPos struct {
	ino  uint64
	off  int64
	seen bool
}

// Stats keeps what it needs between samples (log positions, last disk count).
type Stats struct {
	Env *AppEnv
	Out string // StatsFile on a real server
	GID int    // the agent's group
	Log *slog.Logger
	// Containers reads Docker or Podman (#165); nil skips it.
	Containers *Containers
	Now        func() time.Time
	pos        map[string]*logPos
	disk       map[string]AppStat
	last       time.Time
	du         time.Time
	// MariaDB's running totals at the previous sample.
	dbQueries, dbSlow int64
	dbAt              time.Time
	// Self-hosted apps (#198): the last key checks and pgvector tables, and when they ran.
	Get       func(ctx context.Context, url string, limit int64, h http.Header) (int, []byte, error) // nil: localhttp.Get
	shAt      time.Time
	diskNow   bool // this sample counted disk use
	shChecks  []AppCheck
	shVectors []PGVector
	// PHP hand changes (servernest.io#337): the last finding per app, and the last one reported.
	driftSeen map[string]string
	driftSent map[string]*PHPDrift
}

// Run samples every minute until ctx ends.
func (s *Stats) Run(ctx context.Context) {
	select { // let the socket folder be created first
	case <-ctx.Done():
		return
	case <-time.After(5 * time.Second):
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if err := s.Write(ctx); err != nil && s.Log != nil {
			s.Log.Warn("app stats", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Write takes one sample and replaces the stats file.
func (s *Stats) Write(ctx context.Context) error {
	v := map[string]any{"at": s.Now().UTC().Format(time.RFC3339), "apps": s.Sample(ctx)}
	if db := s.SampleDB(ctx); db != nil {
		v["db"] = db
	}
	if c := s.Containers.Sample(ctx); c != nil {
		v["containers"] = c
	}
	// pgvector is read with the disk count (every 10 minutes), which Sample has just decided.
	if sh := s.sampleSelfHosted(ctx, s.Now(), s.diskNow); sh != nil {
		v["self_hosted"] = sh
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeForAgent(s.Out, s.GID, b)
}

// Sample returns usage for every ServerNest app.
func (s *Stats) Sample(ctx context.Context) []AppStat {
	if s.pos == nil {
		s.pos, s.disk = map[string]*logPos{}, map[string]AppStat{}
	}
	now := s.Now()
	secs := 60
	if !s.last.IsZero() {
		secs = int(now.Sub(s.last) / time.Second)
	}
	s.last = now
	apps := s.Env.allApps()
	if len(apps) > 200 {
		apps = apps[:200]
	}
	workers := s.fpmWorkers()
	maxed := s.fpmMaxed()
	doDisk := s.du.IsZero() || now.Sub(s.du) >= diskEvery
	s.diskNow = doDisk
	if doDisk {
		s.du = now
	}
	var dbSizes map[string]int64
	if doDisk {
		dbSizes = s.dbSizes(ctx)
	}
	stack, err := s.Env.webStack()
	if err != nil {
		stack = stackNginx
	}
	out := make([]AppStat, 0, len(apps))
	typesLeft := errTypesPerBatch
	for _, a := range apps {
		st := AppStat{Name: a.Name, Domain: a.Domain, Runtime: a.Runtime, PHPVersion: a.PHPVersion, Seconds: secs, Workers: workers[a.SystemUser], MaxedOut: maxed[poolName(a.Name)]}
		// An "ondemand" pool only starts a worker when none is free, so all of them running means
		// every one was busy at some point in the last idle timeout (30 s).
		if a.Runtime == "php" && st.MaxedOut == 0 && st.Workers >= a.PHP.withDefaults().Workers {
			st.MaxedOut = 1
		}
		st.Requests, st.S4xx, st.S5xx = s.countLog(s.Env.accessLogPath(stack, a.Name))
		if a.Runtime == "php" {
			st.PHPSocket = s.Env.phpSocketState(a)
			st.PHPDrift = s.drift(stack, a)
			c := s.phpErrors(a.Name)
			st.PHPErrors, st.PHPWarnings = c.errors, c.warns
			if t := c.top(min(errTypesPerApp, typesLeft)); len(t) > 0 {
				st.ErrorTypes, typesLeft = t, typesLeft-len(t)
			}
		}
		st.Framework = detectFramework(s.Env.path(filepath.Join(appsDir, a.Name)))
		if doDisk {
			mb, files, partial := diskUse(ctx, s.Env.path(filepath.Join(appsDir, a.Name)))
			d := AppStat{DiskMB: &mb, Files: &files, Partial: partial}
			if dbs := s.Env.appDatabases(a.Name); len(dbs) > 0 && dbSizes != nil {
				var total int64
				for _, db := range dbs {
					total += dbSizes[db]
				}
				total >>= 20
				d.DBMB = &total
			}
			s.disk[a.Name] = d
		}
		if d, ok := s.disk[a.Name]; ok {
			st.DiskMB, st.Files, st.Partial, st.DBMB = d.DiskMB, d.Files, d.Partial, d.DBMB
		}
		out = append(out, st)
	}
	return out
}

// drift reports an app's PHP hand change once the same finding was seen in two
// samples in a row. A switch or a settings change by ServerNest itself lasts a few
// seconds, so it can show up in one sample but never in two. "No change" is
// reported at once. Until a finding is confirmed, the last reported one is sent
// again (nothing after a restart, so the API keeps what it has).
func (s *Stats) drift(stack string, a appRecord) *PHPDrift {
	if s.driftSeen == nil {
		s.driftSeen, s.driftSent = map[string]string{}, map[string]*PHPDrift{}
	}
	d := s.Env.phpDrift(stack, a)
	if d == nil {
		return nil
	}
	if prev, ok := s.driftSeen[a.Name]; d.State == "same" || ok && prev == d.key() {
		s.driftSent[a.Name] = d
	}
	s.driftSeen[a.Name] = d.key()
	return s.driftSent[a.Name]
}

// The status code follows the quoted request line in Nginx's default (combined) format.
var statusRe = regexp.MustCompile(`" ([1-5]\d\d) `)

// countLog counts the new lines of an access log since the last call.
// The first call only notes the end of the file; a rotated file starts from 0.
func (s *Stats) countLog(path string) (req, c4, c5 int) {
	p := s.pos[path]
	if p == nil {
		p = &logPos{}
		s.pos[path] = p
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		*p = logPos{seen: true}
		return 0, 0, 0
	}
	var ino uint64
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		ino = st.Ino
	}
	if !p.seen {
		*p = logPos{ino: ino, off: fi.Size(), seen: true}
		return 0, 0, 0
	}
	if ino != p.ino || fi.Size() < p.off {
		p.ino, p.off = ino, 0
	}
	if fi.Size()-p.off > logReadMax {
		p.off = fi.Size() - logReadMax // far too many to read: count the newest part
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, 0
	}
	defer f.Close()
	if _, err := f.Seek(p.off, io.SeekStart); err != nil {
		return 0, 0, 0
	}
	r := bufio.NewReaderSize(io.LimitReader(f, fi.Size()-p.off), 64<<10)
	var read int64
	for {
		line, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			read += int64(len(line))
			for errors.Is(err, bufio.ErrBufferFull) { // skip the rest of a very long line
				line, err = r.ReadSlice('\n')
				read += int64(len(line))
			}
			continue
		}
		if err != nil { // a half-written last line is read next time
			break
		}
		read += int64(len(line))
		req++
		if m := statusRe.FindSubmatch(line); m != nil {
			switch m[1][0] {
			case '4':
				c4++
			case '5':
				c5++
			}
		}
	}
	p.off += read
	return req, c4, c5
}

// fpmWorkers counts PHP-FPM worker processes per user (from /proc).
func (s *Stats) fpmWorkers() map[string]int {
	out := map[string]int{}
	ents, _ := os.ReadDir(s.Env.path("/proc"))
	users := map[int]string{}
	for _, a := range s.Env.allApps() {
		if uid, _, err := s.Env.Lookup(a.SystemUser); err == nil {
			users[uid] = a.SystemUser
		}
	}
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		dir := s.Env.path(filepath.Join("/proc", e.Name()))
		comm, err := os.ReadFile(filepath.Join(dir, "comm"))
		if err != nil || !strings.HasPrefix(string(comm), "php-fpm") {
			continue
		}
		status, err := os.ReadFile(filepath.Join(dir, "status"))
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(status), "\n") {
			if f := strings.Fields(l); len(f) >= 2 && f[0] == "Uid:" {
				if uid, err := strconv.Atoi(f[1]); err == nil && users[uid] != "" {
					out[users[uid]]++
				}
				break
			}
		}
	}
	return out
}

var maxedRe = regexp.MustCompile(`\[pool (servernest-[a-z0-9-]+)\] server reached (?:pm\.)?max_children`)

// fpmMaxed counts new "pool is full" warnings per pool in the PHP-FPM logs.
func (s *Stats) fpmMaxed() map[string]int {
	out := map[string]int{}
	for _, v := range s.Env.installedPHP() {
		path := s.Env.path("/var/log/php" + v + "-fpm.log")
		p := s.pos[path]
		fi, err := os.Lstat(path)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if p == nil {
			s.pos[path] = &logPos{off: fi.Size(), seen: true}
			continue
		}
		if fi.Size() < p.off {
			p.off = 0
		}
		if fi.Size()-p.off > logReadMax {
			p.off = fi.Size() - logReadMax
		}
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		if _, err := f.Seek(p.off, io.SeekStart); err == nil {
			b, _ := io.ReadAll(io.LimitReader(f, fi.Size()-p.off))
			if i := strings.LastIndexByte(string(b), '\n'); i >= 0 {
				b = b[:i+1]
				for _, m := range maxedRe.FindAllSubmatch(b, -1) {
					out[string(m[1])]++
				}
				p.off += int64(len(b))
			}
		}
		f.Close()
	}
	return out
}

// diskUse adds up the space an app's folder takes, without following links.
func diskUse(ctx context.Context, root string) (mb, files int64, partial bool) {
	deadline := time.Now().Add(diskMaxTime)
	var bytes int64
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if files >= diskMaxFiles || time.Now().After(deadline) || ctx.Err() != nil {
			partial = true
			return filepath.SkipAll
		}
		files++
		if fi, err := d.Info(); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				bytes += st.Blocks * 512
			} else {
				bytes += fi.Size()
			}
		}
		return nil
	})
	return bytes >> 20, files, partial
}

// SampleDB reads connections and query counts with one fixed read-only query.
// It returns nil without MariaDB, and for the first sample, which only sets the starting point.
func (s *Stats) SampleDB(ctx context.Context) *DBStat {
	if !s.Env.dbInstalled() || s.Env.RunInput == nil {
		return nil
	}
	eng := s.Env.dbEngine()
	status, variables := "information_schema.GLOBAL_STATUS", "information_schema.GLOBAL_VARIABLES"
	if eng.MySQL { // MySQL moved these tables, and there the names are case-sensitive
		status, variables = "performance_schema.global_status", "performance_schema.global_variables"
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := s.Env.RunInput(cctx, `SELECT VARIABLE_NAME, VARIABLE_VALUE FROM `+status+` WHERE VARIABLE_NAME IN ('THREADS_CONNECTED','QUESTIONS','SLOW_QUERIES') UNION ALL SELECT VARIABLE_NAME, VARIABLE_VALUE FROM `+variables+` WHERE VARIABLE_NAME IN ('MAX_CONNECTIONS','LONG_QUERY_TIME','VERSION');`+"\n",
		eng.Client, "--batch", "--skip-column-names")
	if err != nil {
		s.dbAt = time.Time{}
		return nil
	}
	v := map[string]float64{}
	version := ""
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Split(strings.TrimSpace(l), "\t"); len(f) == 2 {
			if strings.EqualFold(f[0], "VERSION") { // "10.11.14-MariaDB-0+deb12u2" becomes "10.11.14"
				version, _, _ = strings.Cut(f[1], "-")
				continue
			}
			if n, err := strconv.ParseFloat(f[1], 64); err == nil {
				v[strings.ToUpper(f[0])] = n
			}
		}
	}
	questions, ok1 := v["QUESTIONS"]
	slow, ok2 := v["SLOW_QUERIES"]
	if !ok1 || !ok2 {
		return nil
	}
	now, q, sl := s.Now(), int64(questions), int64(slow)
	prevAt, prevQ, prevS := s.dbAt, s.dbQueries, s.dbSlow
	s.dbAt, s.dbQueries, s.dbSlow = now, q, sl
	if prevAt.IsZero() {
		return nil
	}
	if q < prevQ || sl < prevS { // MariaDB restarted: counts started again from 0
		prevQ, prevS = 0, 0
	}
	return &DBStat{Connections: int(v["THREADS_CONNECTED"]), MaxConnections: int(v["MAX_CONNECTIONS"]), Queries: int(q - prevQ), Slow: int(sl - prevS),
		Seconds: int(now.Sub(prevAt) / time.Second), LongQuerySecs: int(v["LONG_QUERY_TIME"]), Engine: eng.Name, Version: version}
}

// dbSizes reads the size of each database (bytes) from MariaDB or MySQL and PostgreSQL, if installed.
func (s *Stats) dbSizes(ctx context.Context) map[string]int64 {
	sizes := s.mariadbSizes(ctx)
	if pg := s.Env.pgSizes(ctx); pg != nil {
		if sizes == nil {
			sizes = map[string]int64{}
		}
		for k, v := range pg {
			sizes[k] = v
		}
	}
	return sizes
}

func (s *Stats) mariadbSizes(ctx context.Context) map[string]int64 {
	if !s.Env.dbInstalled() || s.Env.RunInput == nil {
		return nil
	}
	eng := s.Env.dbEngine()
	query := "SELECT table_schema, COALESCE(SUM(data_length + index_length), 0) FROM information_schema.tables GROUP BY table_schema;\n"
	if eng.MySQL { // MySQL otherwise answers from a copy up to a day old
		query = "SET SESSION information_schema_stats_expiry = 0;\n" + query
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := s.Env.RunInput(cctx, query, eng.Client, "--batch", "--skip-column-names")
	if err != nil {
		return nil
	}
	sizes := map[string]int64{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(l, "\t")
		if len(f) == 2 {
			if n, err := strconv.ParseInt(strings.TrimSpace(f[1]), 10, 64); err == nil {
				sizes[f[0]] = n
			}
		}
	}
	return sizes
}

// phpSocketState reports whether the app's PHP-FPM socket (the one ServerNest's site config uses) exists
// and accepts a connection. Connecting only opens and closes the socket; no request is sent.
func (e *AppEnv) phpSocketState(a appRecord) string {
	if !phpVerRe.MatchString(a.PHPVersion) {
		return ""
	}
	p := e.path(socketPath(a.Name, a.PHPVersion))
	fi, err := os.Stat(p)
	if err != nil || fi.Mode()&fs.ModeSocket == 0 {
		return "missing"
	}
	c, err := net.DialTimeout("unix", p, time.Second)
	if err != nil {
		return "refused"
	}
	_ = c.Close()
	return "ok"
}
