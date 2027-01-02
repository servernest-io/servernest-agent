// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"time"

	"servernest.io/agent/internal/ops"
)

// Keeping Wazuh alerts for a chosen time (servernest.io#426, #438 step 8). A daily timer removes the
// daily alert and archive files and the daily search database indexes older than the chosen days.
// Only names that carry a date are touched; nothing is removed by pattern or wildcard.

// WazuhRetentionArg is the agent subcommand the daily timer runs.
const WazuhRetentionArg = "wazuh-retention"

const (
	wazuhRetentionConf  = wazuhKeepDir + "/retention.json"
	wazuhRetentionSvc   = "servernest-wazuh-retention.service"
	wazuhRetentionTimer = "servernest-wazuh-retention.timer"
	wazuhLogsDir        = "/var/ossec/logs"
	wazuhMaxIndexes     = 20000
)

// wazuhIndexerBase is the search database on this server; tests point it elsewhere.
var wazuhIndexerBase = "https://127.0.0.1:9200"

// wazuhRetentionDays are the choices; 0 keeps everything.
var wazuhRetentionDays = []int{0, 30, 90, 180, 365}

// wazuhDailyIndex is a daily index Filebeat writes, for example wazuh-alerts-4.x-2026.11.25.
var wazuhDailyIndex = regexp.MustCompile(`^wazuh-(alerts|archives)-4\.x-([0-9]{4})\.([0-9]{2})\.([0-9]{2})$`)

// wazuhDailyFile is a daily file under logs/alerts or logs/archives: YYYY/Mon/ossec-alerts-DD.json.gz.
var wazuhDailyFile = regexp.MustCompile(`^(alerts|archives)/([0-9]{4})/(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/ossec-(alerts|archive)-([0-9]{2})\.(json|log)(\.gz|\.sum|\.json\.sum|\.log\.sum)?$`)

type wazuhRetentionState struct {
	Days    int    `json:"days"`
	LastRun string `json:"last_run,omitempty"`
	Removed int    `json:"removed"`
	Oldest  string `json:"oldest,omitempty"` // the oldest day still kept, YYYY-MM-DD
	Error   string `json:"error,omitempty"`
}

func (e *AppEnv) wazuhRetentionStatePath() string {
	return filepath.Join(e.StateDir, "wazuh-retention.json")
}

// wazuhRetentionDaysSet reads the chosen days; 0 when not set (existing servers keep everything).
func (e *AppEnv) wazuhRetentionDaysSet() int {
	b, err := os.ReadFile(e.path(wazuhRetentionConf))
	if err != nil {
		return 0
	}
	var c struct {
		Days int `json:"days"`
	}
	if json.Unmarshal(b, &c) != nil || !validRetention(c.Days) {
		return 0
	}
	return c.Days
}

func validRetention(d int) bool {
	for _, x := range wazuhRetentionDays {
		if d == x {
			return true
		}
	}
	return false
}

// wazuhRetentionStatus is shown on the Wazuh server card.
func (e *AppEnv) wazuhRetentionStatus() map[string]any {
	st := wazuhRetentionState{}
	if b, err := os.ReadFile(e.wazuhRetentionStatePath()); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return map[string]any{"days": e.wazuhRetentionDaysSet(), "last_run": st.LastRun, "removed": st.Removed, "oldest": st.Oldest, "error": st.Error}
}

// wazuhRetentionSet saves the choice, turns the daily timer on or off, and runs the clean-up once.
func (e *AppEnv) wazuhRetentionSet(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Days *int `json:"days"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if p.Days == nil || !validRetention(*p.Days) {
		return nil, errors.New("choose 30, 90, 180 or 365 days, or keep everything")
	}
	if !e.wazuhIsServer() {
		return nil, errors.New("this server is not a Wazuh server")
	}
	if err := e.wazuhRetentionApply(ctx, *p.Days); err != nil {
		return nil, err
	}
	return e.wazuhStatus(ctx), nil
}

// wazuhDefaultRetention is for new Wazuh servers. Existing ones keep everything until an owner picks.
const wazuhDefaultRetention = 90

// wazuhRetentionApply saves the choice, sets the daily timer and, when on, runs the clean-up once.
func (e *AppEnv) wazuhRetentionApply(ctx context.Context, days int) error {
	if !validRetention(days) {
		return errors.New("choose 30, 90, 180 or 365 days, or keep everything")
	}
	if err := os.MkdirAll(e.path(wazuhKeepDir), 0o700); err != nil {
		return err
	}
	if err := writeAtomic(e.path(wazuhRetentionConf), fmt.Sprintf("{\"days\":%d}\n", days), 0o600); err != nil {
		return err
	}
	unit, timer := e.path(filepath.Join(unitDir, wazuhRetentionSvc)), e.path(filepath.Join(unitDir, wazuhRetentionTimer))
	if days == 0 {
		if out, err := e.Run(ctx, "systemctl", "disable", "--now", wazuhRetentionTimer); err != nil && !notLoaded(out) {
			return fmt.Errorf("could not stop the daily clean-up: %s", lastLine(out, err))
		}
		_ = os.Remove(unit)
		_ = os.Remove(timer)
		_, _ = e.Run(ctx, "systemctl", "daemon-reload")
		return e.wazuhRetentionSave(wazuhRetentionState{Days: 0})
	}
	self := e.self()
	if !safeSelfPath(self) {
		return errors.New("the agent is installed in an unexpected place, so the daily clean-up was not set up")
	}
	if err := writeAtomic(unit, wazuhRetentionUnit(self, e.StateDir), 0o644); err != nil {
		return err
	}
	if err := writeAtomic(timer, wazuhRetentionTimerText, 0o644); err != nil {
		return err
	}
	if out, err := e.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("could not set up the daily clean-up: %s", lastLine(out, err))
	}
	if out, err := e.Run(ctx, "systemctl", "enable", "--now", wazuhRetentionTimer); err != nil {
		return fmt.Errorf("could not turn on the daily clean-up: %s", lastLine(out, err))
	}
	// Once now, so the card shows the result at once. An error here is shown there too.
	_ = e.WazuhRetentionRun(ctx)
	return nil
}

func notLoaded(out string) bool {
	return regexp.MustCompile(`not loaded|does not exist|No such file`).MatchString(out)
}

func wazuhRetentionUnit(self, stateDir string) string {
	return fmt.Sprintf(`# Managed by ServerNest. Changes here are overwritten.
[Unit]
Description=ServerNest: remove Wazuh alerts older than the chosen time

[Service]
Type=oneshot
ExecStart=%s %s -state-dir %s
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=1h
ProtectSystem=strict
ReadWritePaths=%s %s
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
NoNewPrivileges=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
`, self, WazuhRetentionArg, stateDir, stateDir, wazuhLogsDir)
}

const wazuhRetentionTimerText = `# Managed by ServerNest. Changes here are overwritten.
[Unit]
Description=ServerNest: daily clean-up of old Wazuh alerts

[Timer]
OnCalendar=*-*-* 03:40:00
RandomizedDelaySec=20m
Persistent=true
Unit=` + wazuhRetentionSvc + `

[Install]
WantedBy=timers.target
`

func (e *AppEnv) wazuhRetentionSave(st wazuhRetentionState) error {
	b, _ := json.Marshal(st)
	if err := os.MkdirAll(e.StateDir, 0o700); err != nil {
		return err
	}
	return writeAtomic(e.wazuhRetentionStatePath(), string(b)+"\n", 0o600)
}

// WazuhRetentionRun removes what is older than the chosen days. It is run by the daily timer.
func (e *AppEnv) WazuhRetentionRun(ctx context.Context) error {
	days := e.wazuhRetentionDaysSet()
	now := time.Now().UTC()
	if e.Now != nil {
		now = e.Now().UTC()
	}
	st := wazuhRetentionState{Days: days, LastRun: now.Format(time.RFC3339)}
	if days == 0 {
		return e.wazuhRetentionSave(st)
	}
	cutoff := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -days)
	var oldest time.Time
	keep := func(d time.Time) {
		if oldest.IsZero() || d.Before(oldest) {
			oldest = d
		}
	}
	nFiles, ferr := e.wazuhRetentionFiles(cutoff, keep)
	nIdx, ierr := 0, error(nil)
	if e.wazuhHasIndexer() {
		nIdx, ierr = e.wazuhRetentionIndexes(ctx, cutoff, keep)
	}
	st.Removed = nFiles + nIdx
	if !oldest.IsZero() {
		st.Oldest = oldest.Format("2006-01-02")
	}
	if err := errors.Join(ferr, ierr); err != nil {
		st.Error = "The clean-up did not finish: " + lastLine("", err)
	}
	if err := e.wazuhRetentionSave(st); err != nil {
		return err
	}
	if st.Error != "" {
		return errors.New(st.Error)
	}
	return nil
}

var wazuhMonths = map[string]time.Month{"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6, "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}

// wazuhRetentionFiles removes the daily files older than cutoff, and folders left empty. All of it
// goes through os.Root, so a log folder swapped for a link can't steer a removal elsewhere.
func (e *AppEnv) wazuhRetentionFiles(cutoff time.Time, keep func(time.Time)) (int, error) {
	if _, err := os.Lstat(e.path(wazuhLogsDir)); errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	r, err := os.OpenRoot(e.path(wazuhLogsDir))
	if err != nil {
		return 0, err
	}
	defer r.Close()
	removed := 0
	var dirs []string
	for _, top := range []string{"alerts", "archives"} {
		err := fs.WalkDir(r.FS(), top, func(rel string, d fs.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return nil
				}
				return err
			}
			if d.IsDir() {
				if rel != top {
					dirs = append(dirs, rel)
				}
				return nil
			}
			m := wazuhDailyFile.FindStringSubmatch(rel)
			if m == nil || !d.Type().IsRegular() { // today's alerts.json, links and anything else stay
				return nil
			}
			y, _ := strconv.Atoi(m[2])
			day, _ := strconv.Atoi(m[5])
			date := time.Date(y, wazuhMonths[m[3]], day, 0, 0, 0, 0, time.UTC)
			if date.Day() != day {
				return nil // not a real date
			}
			if !date.Before(cutoff) {
				keep(date)
				return nil
			}
			if err := r.Remove(rel); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			removed++
			return nil
		})
		if err != nil {
			return removed, err
		}
	}
	// Deepest first; a folder that still has files stays.
	sort.Sort(sort.Reverse(sort.StringSlice(dirs)))
	for _, d := range dirs {
		_ = r.Remove(d)
	}
	return removed, nil
}

// wazuhIndexerHTTP is the client for the search database on 127.0.0.1, with the admin certificate
// ServerNest made at install. Tests replace it.
var wazuhIndexerHTTP = func(e *AppEnv) (*http.Client, error) {
	ca, err := os.ReadFile(e.path(wazuhIndexerCerts + "/root-ca.pem"))
	if err != nil {
		return nil, errors.New("the search database's certificates are missing")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("the search database's certificate authority could not be read")
	}
	cert, err := tls.LoadX509KeyPair(e.path(wazuhIndexerCerts+"/admin.pem"), e.path(wazuhIndexerCerts+"/admin-key.pem"))
	if err != nil {
		return nil, errors.New("the search database's admin certificate could not be read")
	}
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, ServerName: "127.0.0.1"},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// wazuhRetentionIndexes deletes the daily indexes older than cutoff, one exact name at a time.
func (e *AppEnv) wazuhRetentionIndexes(ctx context.Context, cutoff time.Time, keep func(time.Time)) (int, error) {
	c, err := wazuhIndexerHTTP(e)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wazuhIndexerBase+"/_cat/indices/wazuh-alerts-4.x-*,wazuh-archives-4.x-*?format=json&h=index&expand_wildcards=open,closed", nil)
	if err != nil {
		return 0, err
	}
	res, err := c.Do(req)
	if err != nil {
		return 0, errors.New("could not reach the search database")
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	res.Body.Close()
	if err != nil || res.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("the search database did not list its indexes (HTTP %d)", res.StatusCode)
	}
	var rows []struct {
		Index string `json:"index"`
	}
	if err := json.Unmarshal(body, &rows); err != nil || len(rows) > wazuhMaxIndexes {
		return 0, errors.New("the search database sent an unexpected index list")
	}
	removed := 0
	for _, r := range rows {
		m := wazuhDailyIndex.FindStringSubmatch(r.Index)
		if m == nil {
			continue
		}
		y, _ := strconv.Atoi(m[2])
		mo, _ := strconv.Atoi(m[3])
		d, _ := strconv.Atoi(m[4])
		date := time.Date(y, time.Month(mo), d, 0, 0, 0, 0, time.UTC)
		if date.Day() != d || int(date.Month()) != mo {
			continue
		}
		if !date.Before(cutoff) {
			keep(date)
			continue
		}
		// The name matched the strict pattern above, so it is safe in the path.
		del, err := http.NewRequestWithContext(ctx, http.MethodDelete, wazuhIndexerBase+"/"+r.Index, nil)
		if err != nil {
			return removed, err
		}
		dres, err := c.Do(del)
		if err != nil {
			return removed, errors.New("could not reach the search database")
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(dres.Body, 1<<16))
		dres.Body.Close()
		if dres.StatusCode != http.StatusOK && dres.StatusCode != http.StatusNotFound {
			return removed, fmt.Errorf("the search database refused to remove %s (HTTP %d)", r.Index, dres.StatusCode)
		}
		removed++
	}
	return removed, nil
}
