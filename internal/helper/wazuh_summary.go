// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// Yesterday's Wazuh alerts, counted by level, for the daily security summary (servernest.io#427).
// Only urgent alerts are emailed at once; the summary also shows the medium ones (repeated failed
// logins, known weak packages, attack patterns in web logs).
//
// Wazuh closes each day's alerts into logs/alerts/YYYY/Mon/ossec-alerts-DD.json(.gz), named by the
// server's own date. That file is read once, streamed with caps on lines and time, and the counts
// are kept in the state folder; every later status answer reuses them. No alert text leaves the
// server except Wazuh's own rule descriptions of the top kinds, cleaned and clipped.

const (
	wazuhSummaryFile     = "wazuh-yesterday.json"
	wazuhSummaryMaxLines = 3_000_000
	wazuhSummaryMaxTime  = 20 * time.Second
	wazuhSummaryTop      = 5
	wazuhSummaryTopLevel = 7 // the top kinds list only alerts worth a look
)

type wazuhRuleCount struct {
	Rule  string `json:"rule"`
	Level int    `json:"level"`
	Text  string `json:"text"`
	Count int    `json:"count"`
}

type wazuhDaySummary struct {
	Date    string           `json:"date"` // YYYY-MM-DD on the Wazuh server's clock
	Total   int              `json:"total"`
	Levels  map[string]int   `json:"levels"` // "3".."16" -> count
	Top     []wazuhRuleCount `json:"top"`
	Partial bool             `json:"partial"` // a cap stopped the count early
	Missing bool             `json:"missing"` // no file for that day (Wazuh wasn't running, or it was removed)
}

// wazuhSummaryAt is the clock; tests set it.
var wazuhSummaryNow = time.Now

// wazuhYesterday returns yesterday's counts, reading the day's file once.
func (e *AppEnv) wazuhYesterday() *wazuhDaySummary {
	day := wazuhSummaryNow().AddDate(0, 0, -1)
	date := day.Format("2006-01-02")
	cache := filepath.Join(e.StateDir, wazuhSummaryFile)
	if b, err := os.ReadFile(cache); err == nil {
		var s wazuhDaySummary
		if json.Unmarshal(b, &s) == nil && s.Date == date {
			return &s
		}
	}
	s := e.wazuhCountDay(day)
	if b, err := json.Marshal(s); err == nil && os.MkdirAll(e.StateDir, 0o700) == nil {
		_ = writeAtomic(cache, string(b)+"\n", 0o600)
	}
	return s
}

// wazuhCountDay streams one day's alerts file. It is opened inside the logs folder and never
// through a link, as the wazuh user can write there (servernest.io#443).
func (e *AppEnv) wazuhCountDay(day time.Time) *wazuhDaySummary {
	s := &wazuhDaySummary{Date: day.Format("2006-01-02"), Levels: map[string]int{}, Top: []wazuhRuleCount{}}
	root, err := os.OpenRoot(e.path(wazuhLogsDir))
	if err != nil {
		s.Missing = true
		return s
	}
	defer root.Close()
	base := filepath.Join("alerts", day.Format("2006"), day.Format("Jan"), "ossec-alerts-"+day.Format("02")+".json")
	var r io.Reader
	f, err := root.OpenFile(base+".gz", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err == nil {
		defer f.Close()
		gz, gerr := gzip.NewReader(f)
		if gerr != nil {
			s.Partial = true
			return s
		}
		defer gz.Close()
		r = gz
	} else if errors.Is(err, fs.ErrNotExist) {
		f, err = root.OpenFile(base, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			s.Missing = true
			return s
		}
		defer f.Close()
		r = f
	} else {
		s.Missing = true
		return s
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		s.Missing = true
		return s
	}
	countAlerts(r, s, time.Now().Add(wazuhSummaryMaxTime))
	return s
}

// countAlerts reads JSON lines into s until the end, a cap or the deadline.
func countAlerts(r io.Reader, s *wazuhDaySummary, deadline time.Time) {
	type line struct {
		Rule struct {
			Level       int    `json:"level"`
			ID          string `json:"id"`
			Description string `json:"description"`
		} `json:"rule"`
	}
	top := map[string]*wazuhRuleCount{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	n := 0
	for sc.Scan() {
		if n++; n > wazuhSummaryMaxLines || (n%10_000 == 0 && time.Now().After(deadline)) {
			s.Partial = true
			break
		}
		var l line
		if json.Unmarshal(sc.Bytes(), &l) != nil || l.Rule.Level < 0 || l.Rule.Level > 16 {
			continue
		}
		s.Total++
		s.Levels[strconv.Itoa(l.Rule.Level)]++
		if l.Rule.Level < wazuhSummaryTopLevel || !wazuhRuleIDRe(l.Rule.ID) {
			continue
		}
		t := top[l.Rule.ID]
		if t == nil {
			t = &wazuhRuleCount{Rule: l.Rule.ID, Level: l.Rule.Level, Text: wazuhCleanText(l.Rule.Description)}
			top[l.Rule.ID] = t
		}
		t.Count++
		if len(top) > 5000 { // a flood of odd rule ids can't grow this without end
			s.Partial = true
			break
		}
	}
	if sc.Err() != nil {
		s.Partial = true
	}
	list := make([]wazuhRuleCount, 0, len(top))
	for _, t := range top {
		list = append(list, *t)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Level != list[j].Level {
			return list[i].Level > list[j].Level
		}
		if list[i].Count != list[j].Count {
			return list[i].Count > list[j].Count
		}
		return list[i].Rule < list[j].Rule
	})
	if len(list) > wazuhSummaryTop {
		list = list[:wazuhSummaryTop]
	}
	s.Top = list
}

func wazuhRuleIDRe(id string) bool {
	if id == "" || len(id) > 12 {
		return false
	}
	for _, c := range id {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// wazuhCleanText keeps a rule description printable and short.
func wazuhCleanText(t string) string {
	t = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '<' || r == '>' {
			return ' '
		}
		return r
	}, t)
	t = strings.Join(strings.Fields(t), " ")
	if r := []rune(t); len(r) > 160 {
		t = string(r[:160])
	}
	return t
}
