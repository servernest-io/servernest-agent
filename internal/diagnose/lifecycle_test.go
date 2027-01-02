// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package diagnose

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The shared table lives with the dashboard's config; the agent keeps a copy (#279).
const sharedTable = "../../../../apps/api/config/os_lifecycle.json"

func TestLifecycleMatchesSharedTable(t *testing.T) {
	b, err := os.ReadFile(sharedTable)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if _, rerr := os.Stat(filepath.Join("..", "..", "RELEASE")); rerr == nil {
				t.Skip("monorepo apps/api config is not included in the standalone agent export")
			}
		}
		t.Fatalf("read the shared table: %v", err)
	}
	var shared struct {
		WarnDays int `json:"warn_days"`
		Systems  map[string]struct {
			Security string `json:"security"`
			LTS      string `json:"lts"`
		} `json:"systems"`
	}
	if err := json.Unmarshal(b, &shared); err != nil {
		t.Fatal(err)
	}
	if shared.WarnDays != lifecycleWarnDays {
		t.Errorf("warn days: table %d, agent %d", shared.WarnDays, lifecycleWarnDays)
	}
	if len(shared.Systems) == 0 || len(shared.Systems) != len(lifecycle) {
		t.Errorf("table has %d systems, agent %d", len(shared.Systems), len(lifecycle))
	}
	for key, want := range shared.Systems {
		got, ok := lifecycle[key]
		if !ok {
			t.Errorf("%s: in the table, missing in the agent", key)
			continue
		}
		if got.security != want.Security || got.lts != want.LTS {
			t.Errorf("%s: agent %+v, table %+v", key, got, want)
		}
		if _, err := time.Parse(time.DateOnly, want.Security); err != nil {
			t.Errorf("%s: bad date %q", key, want.Security)
		}
	}
}

func day(s string) time.Time {
	d, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return d
}

// Same day, systems and expectations as ServerOsEolTest (API) and scripts/installer-test.sh (#279).
func TestSameStatusAsDashboardAndInstaller(t *testing.T) {
	for _, c := range []struct{ id, version, want string }{
		{"debian", "11", "ended"},     // regular 2024-08-14, LTS 2026-08-31
		{"debian", "12", "lts"},       // regular 2026-07-11, LTS 2028-06-30
		{"ubuntu", "20.04", "ended"},  // standard support May 2025
		{"ubuntu", "22.04", "ending"}, // May 2027, 150 days away
		{"rocky", "9.6", "ok"},        // 2032-05-31
	} {
		if got, _ := osLife(c.id, c.version, day("2027-01-01")); got != c.want {
			t.Errorf("%s %s: got %s, want %s", c.id, c.version, got, c.want)
		}
	}
}

func TestDebian12IsLTSOnlySince20260711(t *testing.T) {
	for today, want := range map[string]string{
		"2026-01-11": "ok", "2026-01-12": "ending", // 180-day warning, as on the dashboard
		"2026-07-11": "ending", "2026-07-12": "lts",
		"2028-06-30": "lts", "2028-07-01": "ended",
	} {
		if got, _ := osLife("debian", "12", day(today).Add(15*time.Hour)); got != want {
			t.Errorf("%s: got %s, want %s", today, got, want)
		}
	}
	if got, _ := osLife("debian", "99", day("2026-01-01")); got != "unknown" {
		t.Errorf("debian 99: got %s", got)
	}
	if got, _ := osLife("opensuse-leap", "16.0", day("2026-01-01")); got != "ok" {
		t.Errorf("opensuse-leap 16.0 (full version key): got %s", got)
	}
}

func TestLifecycleCheckWords(t *testing.T) {
	defer func(f func() time.Time) { now = f }(now)
	now = func() time.Time { return day("2027-01-01") }
	for _, c := range []struct{ id, version, status, words string }{
		{"debian", "11", "warn", "no free security updates since 2026-08-31"},
		{"debian", "12", "warn", "regular security updates ended on 2026-07-11; Debian LTS sends fixes for most packages until 2028-06-30"},
		{"ubuntu", "20.04", "warn", "since 2025-05-31: move to a newer version soon (Ubuntu Pro can extend them)"},
		{"ubuntu", "22.04", "warn", "security updates end on 2027-05-31"},
		{"rocky", "9.6", "ok", "security updates until 2032-05-31"},
		{"arch", "", "ok", "no end date known"},
	} {
		got := lifecycleCheck(c.id, c.version)
		if got.Name != "os_updates" || got.Status != c.status || !strings.Contains(got.Detail, c.words) {
			t.Errorf("%s %s: %+v", c.id, c.version, got)
		}
	}
}

// Diagnose reports one os_updates line, next to the os line.
func TestRunReportsOSUpdates(t *testing.T) {
	defer func(f func() time.Time) { now = f }(now)
	now = func() time.Time { return day("2026-11-19") }
	r := Run(context.Background(), fakeRoot(t, "ID=debian\nVERSION_ID=\"12\"\n"), "wss://127.0.0.1:1/")
	n := 0
	for _, c := range r.Checks {
		if c.Name == "os_updates" {
			n++
			if c.Status != "warn" || !strings.Contains(c.Detail, "Debian LTS") {
				t.Errorf("debian 12: %+v", c)
			}
		}
	}
	if n != 1 {
		t.Fatalf("want one os_updates check, got %d: %+v", n, r.Checks)
	}
}
