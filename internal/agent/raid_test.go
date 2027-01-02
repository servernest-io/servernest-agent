// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseMdstat(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "mdstat-degraded.txt"))
	if err != nil {
		t.Fatal(err)
	}
	want := []raidArray{
		{Name: "md2", Level: "raid5", Active: true, Disks: 3, Working: 2, Members: []string{"sdd1", "sdc1", "sdb1"}, Action: "recovery", ProgressPct: 12.6, FinishMin: 127.5},
		{Name: "md1", Level: "raid1", Active: true, Disks: 2, Working: 1, Members: []string{"sdb2", "sda2"}, Failed: []string{"sdb2"}},
		{Name: "md0", Level: "raid1", Active: true, Disks: 2, Working: 2, Members: []string{"sdb3", "sda3", "sdc3"}, Spares: 1, Action: "resync", ProgressPct: -1},
		{Name: "md3", Level: "raid0", Active: true, Working: 2, Members: []string{"sde1", "sdf1"}},
		{Name: "md127", Active: false, Members: []string{"sdg"}, Spares: 1},
	}
	if got := parseMdstat(string(b)); !reflect.DeepEqual(got, want) {
		t.Errorf("parseMdstat =\n%+v\nwant\n%+v", got, want)
	}
	for _, s := range []string{"", "Personalities : \nunused devices: <none>\n", "garbage\n\n  [2/1] [U_]\n"} {
		if got := parseMdstat(s); len(got) != 0 {
			t.Errorf("parseMdstat(%q) = %+v, want none", s, got)
		}
	}
	many := strings.Repeat("md1 : active raid1 sda1[0]\n      1 blocks [1/1] [U]\n\n", 50)
	if got := parseMdstat(many); len(got) != maxRaidArrays {
		t.Errorf("kept %d arrays, want %d", len(got), maxRaidArrays)
	}
}

func FuzzParseMdstat(f *testing.F) {
	b, err := os.ReadFile(filepath.Join("testdata", "mdstat-degraded.txt"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(string(b))
	f.Add("md0 : active raid1 sda1[0](F)(W) sdb1[1]\n [2/1] [_U]\n resync = 100.0% finish=0.1min\n")
	f.Fuzz(func(t *testing.T, s string) {
		arrays := parseMdstat(s)
		if len(arrays) > maxRaidArrays {
			t.Fatalf("%d arrays", len(arrays))
		}
		for _, a := range arrays {
			if !strings.HasPrefix(a.Name, "md") || len(a.Members) > 64 || a.ProgressPct > 100 || a.ProgressPct < -1 || a.Working < 0 || a.Disks < 0 {
				t.Fatalf("array %+v", a)
			}
		}
	})
}

func TestSamplerDiskHealth(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "disk-health.json")
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	s := &sampler{root: dir, diskHealth: file, now: func() time.Time { return now }}
	if s.helperDiskHealth() != nil {
		t.Fatal("report without a file")
	}
	write := func(at time.Time) {
		t.Helper()
		b := `{"at":"` + at.Format(time.RFC3339) + `","state":"ok","version":"7.4","disks":[{"name":"/dev/sda","type":"sat","state":"ok","temp_c":40}]}`
		if err := os.WriteFile(file, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(now.Add(-time.Minute))
	r := s.helperDiskHealth()
	if r == nil || r.State != "ok" || len(r.Disks) != 1 || *r.Disks[0].TempC != 40 {
		t.Fatalf("first read = %+v", r)
	}
	now = now.Add(time.Minute)
	if s.helperDiskHealth() != nil {
		t.Error("the same reading sent again within 10 minutes")
	}
	now = now.Add(diskHealthResend)
	if s.helperDiskHealth() == nil {
		t.Error("not sent again after 10 minutes")
	}
	write(now)
	if s.helperDiskHealth() == nil {
		t.Error("a new reading was not sent")
	}
	now = now.Add(diskHealthMaxAge + time.Minute)
	if s.helperDiskHealth() != nil {
		t.Error("a stale reading was sent")
	}
	if err := os.WriteFile(file, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s.helperDiskHealth() != nil {
		t.Error("bad JSON was sent")
	}
}

func TestSamplerRaid(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, map[string]string{"/proc/mdstat": "md0 : active raid1 sdb1[1] sda1[0]\n      1 blocks [2/2] [UU]\n\nunused devices: <none>\n"})
	s := &sampler{root: root}
	if got := s.raid(); len(got) != 1 || got[0].Name != "md0" || got[0].Working != 2 {
		t.Errorf("raid() = %+v", got)
	}
}
