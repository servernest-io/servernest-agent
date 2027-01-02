// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func writeProc(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		_ = os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		if err := os.WriteFile(filepath.Join(root, p), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSampler(t *testing.T) {
	root := t.TempDir()
	mounts := "/dev/sda1 / ext4 rw 0 0\nproc /proc proc rw 0 0\ntmpfs /run tmpfs rw 0 0\n/dev/sdb1 /srv\\040data xfs rw 0 0\n/dev/sda1 /var/bind ext4 rw 0 0\noverlay /var/lib/docker/x overlay rw 0 0\n"
	writeProc(t, root, map[string]string{
		"/proc/stat":        "cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 50 0 50 350 50 0 0 0\ncpu1 50 0 50 350 50 0 0 0\nintr 1\n",
		"/proc/loadavg":     "0.50 0.25 0.10 1/100 1234\n",
		"/proc/meminfo":     "MemTotal:        4096000 kB\nMemFree:          100000 kB\nMemAvailable:    3072000 kB\nSwapTotal:       1024000 kB\nSwapFree:         512000 kB\n",
		"/proc/uptime":      "3600.55 7000.00\n",
		"/proc/self/mounts": mounts,
	})
	s := &sampler{root: root, statfs: func(p string, st *syscall.Statfs_t) error {
		st.Bsize = 4096
		switch p {
		case "/":
			st.Blocks, st.Bfree, st.Bavail, st.Files, st.Ffree = 1000000, 500000, 450000, 1000, 900 // 500k of 950k usable
		case "/srv data":
			st.Blocks, st.Bfree, st.Bavail, st.Files, st.Ffree = 1000000, 100000, 100000, 1000, 100 // 90 %
		default:
			t.Errorf("statfs on %q", p)
		}
		return nil
	}}
	m := s.sample(context.Background())
	if r := m.Disks[1]; r.UsedMB != 1953 || r.TotalMB != 3710 {
		t.Fatalf("root disk like df: %+v", r)
	}
	if m.CPUPct != -1 || m.CPUs != 2 || len(m.Load) != 3 || m.Load[0] != 0.5 {
		t.Fatalf("first sample %+v", m)
	}
	if m.MemTotalMB != 4000 || m.MemUsedMB != 1000 || m.SwapUsedMB != 500 || m.Uptime != 3600 {
		t.Fatalf("memory %+v", m)
	}
	if len(m.Disks) != 2 || m.Disks[0].Mount != "/srv data" || m.Disks[0].InodesPct != 90 || m.Disks[1].Mount != "/" {
		t.Fatalf("disks %+v", m.Disks)
	}
	// 1000 more jiffies: 300 busy, 600 idle, 100 iowait.
	writeProc(t, root, map[string]string{"/proc/stat": "cpu  250 0 250 1300 200 0 0 0 0 0\ncpu0 1\ncpu1 1\n"})
	m = s.sample(context.Background())
	if m.CPUPct != 30 || m.IOWaitPct != 10 {
		t.Fatalf("cpu %v iowait %v", m.CPUPct, m.IOWaitPct)
	}
}

// A server in a container has an overlay "/": that is its disk. Docker's overlay mounts elsewhere still don't count.
func TestSamplerOverlayRoot(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, map[string]string{"/proc/self/mounts": "overlay / overlay rw 0 0\nproc /proc proc rw 0 0\noverlay /var/lib/docker/x/merged overlay rw 0 0\n"})
	s := &sampler{root: root, statfs: func(p string, st *syscall.Statfs_t) error {
		if p != "/" {
			t.Errorf("statfs on %q", p)
		}
		st.Bsize, st.Blocks, st.Bfree, st.Bavail = 4096, 1000000, 500000, 500000
		return nil
	}}
	if d := s.disks(); len(d) != 1 || d[0].Mount != "/" {
		t.Fatalf("disks %+v", d)
	}
}

func TestSamplerAppStats(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "app-stats.json")
	now := time.Date(2026, 11, 8, 10, 0, 0, 0, time.UTC)
	s := &sampler{root: dir, statfs: func(string, *syscall.Statfs_t) error { return nil }, appStats: p, now: func() time.Time { return now }}
	if h := s.helperStats(); h.Apps != nil {
		t.Fatal("apps without a file")
	}
	_ = os.WriteFile(p, []byte(`{"at":"2026-11-08T09:59:00Z","apps":[{"name":"shop","requests":5}],"db":{"connections":3},"self_hosted":{"checks":[{"kind":"n8n","port":5678,"failed_last_hour":2}]}}`), 0o640)
	if h := s.helperStats(); len(h.Apps) != 1 || h.Apps[0].Requests != 5 || h.DB == nil || h.DB.Connections != 3 || h.SelfHosted == nil || len(h.SelfHosted.Checks) != 1 || h.Containers != nil {
		t.Fatalf("helperStats() = %+v", h)
	}
	_ = os.WriteFile(p, []byte(`{"at":"2026-11-08T09:59:00Z","apps":[],"containers":{"engine":"docker","containers":[{"id":"abc123def456","name":"web","state":"running","restarts":0}]}}`), 0o640)
	if h := s.helperStats(); h.Containers == nil || h.Containers.Engine != "docker" || len(h.Containers.Containers) != 1 || h.Containers.Containers[0].Name != "web" || h.SelfHosted != nil {
		t.Fatalf("containers %+v", h.Containers)
	}
	now = now.Add(10 * time.Minute)
	if h := s.helperStats(); h.Apps != nil || h.DB != nil || h.Containers != nil || h.SelfHosted != nil {
		t.Fatal("stale stats used")
	}
}

func TestRecentGitPolls(t *testing.T) {
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	p := filepath.Join(t.TempDir(), "git-poll.json")
	body := `{"at":"2026-11-10T12:00:00Z","apps":[{"name":"new","checked_at":"2026-11-10T11:58:00Z","ok":true,"commit":"` + strings.Repeat("a", 40) + `","changed":true},` +
		`{"name":"old","checked_at":"2026-11-10T11:30:00Z","ok":true,"changed":false}]}`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &sampler{gitPolls: p, now: func() time.Time { return now }}
	got := s.recentGitPolls()
	if len(got) != 1 || got[0].Name != "new" || !got[0].Changed {
		t.Fatalf("only recent results are sent: %+v", got)
	}
	s.gitPolls = filepath.Join(t.TempDir(), "missing.json")
	if s.recentGitPolls() != nil {
		t.Fatal("no file, nothing sent")
	}
}
