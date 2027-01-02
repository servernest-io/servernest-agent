// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"time"

	"os"
	"path/filepath"
	"servernest.io/agent/internal/helper"
	"servernest.io/agent/internal/ops"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// Resource use, sent as agent.metrics about once a minute. Everything is read
// from /proc and statfs as the unprivileged agent user; nothing is changed.

type diskUse struct {
	Mount   string `json:"mount"`
	FS      string `json:"fs"`
	TotalMB int64  `json:"total_mb"`
	UsedMB  int64  `json:"used_mb"`
	// Inodes run out on servers with many small files (sessions, caches) before space does.
	InodesPct float64 `json:"inodes_pct"`
}

type metrics struct {
	CPUPct      float64   `json:"cpu_pct"` // busy share of all CPUs since the last sample, -1 on the first
	IOWaitPct   float64   `json:"iowait_pct"`
	Load        []float64 `json:"load"` // 1, 5, 15 minutes
	CPUs        int       `json:"cpus"`
	MemTotalMB  int64     `json:"mem_total_mb"`
	MemUsedMB   int64     `json:"mem_used_mb"` // total minus available (cache that can be freed counts as free)
	SwapTotalMB int64     `json:"swap_total_mb"`
	SwapUsedMB  int64     `json:"swap_used_mb"`
	Disks       []diskUse `json:"disks"` // fullest first
	Uptime      int64     `json:"uptime_seconds"`
	// RebootRequired: updates are waiting for a restart (same signals as the health check).
	RebootRequired bool `json:"reboot_required"`
	// Per-app usage from the root helper (when it wrote a fresh sample).
	Apps []helper.AppStat `json:"apps,omitempty"`
	DB   *helper.DBStat   `json:"db,omitempty"`
	// Recent "check for new commits" results from the helper. Sent for a few minutes each, so one
	// lost message doesn't lose a result; ServerNest ignores the ones it already has.
	GitPolls []helper.GitPollResult `json:"git_polls,omitempty"`
	// Website file alerts (#204) from the helper, sent for a few minutes each like GitPolls.
	FileAlerts []helper.FileAlert `json:"file_alerts,omitempty"`
	// SSH keys that appeared or went away (#220), from the helper, sent for a few minutes each like FileAlerts.
	SSHKeyChanges []helper.SSHKeyChange `json:"ssh_key_changes,omitempty"`

	// Network and disk speed since the last sample (all -1 on the first): totals, then per device.
	NetRxBps      int64      `json:"net_rx_bps"`
	NetTxBps      int64      `json:"net_tx_bps"`
	Nets          []netRate  `json:"nets,omitempty"`
	DiskReadBps   int64      `json:"disk_read_bps"`
	DiskWriteBps  int64      `json:"disk_write_bps"`
	DiskReadIOPS  float64    `json:"disk_read_iops"`
	DiskWriteIOPS float64    `json:"disk_write_iops"`
	DiskIO        []diskRate `json:"disk_io,omitempty"`
	// NVIDIA graphics cards; left out on servers without one.
	GPUs []gpuInfo `json:"gpus,omitempty"`
	// Installed versions of watched software, for urgent security fixes. Only after a change,
	// and every few hours (see packages.go).
	Packages *packageReport `json:"packages,omitempty"`
	// Docker or Podman containers (#165), read by the helper; left out on servers without a container engine.
	Containers *helper.ContainerReport `json:"containers,omitempty"`
	// Software RAID arrays from /proc/mdstat; left out on servers without one.
	Raid []raidArray `json:"raid,omitempty"`
	// Disk health from the helper (smartctl), sent when it has a new reading and every 10 minutes.
	DiskHealth *helper.DiskReport `json:"disk_health,omitempty"`
	// Self-hosted apps on localhost (#198): n8n, Nextcloud, Uptime Kuma, Qdrant, pgvector; left out on servers without one.
	SelfHosted []selfHostedApp `json:"self_hosted,omitempty"`
	// AI model servers on localhost (#167): Ollama, vLLM, llama.cpp; left out on servers without one.
	ModelServers []modelServer `json:"model_servers,omitempty"`
}

const (
	diskHealthResend = 10 * time.Minute
	diskHealthMaxAge = 2 * time.Hour // the helper reads every 30 minutes; older means it stopped
)

// gitPollResend is how long one check result is included in the metrics.
const gitPollResend = 10 * time.Minute

// fileAlertResend is how long one website file alert is included in the metrics (ServerNest ignores repeats).
const fileAlertResend = 15 * time.Minute

// Real filesystems; pseudo ones (proc, tmpfs, overlay, squashfs of snaps…) are skipped.
var diskFS = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true,
	"f2fs": true, "jfs": true, "reiserfs": true, "vfat": true, "nfs": true, "nfs4": true, "cifs": true}

// rootOnlyFS are counted only as the root filesystem: a server that runs in a container (some VPS types,
// the lab's test servers) has its own disk on an overlay "/", while Docker's many overlay mounts elsewhere
// would count the same disk again.
var rootOnlyFS = map[string]bool{"overlay": true}

type sampler struct {
	root           string // "" on a real server; tests use a fake /proc
	statfs         func(path string, st *syscall.Statfs_t) error
	appStats       string // the helper's stats file
	gitPolls       string // the helper's "check for new commits" results
	fileAlerts     string // the helper's website file alerts
	sshKeys        string // the helper's SSH key changes
	now            func() time.Time
	newestKernel   func() string
	lastBusy, last uint64
	lastIO         uint64
	lastIOCounters *ioCounters
	gpu            *gpuReader        // nil: no graphics card check (tests)
	pkgs           *pkgReader        // nil: no package versions (tests)
	selfHosted     *selfHostedReader // nil: no self-hosted app check (tests)
	models         *modelReader      // nil: no model server check (tests)
	diskHealth     string            // the helper's disk health file
	diskAt         time.Time         // the reading sent last, and when
	diskSent       time.Time
}

func newSampler() *sampler {
	return &sampler{statfs: syscall.Statfs, appStats: helper.StatsFile, gitPolls: helper.GitPollFile, fileAlerts: helper.FileAlertsFile, sshKeys: helper.SSHKeyChangesFile, diskHealth: helper.DiskHealthFile, now: time.Now, newestKernel: ops.NewestBootKernel, gpu: newGPUReader(), pkgs: newPkgReader(), selfHosted: newSelfHostedReader(), models: newModelReader()}
}

// helperData is what the helper wrote for the agent: app usage, the database, containers and self-hosted app checks.
type helperData struct {
	At         time.Time                `json:"at"`
	Apps       []helper.AppStat         `json:"apps"`
	DB         *helper.DBStat           `json:"db"`
	Containers *helper.ContainerReport  `json:"containers"`
	SelfHosted *helper.SelfHostedReport `json:"self_hosted"`
}

// helperStats reads the helper's latest sample; nothing if it is missing or older than 3 minutes.
func (s *sampler) helperStats() helperData {
	if s.appStats == "" {
		return helperData{}
	}
	f, err := os.Open(s.appStats)
	if err != nil {
		return helperData{}
	}
	defer f.Close()
	var v helperData
	if json.NewDecoder(io.LimitReader(f, 4<<20)).Decode(&v) != nil || s.now().Sub(v.At) > 3*time.Minute {
		return helperData{}
	}
	if len(v.Apps) > 200 {
		v.Apps = v.Apps[:200]
	}
	if v.Containers != nil && len(v.Containers.Containers) > 200 {
		v.Containers.Containers = v.Containers.Containers[:200]
	}
	return v
}

func (s *sampler) read(p string) string {
	b, err := os.ReadFile(filepath.Join(s.root, p))
	if err != nil || len(b) > 4<<20 {
		return ""
	}
	return string(b)
}

func (s *sampler) sample(ctx context.Context) metrics {
	m := metrics{CPUPct: -1, IOWaitPct: -1, Load: []float64{}, Disks: []diskUse{}}

	for _, l := range strings.Split(s.read("/proc/stat"), "\n") {
		f := strings.Fields(l)
		if len(f) >= 5 && f[0] == "cpu" {
			var total, idle, iowait uint64
			for i, v := range f[1:] {
				n, _ := strconv.ParseUint(v, 10, 64)
				if i >= 8 { // guest time is already counted in user time
					break
				}
				total += n
				if i == 3 {
					idle = n
				}
				if i == 4 {
					iowait = n
				}
			}
			busy := total - idle - iowait
			if s.last > 0 && total > s.last && busy >= s.lastBusy {
				dt := float64(total - s.last)
				m.CPUPct = round1(100 * float64(busy-s.lastBusy) / dt)
				if iowait >= s.lastIO {
					m.IOWaitPct = round1(100 * float64(iowait-s.lastIO) / dt)
				}
			}
			s.last, s.lastBusy, s.lastIO = total, busy, iowait
		} else if len(f) > 0 && strings.HasPrefix(f[0], "cpu") {
			m.CPUs++
		}
	}

	if f := strings.Fields(s.read("/proc/loadavg")); len(f) >= 3 {
		for _, v := range f[:3] {
			n, _ := strconv.ParseFloat(v, 64)
			m.Load = append(m.Load, n)
		}
	}

	mem := map[string]int64{}
	for _, l := range strings.Split(s.read("/proc/meminfo"), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 {
			n, _ := strconv.ParseInt(f[1], 10, 64)
			mem[strings.TrimSuffix(f[0], ":")] = n / 1024
		}
	}
	m.MemTotalMB = mem["MemTotal"]
	if avail, ok := mem["MemAvailable"]; ok && m.MemTotalMB >= avail {
		m.MemUsedMB = m.MemTotalMB - avail
	}
	m.SwapTotalMB = mem["SwapTotal"]
	if m.SwapTotalMB >= mem["SwapFree"] {
		m.SwapUsedMB = m.SwapTotalMB - mem["SwapFree"]
	}

	if f := strings.Fields(s.read("/proc/uptime")); len(f) > 0 {
		u, _ := strconv.ParseFloat(f[0], 64)
		m.Uptime = int64(u)
	}

	m.RebootRequired = s.rebootRequired()
	m.Disks = s.disks()
	h := s.helperStats()
	m.Apps, m.DB, m.Containers = h.Apps, h.DB, h.Containers
	m.GitPolls = s.recentGitPolls()
	if s.fileAlerts != "" {
		m.FileAlerts = helper.ReadFileAlerts(s.fileAlerts, s.now(), fileAlertResend)
	}
	if s.sshKeys != "" {
		m.SSHKeyChanges = helper.ReadSSHKeyChanges(s.sshKeys, s.now(), fileAlertResend)
	}
	s.ioRates(&m)
	m.GPUs = s.gpu.read()
	m.Packages = s.pkgs.read()
	m.Raid = s.raid()
	m.DiskHealth = s.helperDiskHealth()
	m.SelfHosted = s.selfHosted.read(ctx, h.SelfHosted)
	m.ModelServers = s.models.read()
	return m
}

// helperDiskHealth is the helper's latest disk reading when it is new, or every 10 minutes so one
// lost message doesn't hide a problem for long. Nothing when the file is missing or stale.
func (s *sampler) helperDiskHealth() *helper.DiskReport {
	if s.diskHealth == "" {
		return nil
	}
	f, err := os.Open(s.diskHealth)
	if err != nil {
		return nil
	}
	defer f.Close()
	var r helper.DiskReport
	if json.NewDecoder(io.LimitReader(f, 256<<10)).Decode(&r) != nil || r.At.IsZero() || s.now().Sub(r.At) > diskHealthMaxAge {
		return nil
	}
	now := s.now()
	if r.At.Equal(s.diskAt) && now.Sub(s.diskSent) < diskHealthResend {
		return nil
	}
	if len(r.Disks) > 24 {
		r.Disks = r.Disks[:24]
	}
	s.diskAt, s.diskSent = r.At, now
	return &r
}

// recentGitPolls are the checks from the last few minutes.
func (s *sampler) recentGitPolls() []helper.GitPollResult {
	if s.gitPolls == "" {
		return nil
	}
	var out []helper.GitPollResult
	for _, r := range helper.ReadGitPolls(s.gitPolls) {
		if age := s.now().Sub(r.CheckedAt); age >= -time.Minute && age < gitPollResend {
			out = append(out, r)
		}
	}
	return out
}

// rebootRequired is true when Debian/Ubuntu flagged a restart or a newer kernel is installed.
func (s *sampler) rebootRequired() bool {
	if _, err := os.Stat(filepath.Join(s.root, "/var/run/reboot-required")); err == nil {
		return true
	}
	running := strings.TrimSpace(s.read("/proc/sys/kernel/osrelease"))
	if running == "" || s.newestKernel == nil {
		return false
	}
	newest := s.newestKernel()
	return newest != "" && newest != running
}

func (s *sampler) disks() []diskUse {
	out := []diskUse{}
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(s.read("/proc/self/mounts")))
	for sc.Scan() && len(out) < 20 {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || !(diskFS[f[2]] || f[1] == "/" && rootOnlyFS[f[2]]) || seen[f[0]] {
			continue // the same device mounted twice (bind mounts) counts once
		}
		mount := strings.ReplaceAll(f[1], `\040`, " ")
		if len(mount) > 200 {
			continue
		}
		var st syscall.Statfs_t
		if s.statfs(mount, &st) != nil || st.Blocks == 0 {
			continue
		}
		seen[f[0]] = true
		bs := uint64(st.Bsize) // #nosec G115 -- disk and file sizes, never negative and far below the type limit
		// Like df: the space reserved for root doesn't count, so 100 % means apps can't write any more.
		used := st.Blocks - st.Bfree
		d := diskUse{Mount: mount, FS: f[2], TotalMB: int64((used + st.Bavail) * bs >> 20), UsedMB: int64(used * bs >> 20)}
		if st.Files > 0 && st.Files >= st.Ffree {
			d.InodesPct = round1(100 * float64(st.Files-st.Ffree) / float64(st.Files))
		}
		out = append(out, d)
	}
	sort.SliceStable(out, func(i, j int) bool { return usedPct(out[i]) > usedPct(out[j]) })
	return out
}

func usedPct(d diskUse) float64 {
	if d.TotalMB == 0 {
		return 0
	}
	return float64(d.UsedMB) / float64(d.TotalMB)
}

func round1(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		v = 100
	}
	return float64(int64(v*10+0.5)) / 10
}
