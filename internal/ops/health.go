// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package ops

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Check is one line of the health report.
type Check struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // ok | warn | fail
	Message string `json:"message"`
}

// Health is the output of system.health.check (read-only).
type Health struct {
	Status        string     `json:"status"` // worst of the checks
	UptimeSeconds int64      `json:"uptime_seconds"`
	Load          [3]float64 `json:"load"`
	CPUs          int        `json:"cpus"`
	MemoryTotalMB int64      `json:"memory_total_mb"`
	MemoryAvailMB int64      `json:"memory_available_mb"`
	DiskTotalMB   int64      `json:"disk_total_mb"`
	DiskFreeMB    int64      `json:"disk_free_mb"`
	FailedUnits   []string   `json:"failed_units"`
	ClockSynced   *bool      `json:"clock_synced"`
	NTPEnabled    *bool      `json:"ntp_enabled"`
	TimeService   string     `json:"time_service"` // systemd-timesyncd | chrony | ntp | ""
	Timezone      string     `json:"timezone"`
	UTCOffset     string     `json:"utc_offset"`
	Kernel        string     `json:"kernel"`
	RebootNeeded  bool       `json:"reboot_required"`
	RebootPkgs    []string   `json:"reboot_packages"`
	CertExpiresAt time.Time  `json:"certificate_expires_at"`
	Checks        []Check    `json:"checks"`
}

// HealthDeps lets tests replace system access.
type HealthDeps struct {
	ReadFile func(string) ([]byte, error)
	Statfs   func(string) (total, free int64, err error)
	Run      func(ctx context.Context, name string, args ...string) (string, error)
	// NewestKernel returns the release of the most recently installed kernel in /boot.
	NewestKernel func() string
	CertExpiry   time.Time
	Now          func() time.Time
}

// SystemDeps reads the real system. Commands run with fixed arguments, never through a shell.
func SystemDeps(certExpiry time.Time) HealthDeps {
	return HealthDeps{
		ReadFile: os.ReadFile,
		Statfs: func(p string) (int64, int64, error) {
			var st syscall.Statfs_t
			if err := syscall.Statfs(p, &st); err != nil {
				return 0, 0, err
			}
			bs := int64(st.Bsize)
			return int64(st.Blocks) * bs >> 20, int64(st.Bavail) * bs >> 20, nil // #nosec G115 -- disk and file sizes, never negative and far below the type limit
		},
		Run: func(ctx context.Context, name string, args ...string) (string, error) {
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- runs a program with an argument list and no shell; callers pass fixed program names
			cmd := exec.CommandContext(cctx, name, args...) // #nosec G204 -- runs a program with an argument list and no shell; callers pass fixed program names
			cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
			out, err := cmd.Output()
			if len(out) > 64<<10 {
				out = out[:64<<10]
			}
			return string(out), err
		},
		NewestKernel: newestBootKernel,
		CertExpiry:   certExpiry,
		Now:          time.Now,
	}
}

// newestBootKernel finds the newest /boot/vmlinuz-* by modification time. Rescue images are not kernels the server boots normally.
func newestBootKernel() string {
	entries, err := os.ReadDir("/boot")
	if err != nil {
		return ""
	}
	var best string
	var bestTime time.Time
	for _, e := range entries {
		name, ok := strings.CutPrefix(e.Name(), "vmlinuz-")
		if !ok || e.IsDir() || strings.Contains(name, "-rescue-") {
			continue
		}
		if info, err := e.Info(); err == nil && info.ModTime().After(bestTime) {
			best, bestTime = name, info.ModTime()
		}
	}
	return best
}

var (
	unitRe = regexp.MustCompile(`^[A-Za-z0-9@._:\-]{1,128}$`)
	tzRe   = regexp.MustCompile(`^[A-Za-z0-9_+\-]{1,32}(/[A-Za-z0-9_+\-]{1,32}){0,2}$`)
	pkgRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9+.\-]{0,100}$`)
	relRe  = regexp.MustCompile(`^[A-Za-z0-9._+\-]{1,64}$`)
)

func svc(name string) string {
	if name == "" {
		return ""
	}
	return " by " + name
}

// HealthCheck collects the report. It changes nothing on the server.
func HealthCheck(ctx context.Context, d HealthDeps) Health {
	h := Health{CPUs: runtime.NumCPU(), FailedUnits: []string{}, CertExpiresAt: d.CertExpiry.UTC()}
	add := func(name, status, msg string) { h.Checks = append(h.Checks, Check{name, status, msg}) }

	if b, err := d.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			v, _ := strconv.ParseFloat(f[0], 64)
			h.UptimeSeconds = int64(v)
		}
	}
	if b, err := d.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		for i := 0; i < 3 && i < len(f); i++ {
			h.Load[i], _ = strconv.ParseFloat(f[i], 64)
		}
		switch {
		case h.Load[0] > float64(h.CPUs)*2:
			add("load", "warn", fmt.Sprintf("High load: %.2f on %d CPUs", h.Load[0], h.CPUs))
		default:
			add("load", "ok", fmt.Sprintf("Load %.2f on %d CPUs", h.Load[0], h.CPUs))
		}
	}
	if b, err := d.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			kb, _ := strconv.ParseInt(f[1], 10, 64)
			switch f[0] {
			case "MemTotal:":
				h.MemoryTotalMB = kb / 1024
			case "MemAvailable:":
				h.MemoryAvailMB = kb / 1024
			}
		}
		if h.MemoryTotalMB > 0 {
			pct := h.MemoryAvailMB * 100 / h.MemoryTotalMB
			if pct < 10 {
				add("memory", "warn", fmt.Sprintf("Low free memory: %d MB (%d%%)", h.MemoryAvailMB, pct))
			} else {
				add("memory", "ok", fmt.Sprintf("%d MB free of %d MB", h.MemoryAvailMB, h.MemoryTotalMB))
			}
		}
	}
	if total, free, err := d.Statfs("/"); err == nil && total > 0 {
		h.DiskTotalMB, h.DiskFreeMB = total, free
		used := 100 - free*100/total
		switch {
		case used >= 95:
			add("disk", "fail", fmt.Sprintf("Disk almost full: %d%% used", used))
		case used >= 85:
			add("disk", "warn", fmt.Sprintf("Disk is filling up: %d%% used", used))
		default:
			add("disk", "ok", fmt.Sprintf("%d%% used, %d MB free", used, free))
		}
	}
	if out, err := d.Run(ctx, "systemctl", "list-units", "--state=failed", "--no-legend", "--plain", "--no-pager"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			if f := strings.Fields(line); len(f) > 0 && unitRe.MatchString(f[0]) && len(h.FailedUnits) < 20 {
				h.FailedUnits = append(h.FailedUnits, f[0])
			}
		}
		if n := len(h.FailedUnits); n > 0 {
			add("services", "warn", fmt.Sprintf("%d service(s) failed: %s", n, strings.Join(h.FailedUnits, ", ")))
		} else {
			add("services", "ok", "No failed services")
		}
	}
	if out, err := d.Run(ctx, "timedatectl", "show", "-p", "Timezone", "-p", "NTP", "-p", "NTPSynchronized"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
			switch k {
			case "Timezone":
				if tzRe.MatchString(v) {
					h.Timezone = v
				}
			case "NTP":
				b := v == "yes"
				h.NTPEnabled = &b
			case "NTPSynchronized":
				b := v == "yes"
				h.ClockSynced = &b
			}
		}
	}
	if out, err := d.Run(ctx, "systemctl", "is-active", "systemd-timesyncd", "chrony", "ntp"); out != "" || err == nil {
		for i, state := range strings.Split(strings.TrimSpace(out), "\n") {
			if strings.TrimSpace(state) == "active" && i < 3 {
				h.TimeService = []string{"systemd-timesyncd", "chrony", "ntp"}[i]
				break
			}
		}
	}
	if h.Timezone != "" {
		if loc, err := time.LoadLocation(h.Timezone); err == nil {
			h.UTCOffset = d.Now().In(loc).Format("-07:00")
		}
	}
	if h.ClockSynced != nil {
		zone := ""
		if h.Timezone != "" {
			zone = fmt.Sprintf(" Timezone %s (UTC%s).", h.Timezone, h.UTCOffset)
		}
		switch {
		case *h.ClockSynced:
			add("clock", "ok", "Clock is synchronized"+svc(h.TimeService)+"."+zone)
		case h.NTPEnabled != nil && !*h.NTPEnabled:
			add("clock", "warn", "Time sync (NTP) is turned off, so the clock can drift."+zone)
		default:
			add("clock", "warn", "Time sync is on but the clock is not synchronized yet (check that NTP servers are reachable)."+zone)
		}
	}

	// Reboot needed? Debian/Ubuntu create this file after kernel or core library updates.
	if b, err := d.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		if r := strings.TrimSpace(string(b)); relRe.MatchString(r) {
			h.Kernel = r
		}
	}
	h.RebootPkgs = []string{}
	if _, err := d.ReadFile("/var/run/reboot-required"); err == nil {
		h.RebootNeeded = true
		if b, err := d.ReadFile("/var/run/reboot-required.pkgs"); err == nil {
			seen := map[string]bool{}
			for _, p := range strings.Fields(string(b)) {
				if pkgRe.MatchString(p) && !seen[p] && len(h.RebootPkgs) < 20 {
					seen[p] = true
					h.RebootPkgs = append(h.RebootPkgs, p)
				}
			}
		}
	}
	// A newer kernel was installed than the one running.
	if h.Kernel != "" && d.NewestKernel != nil {
		if newest := d.NewestKernel(); relRe.MatchString(newest) && newest != h.Kernel {
			h.RebootNeeded = true
			h.RebootPkgs = append(h.RebootPkgs, "kernel "+newest)
		}
	}
	if h.RebootNeeded {
		msg := "A restart is needed to finish installing updates"
		if len(h.RebootPkgs) > 0 {
			msg += " (" + strings.Join(h.RebootPkgs, ", ") + ")"
		}
		add("reboot", "warn", msg+".")
	} else {
		add("reboot", "ok", "No restart needed")
	}

	if !d.CertExpiry.IsZero() {
		left := d.CertExpiry.Sub(d.Now())
		if left < 7*24*time.Hour {
			add("certificate", "warn", fmt.Sprintf("Agent certificate expires in %d days", int(left.Hours()/24)))
		} else {
			add("certificate", "ok", fmt.Sprintf("Agent certificate valid for %d days", int(left.Hours()/24)))
		}
	}

	h.Status = "ok"
	for _, c := range h.Checks {
		if c.Status == "fail" || (c.Status == "warn" && h.Status == "ok") {
			h.Status = c.Status
		}
	}
	return h
}

// NewestBootKernel returns the most recently installed kernel, for the once-a-minute metrics.
func NewestBootKernel() string { return newestBootKernel() }
