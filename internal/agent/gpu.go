// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"context"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// NVIDIA graphics cards, read with nvidia-smi (read-only, no root needed). Servers without
// nvidia-smi pay nothing: the lookup happens once and its "not found" is remembered.

type gpuProcess struct {
	PID      int    `json:"pid"`
	Name     string `json:"name"`
	MemoryMB int64  `json:"memory_mb"`
}

// gpuInfo is one card. Pointer fields are null when the card doesn't report them.
type gpuInfo struct {
	Index        int          `json:"index"`
	UUID         string       `json:"uuid"`
	Name         string       `json:"name"`
	Driver       string       `json:"driver"`
	CUDA         string       `json:"cuda,omitempty"`
	UtilPct      *float64     `json:"util_pct"`
	MemUtilPct   *float64     `json:"mem_util_pct"` // memory controller busy share
	MemTotalMB   *int64       `json:"mem_total_mb"`
	MemUsedMB    *int64       `json:"mem_used_mb"`
	TempC        *float64     `json:"temp_c"`
	FanPct       *float64     `json:"fan_pct"`
	PowerW       *float64     `json:"power_w"`
	PowerLimitW  *float64     `json:"power_limit_w"`
	ClockMHz     *int64       `json:"clock_mhz"`
	ClockMaxMHz  *int64       `json:"clock_max_mhz"`
	PCIeGen      *int64       `json:"pcie_gen"`
	PCIeGenMax   *int64       `json:"pcie_gen_max"`
	PCIeWidth    *int64       `json:"pcie_width"`
	PCIeWidthMax *int64       `json:"pcie_width_max"`
	Throttle     []string     `json:"throttle,omitempty"` // why the card runs slower right now
	Processes    []gpuProcess `json:"processes,omitempty"`
}

const (
	gpuTimeout      = 5 * time.Second // the agent has a small CPU share; nvidia-smi can be slow to start
	gpuRetryAfter   = 10 * time.Minute
	maxGPUs         = 16
	maxGPUProcesses = 32
)

// gpuFields are queried in this order. The throttle field was renamed in newer drivers; both are tried.
var gpuFields = "index,uuid,name,driver_version,utilization.gpu,utilization.memory,memory.total,memory.used,temperature.gpu,fan.speed,power.draw,power.limit,clocks.sm,clocks.max.sm,pcie.link.gen.current,pcie.link.gen.max,pcie.link.width.current,pcie.link.width.max,"

var gpuThrottleFields = []string{"clocks_throttle_reasons.active", "clocks_event_reasons.active"}

// Throttle reason bits that mean the card is held back (idle and app clock settings are normal).
var gpuThrottleBits = []struct {
	bit  uint64
	name string
}{{0x4, "power_cap"}, {0x8, "hw_slowdown"}, {0x20, "thermal"}, {0x40, "thermal"}, {0x80, "power_brake"}}

var cudaRe = regexp.MustCompile(`CUDA Version:\s*([0-9]+\.[0-9]+)`)

type gpuReader struct {
	lookPath func(string) (string, error)
	run      func(ctx context.Context, name string, args ...string) ([]byte, error)
	now      func() time.Time

	looked     bool
	path       string // "" when nvidia-smi is not installed
	field      int    // index into gpuThrottleFields that works
	failedAt   time.Time
	cuda       string
	cudaDriver string // the driver version cuda was read for
}

func newGPUReader() *gpuReader {
	return &gpuReader{lookPath: exec.LookPath, now: time.Now, run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- fixed nvidia-smi path and arguments
		cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed nvidia-smi path and arguments
		cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
		return cmd.Output()
	}}
}

func (g *gpuReader) exec(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), gpuTimeout)
	defer cancel()
	return g.run(ctx, g.path, args...)
}

// read returns the cards, or nil on servers without NVIDIA cards.
func (g *gpuReader) read() []gpuInfo {
	if g == nil {
		return nil
	}
	if !g.looked {
		g.looked = true
		if p, err := g.lookPath("nvidia-smi"); err == nil {
			g.path = p
		}
	}
	if g.path == "" || (!g.failedAt.IsZero() && g.now().Sub(g.failedAt) < gpuRetryAfter) {
		return nil
	}
	var out []byte
	var err error
	for i := g.field; i < len(gpuThrottleFields); i++ {
		out, err = g.exec("--query-gpu="+gpuFields+gpuThrottleFields[i], "--format=csv,noheader,nounits")
		if err == nil {
			g.field = i
			break
		}
	}
	if err != nil {
		// No driver loaded, or the card is gone. Try again later, not every minute.
		g.failedAt, g.field = g.now(), 0
		return nil
	}
	g.failedAt = time.Time{}
	gpus := parseGPUs(string(out))
	if len(gpus) == 0 {
		return nil
	}
	if gpus[0].Driver != g.cudaDriver {
		g.cudaDriver, g.cuda = gpus[0].Driver, ""
		if b, err := g.exec(); err == nil {
			if m := cudaRe.FindStringSubmatch(string(b)); m != nil {
				g.cuda = m[1]
			}
		}
	}
	byUUID := map[string]int{}
	for i := range gpus {
		gpus[i].CUDA = g.cuda
		byUUID[gpus[i].UUID] = i
	}
	if b, err := g.exec("--query-compute-apps=gpu_uuid,pid,process_name,used_memory", "--format=csv,noheader,nounits"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := splitCSV(l)
			if len(f) < 4 {
				continue
			}
			i, ok := byUUID[f[0]]
			pid, err := strconv.Atoi(f[1])
			if !ok || err != nil || len(gpus[i].Processes) >= maxGPUProcesses {
				continue
			}
			// A process name may hold commas; the memory is always the last field.
			p := gpuProcess{PID: pid, Name: cleanProcName(strings.Join(f[2:len(f)-1], ","))}
			if v := gpuInt(f[len(f)-1]); v != nil {
				p.MemoryMB = *v
			}
			gpus[i].Processes = append(gpus[i].Processes, p)
		}
	}
	return gpus
}

func splitCSV(l string) []string {
	if strings.TrimSpace(l) == "" {
		return nil
	}
	f := strings.Split(l, ",")
	for i := range f {
		f[i] = strings.TrimSpace(f[i])
	}
	return f
}

// cleanProcName keeps the program name, short and printable.
func cleanProcName(s string) string {
	return cleanText(filepath.Base(s), 64)
}

func gpuMissing(s string) bool {
	return s == "" || strings.HasPrefix(s, "[") || s == "N/A"
}

func gpuFloat(s string) *float64 {
	if gpuMissing(s) {
		return nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 {
		return nil
	}
	v = roundN(v)
	return &v
}

func gpuInt(s string) *int64 {
	if gpuMissing(s) {
		return nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 {
		return nil
	}
	n := int64(v + 0.5)
	return &n
}

func parseGPUs(out string) []gpuInfo {
	var gpus []gpuInfo
	for _, l := range strings.Split(out, "\n") {
		f := splitCSV(l)
		if len(f) < 19 || len(gpus) >= maxGPUs {
			continue
		}
		idx, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		g := gpuInfo{Index: idx, UUID: f[1], Name: cleanText(f[2], 96), Driver: cleanText(f[3], 32),
			UtilPct: gpuFloat(f[4]), MemUtilPct: gpuFloat(f[5]), MemTotalMB: gpuInt(f[6]), MemUsedMB: gpuInt(f[7]),
			TempC: gpuFloat(f[8]), FanPct: gpuFloat(f[9]), PowerW: gpuFloat(f[10]), PowerLimitW: gpuFloat(f[11]),
			ClockMHz: gpuInt(f[12]), ClockMaxMHz: gpuInt(f[13]), PCIeGen: gpuInt(f[14]), PCIeGenMax: gpuInt(f[15]),
			PCIeWidth: gpuInt(f[16]), PCIeWidthMax: gpuInt(f[17])}
		if gpuMissing(g.UUID) {
			g.UUID = ""
		}
		if gpuMissing(g.Driver) {
			g.Driver = ""
		}
		if bits, err := strconv.ParseUint(strings.TrimPrefix(f[18], "0x"), 16, 64); err == nil {
			for _, t := range gpuThrottleBits {
				if bits&t.bit != 0 && (len(g.Throttle) == 0 || g.Throttle[len(g.Throttle)-1] != t.name) {
					g.Throttle = append(g.Throttle, t.name)
				}
			}
		}
		gpus = append(gpus, g)
	}
	return gpus
}

func cleanText(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > max {
		s = s[:max]
	}
	return s
}
