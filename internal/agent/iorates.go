// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Network and disk speed: byte and request counters from /proc/net/dev and /proc/diskstats,
// turned into per-second rates between two samples. The first sample has no rates.

type netRate struct {
	Name  string `json:"name"`
	RxBps int64  `json:"rx_bps"` // bytes received per second
	TxBps int64  `json:"tx_bps"` // bytes sent per second
}

type diskRate struct {
	Name      string  `json:"name"`
	ReadBps   int64   `json:"read_bps"`
	WriteBps  int64   `json:"write_bps"`
	ReadIOPS  float64 `json:"read_iops"`
	WriteIOPS float64 `json:"write_iops"`
}

// ioCounters is one reading of every counter, kept until the next sample.
type ioCounters struct {
	at   time.Time
	net  map[string][2]uint64 // rx bytes, tx bytes
	disk map[string][4]uint64 // read sectors, write sectors, reads, writes
}

// Virtual interfaces of containers, bridges and VMs; their traffic is already counted on the real ones.
var skipNetPrefixes = []string{"veth", "docker", "br-", "virbr", "cni", "flannel", "podman", "vnet", "tap"}

// Devices that are not disks, or that only re-count traffic of the disks below them (LVM, RAID).
var skipDiskPrefixes = []string{"loop", "ram", "zram", "sr", "fd", "nbd", "dm-", "md"}

const maxIODevices = 32

func skipNet(name string) bool {
	if name == "lo" {
		return true
	}
	for _, p := range skipNetPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func (s *sampler) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *sampler) readNet() map[string][2]uint64 {
	out := map[string][2]uint64{}
	for _, l := range strings.Split(s.read("/proc/net/dev"), "\n") {
		name, rest, ok := strings.Cut(l, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "" || skipNet(name) || len(out) >= maxIODevices {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 9 {
			continue
		}
		rx, err1 := strconv.ParseUint(f[0], 10, 64)
		tx, err2 := strconv.ParseUint(f[8], 10, 64)
		if err1 == nil && err2 == nil {
			out[name] = [2]uint64{rx, tx}
		}
	}
	return out
}

// wholeDisks lists /sys/block, which holds whole disks only (no partitions). nil if it can't be read.
func (s *sampler) wholeDisks() map[string]bool {
	ents, err := os.ReadDir(filepath.Join(s.root, "/sys/block"))
	if err != nil || len(ents) == 0 {
		return nil
	}
	out := map[string]bool{}
	for _, e := range ents {
		out[e.Name()] = true
	}
	return out
}

func (s *sampler) readDisks() map[string][4]uint64 {
	type row struct {
		name string
		v    [4]uint64
	}
	var rows []row
	names := map[string]bool{}
	for _, l := range strings.Split(s.read("/proc/diskstats"), "\n") {
		f := strings.Fields(l)
		if len(f) < 10 {
			continue
		}
		var v [4]uint64
		ok := true
		for i, idx := range []int{5, 9, 3, 7} { // sectors read, sectors written, reads, writes
			n, err := strconv.ParseUint(f[idx], 10, 64)
			if err != nil {
				ok = false
				break
			}
			v[i] = n
		}
		if ok {
			rows = append(rows, row{f[2], v})
			names[f[2]] = true
		}
	}
	whole := s.wholeDisks()
	out := map[string][4]uint64{}
	for _, r := range rows {
		if len(out) >= maxIODevices || skipDisk(r.name) {
			continue
		}
		if whole != nil {
			if !whole[r.name] {
				continue
			}
		} else if isPartition(r.name, names) {
			continue
		}
		out[r.name] = r.v
	}
	return out
}

func skipDisk(name string) bool {
	for _, p := range skipDiskPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// isPartition guesses from the name when /sys/block is not readable: sda1 of sda, nvme0n1p2 of nvme0n1.
func isPartition(name string, all map[string]bool) bool {
	base := strings.TrimRight(name, "0123456789")
	if base == name || base == "" {
		return false
	}
	if all[base] {
		return true
	}
	return strings.HasSuffix(base, "p") && all[strings.TrimSuffix(base, "p")]
}

// ioRates fills the network and disk speed fields. Counters that went backwards (a reset) are skipped.
func (s *sampler) ioRates(m *metrics) {
	cur := ioCounters{at: s.clock(), net: s.readNet(), disk: s.readDisks()}
	prev := s.lastIOCounters
	s.lastIOCounters = &cur
	m.NetRxBps, m.NetTxBps, m.DiskReadBps, m.DiskWriteBps, m.DiskReadIOPS, m.DiskWriteIOPS = -1, -1, -1, -1, -1, -1
	if prev == nil {
		return
	}
	dt := cur.at.Sub(prev.at).Seconds()
	if dt < 1 {
		return
	}
	perSec := func(a, b uint64) (float64, bool) {
		if b < a {
			return 0, false
		}
		return float64(b-a) / dt, true
	}

	m.NetRxBps, m.NetTxBps = 0, 0
	for name, c := range cur.net {
		p, ok := prev.net[name]
		if !ok {
			continue
		}
		rx, ok1 := perSec(p[0], c[0])
		tx, ok2 := perSec(p[1], c[1])
		if !ok1 || !ok2 {
			continue
		}
		r := netRate{Name: name, RxBps: int64(math.Round(rx)), TxBps: int64(math.Round(tx))}
		m.Nets = append(m.Nets, r)
		m.NetRxBps += r.RxBps
		m.NetTxBps += r.TxBps
	}
	sort.Slice(m.Nets, func(i, j int) bool { return m.Nets[i].Name < m.Nets[j].Name })

	m.DiskReadBps, m.DiskWriteBps, m.DiskReadIOPS, m.DiskWriteIOPS = 0, 0, 0, 0
	for name, c := range cur.disk {
		p, ok := prev.disk[name]
		if !ok {
			continue
		}
		var v [4]float64
		good := true
		for i := range v {
			if v[i], ok = perSec(p[i], c[i]); !ok {
				good = false
			}
		}
		if !good {
			continue
		}
		// /proc/diskstats counts 512-byte sectors on every device.
		r := diskRate{Name: name, ReadBps: int64(math.Round(v[0] * 512)), WriteBps: int64(math.Round(v[1] * 512)),
			ReadIOPS: roundN(v[2]), WriteIOPS: roundN(v[3])}
		m.DiskIO = append(m.DiskIO, r)
		m.DiskReadBps += r.ReadBps
		m.DiskWriteBps += r.WriteBps
		m.DiskReadIOPS += r.ReadIOPS
		m.DiskWriteIOPS += r.WriteIOPS
	}
	m.DiskReadIOPS, m.DiskWriteIOPS = roundN(m.DiskReadIOPS), roundN(m.DiskWriteIOPS)
	sort.Slice(m.DiskIO, func(i, j int) bool { return m.DiskIO[i].Name < m.DiskIO[j].Name })
}

// roundN rounds to one decimal without the 0–100 limit of round1.
func roundN(v float64) float64 {
	return math.Round(v*10) / 10
}
