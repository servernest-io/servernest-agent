// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

const netDev1 = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:   40596     426    0    0    0     0          0         0    40596     426    0    0    0     0       0          0
  eth0: 1000000  423983    0    0    0     0          0         0  500000   74374    0    0    0     0       0          0
docker0:       0       0    0    0    0     0          0         0        0       0    0   49    0     0       0          0
vethab12: 5000 1 0 0 0 0 0 0 5000 1 0 0 0 0 0 0
  eth1: 9000000 1 0 0 0 0 0 0 9000000 1 0 0 0 0 0 0
`

// 60 s later: eth0 got 6 MB and sent 1.2 MB; eth1's counters were reset.
const netDev2 = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:   99999     426    0    0    0     0          0         0    99999     426    0    0    0     0       0          0
  eth0: 7000000  423983    0    0    0     0          0         0 1700000   74374    0    0    0     0       0          0
docker0: 999999 0 0 0 0 0 0 0 999999 0 0 0 0 0 0 0
vethab12: 999999 1 0 0 0 0 0 0 999999 1 0 0 0 0 0 0
  eth1: 10 1 0 0 0 0 0 0 10 1 0 0 0 0 0 0
`

// Real /proc/diskstats layout: major minor name reads merged sectors ms writes merged sectors ms …
const diskStats1 = ` 259       0 nvme0n1 1000 48466 2000000 50233 3000 105414 4000000 744553 0 50592 815096 0 0 0 0 27049 20308
 259       1 nvme0n1p1 790 1570 30741 353 2 0 2 0 0 84 353 0 0 0 0 0 0
   8       0 sda 10 0 100 0 10 0 100 0 0 0 0 0 0 0 0 0 0
   8       1 sda1 10 0 100 0 10 0 100 0 0 0 0 0 0 0 0 0 0
   7       0 loop0 10 0 100 0 0 0 0 0 0 0 0 0 0 0 0 0 0
 253       0 dm-0 10 0 100 0 10 0 100 0 0 0 0 0 0 0 0 0 0
`

// 60 s later: nvme0n1 read 60000 sectors in 600 reads, wrote 120000 sectors in 1200 writes.
const diskStats2 = ` 259       0 nvme0n1 1600 48466 2060000 50233 4200 105414 4120000 744553 0 50592 815096 0 0 0 0 27049 20308
 259       1 nvme0n1p1 9999 1570 9999999 353 2 0 2 0 0 84 353 0 0 0 0 0 0
   8       0 sda 10 0 100 0 10 0 100 0 0 0 0 0 0 0 0 0 0
   8       1 sda1 99 0 99999 0 10 0 100 0 0 0 0 0 0 0 0 0 0
   7       0 loop0 99 0 99999 0 0 0 0 0 0 0 0 0 0 0 0 0 0
 253       0 dm-0 99 0 99999 0 99 0 99999 0 0 0 0 0 0 0 0 0 0
`

func TestIORates(t *testing.T) {
	for _, sysBlock := range []bool{true, false} {
		root := t.TempDir()
		if sysBlock {
			for _, d := range []string{"nvme0n1", "sda", "loop0", "dm-0"} {
				_ = os.MkdirAll(filepath.Join(root, "sys/block", d), 0o755)
			}
		}
		now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
		s := &sampler{root: root, now: func() time.Time { return now }}
		writeProc(t, root, map[string]string{"/proc/net/dev": netDev1, "/proc/diskstats": diskStats1})
		var m metrics
		s.ioRates(&m)
		if m.NetRxBps != -1 || m.DiskWriteBps != -1 || m.DiskReadIOPS != -1 || m.Nets != nil || m.DiskIO != nil {
			t.Fatalf("first sample has no rates: %+v", m)
		}
		now = now.Add(time.Minute)
		writeProc(t, root, map[string]string{"/proc/net/dev": netDev2, "/proc/diskstats": diskStats2})
		m = metrics{}
		s.ioRates(&m)
		if m.NetRxBps != 100000 || m.NetTxBps != 20000 || len(m.Nets) != 1 || m.Nets[0].Name != "eth0" {
			t.Fatalf("network (sys/block %v): %+v", sysBlock, m)
		}
		if m.DiskReadBps != 512000 || m.DiskWriteBps != 1024000 || m.DiskReadIOPS != 10 || m.DiskWriteIOPS != 20 {
			t.Fatalf("disk totals (sys/block %v): %+v", sysBlock, m)
		}
		if len(m.DiskIO) != 2 || m.DiskIO[0].Name != "nvme0n1" || m.DiskIO[1].Name != "sda" || m.DiskIO[1].ReadBps != 0 {
			t.Fatalf("disks (sys/block %v): %+v", sysBlock, m.DiskIO)
		}
	}
}

func TestIORatesTooSoon(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	s := &sampler{root: root, now: func() time.Time { return now }}
	writeProc(t, root, map[string]string{"/proc/net/dev": netDev1, "/proc/diskstats": diskStats1})
	var m metrics
	s.ioRates(&m)
	s.ioRates(&m)
	if m.NetRxBps != -1 {
		t.Fatal("rates over less than a second")
	}
}

func TestIsPartition(t *testing.T) {
	all := map[string]bool{"sda": true, "sda1": true, "nvme0n1": true, "nvme0n1p2": true, "vda": true, "xvdb1": true}
	for name, want := range map[string]bool{"sda": false, "sda1": true, "nvme0n1": false, "nvme0n1p2": true, "vda": false, "xvdb1": false} {
		if isPartition(name, all) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
}
