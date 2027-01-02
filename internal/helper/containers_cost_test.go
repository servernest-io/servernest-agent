// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build realengine

package helper

// Measures what the container reader costs against the real Docker or Podman on this machine (#165).
// Not part of the normal tests. Run as a user who may read the socket:
//
//	go test -tags realengine -run TestContainersRealCost -v ./internal/helper

import (
	"context"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func cpuTime() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func rssKB() string {
	b, _ := os.ReadFile("/proc/self/status")
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "VmRSS:") {
			return strings.TrimSpace(strings.TrimPrefix(l, "VmRSS:"))
		}
	}
	return "?"
}

func TestContainersRealCost(t *testing.T) {
	runtime.GC()
	rssBefore := rssKB()
	c := NewContainers()
	first := c.Sample(context.Background())
	if first == nil {
		t.Skip("no reachable Docker or Podman socket")
	}
	const n = 30
	var ms runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms)
	before, allocBefore := cpuTime(), ms.TotalAlloc
	start := time.Now()
	var r *ContainerReport
	for i := 0; i < n; i++ {
		c.Now = func() time.Time { return start.Add(time.Duration(i+1) * time.Minute) } // as if a minute apart
		r = c.Sample(context.Background())
	}
	wall := time.Since(start)
	runtime.ReadMemStats(&ms)
	running, withUsage := 0, 0
	for _, x := range r.Containers {
		if x.State == "running" {
			running++
		}
		if x.CPUPct != nil && x.MemMB != nil {
			withUsage++
		}
	}
	t.Logf("engine %s: %d containers (%d running, %d with CPU and memory from cgroups)", r.Engine, len(r.Containers), running, withUsage)
	t.Logf("per sample: CPU %v, wall %v, allocated %d KB", (cpuTime()-before)/n, wall/n, (ms.TotalAlloc-allocBefore)/n/1024)
	runtime.GC()
	t.Logf("process RSS before the first sample: %s, after %d samples: %s", rssBefore, n+1, rssKB())
}
