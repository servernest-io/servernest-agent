// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// Two cards of a training server, same format as the real output in testdata (index, uuid, …, throttle bits).
const twoGPUs = `0, GPU-11111111-2222-3333-4444-555555555555, NVIDIA A100-SXM4-80GB, 550.54.15, 87, 45, 81920, 40960, 63, [N/A], 312.45, 400.00, 1410, 1410, 4, 4, 16, 16, 0x0000000000000004
1, GPU-66666666-7777-8888-9999-000000000000, NVIDIA A100-SXM4-80GB, 550.54.15, [Not Supported], 0, 81920, 1, 34, 30, 61.20, 400.00, 210, 1410, 1, 4, 8, 16, 0x0000000000000061
`

const twoGPUApps = `GPU-11111111-2222-3333-4444-555555555555, 4242, /usr/bin/python3, 39000
GPU-11111111-2222-3333-4444-555555555555, 4300, /opt/vllm/bin/vllm, 1200
GPU-ffffffff-0000-0000-0000-000000000000, 1, ghost, 5
`

type fakeSMI struct {
	calls   []string
	query   string
	apps    string
	header  string
	err     error
	badNew  bool // the driver knows only the new throttle field name
	lookErr error
}

func (f *fakeSMI) reader(now *time.Time) *gpuReader {
	return &gpuReader{
		lookPath: func(string) (string, error) {
			f.calls = append(f.calls, "look")
			return "/usr/bin/nvidia-smi", f.lookErr
		},
		now: func() time.Time { return *now },
		run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			a := strings.Join(args, " ")
			f.calls = append(f.calls, a)
			if name != "/usr/bin/nvidia-smi" {
				return nil, errors.New("wrong binary")
			}
			if f.err != nil {
				return nil, f.err
			}
			switch {
			case a == "":
				return []byte(f.header), nil
			case strings.HasPrefix(a, "--query-gpu="):
				if f.badNew && strings.Contains(a, "clocks_throttle_reasons") {
					return nil, errors.New(`Field "clocks_throttle_reasons.active" is not a valid field to query.`)
				}
				return []byte(f.query), nil
			case strings.HasPrefix(a, "--query-compute-apps="):
				return []byte(f.apps), nil
			}
			return nil, errors.New("unexpected " + a)
		},
	}
}

func TestGPUsRealT2000(t *testing.T) {
	q, _ := os.ReadFile("testdata/nvidia-smi-t2000.csv")
	h, _ := os.ReadFile("testdata/nvidia-smi-t2000.txt")
	now := time.Now()
	f := &fakeSMI{query: string(q), header: string(h)}
	gpus := f.reader(&now).read()
	if len(gpus) != 1 {
		t.Fatalf("gpus %+v", gpus)
	}
	g := gpus[0]
	if g.Name != "Quadro T2000" || g.Driver != "550.163.01" || g.CUDA != "12.4" || !strings.HasPrefix(g.UUID, "GPU-") {
		t.Fatalf("card %+v", g)
	}
	if g.FanPct != nil || g.PowerLimitW != nil {
		t.Fatalf("laptop card reports no fan or power limit: %+v", g)
	}
	if *g.MemTotalMB != 4096 || *g.PCIeGenMax != 3 || *g.PCIeWidthMax != 16 || *g.ClockMaxMHz != 2100 || g.PowerW == nil || g.TempC == nil {
		t.Fatalf("numbers %+v", g)
	}
	if len(g.Throttle) != 0 || len(g.Processes) != 0 {
		t.Fatalf("idle card %+v", g)
	}
}

func TestGPUsParseAndProcesses(t *testing.T) {
	now := time.Now()
	f := &fakeSMI{query: twoGPUs, apps: twoGPUApps, header: "| NVIDIA-SMI 550.54.15   Driver Version: 550.54.15   CUDA Version: 12.4 |"}
	r := f.reader(&now)
	gpus := r.read()
	if len(gpus) != 2 {
		t.Fatalf("gpus %+v", gpus)
	}
	a, b := gpus[0], gpus[1]
	if *a.UtilPct != 87 || *a.MemUsedMB != 40960 || *a.PowerW != 312.5 || *a.PowerLimitW != 400 || a.FanPct != nil {
		t.Fatalf("first %+v", a)
	}
	if strings.Join(a.Throttle, ",") != "power_cap" {
		t.Fatalf("throttle %v", a.Throttle)
	}
	if len(a.Processes) != 2 || a.Processes[0].Name != "python3" || a.Processes[0].PID != 4242 || a.Processes[0].MemoryMB != 39000 || a.Processes[1].Name != "vllm" {
		t.Fatalf("processes %+v", a.Processes)
	}
	if b.UtilPct != nil || *b.FanPct != 30 || *b.PCIeGen != 1 || *b.PCIeWidth != 8 || strings.Join(b.Throttle, ",") != "thermal" || len(b.Processes) != 0 {
		t.Fatalf("second %+v", b)
	}
	// The CUDA version is read once per driver version.
	f.calls = nil
	r.read()
	for _, c := range f.calls {
		if c == "" || c == "look" {
			t.Fatalf("repeat call %q", c)
		}
	}
}

func TestGPUsNoNvidiaSMI(t *testing.T) {
	now := time.Now()
	f := &fakeSMI{lookErr: errors.New("not found")}
	r := f.reader(&now)
	for i := 0; i < 3; i++ {
		if r.read() != nil {
			t.Fatal("gpus without nvidia-smi")
		}
	}
	if len(f.calls) != 1 {
		t.Fatalf("looked up once, never ran: %v", f.calls)
	}
	var nilReader *gpuReader
	if nilReader.read() != nil {
		t.Fatal("nil reader")
	}
}

func TestGPUsFailureBacksOff(t *testing.T) {
	now := time.Now()
	f := &fakeSMI{err: errors.New("NVIDIA-SMI has failed because it couldn't communicate with the NVIDIA driver")}
	r := f.reader(&now)
	if r.read() != nil {
		t.Fatal("gpus on failure")
	}
	n := len(f.calls)
	now = now.Add(time.Minute)
	r.read()
	if len(f.calls) != n {
		t.Fatal("retried within the back-off")
	}
	f.err, f.query = nil, twoGPUs
	now = now.Add(gpuRetryAfter)
	if len(r.read()) != 2 {
		t.Fatal("no recovery after the back-off")
	}
}

func TestGPUsNewThrottleField(t *testing.T) {
	now := time.Now()
	f := &fakeSMI{query: twoGPUs, badNew: true}
	r := f.reader(&now)
	if len(r.read()) != 2 || r.field != 1 {
		t.Fatalf("fallback field not used: %d", r.field)
	}
	f.calls = nil
	r.read()
	if strings.Contains(f.calls[0], "clocks_throttle_reasons") {
		t.Fatal("old field tried again")
	}
}
