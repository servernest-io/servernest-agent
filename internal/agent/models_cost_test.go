// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build realengine

package agent

// Measures what the model server reader costs (#167), with real /proc reading and real HTTP against local
// stand-ins that answer like Ollama and vLLM (a vLLM-sized metrics page). Not part of the normal tests:
//
//	go test -tags realengine -run TestModelsRealCost -v ./internal/agent

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func cpuNow() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func serve(t *testing.T, h http.Handler) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = http.Serve(l, h) }()
	return l.Addr().(*net.TCPAddr).Port
}

func TestModelsRealCost(t *testing.T) {
	// About 60 KB of vLLM metrics: histograms with many buckets, like a real server.
	var metrics strings.Builder
	metrics.WriteString(vllmMetrics1)
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&metrics, "vllm:time_to_first_token_seconds_bucket{engine=\"0\",le=\"%d\",model_name=\"m\"} %d\n", i, i*3)
	}
	vllm := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/metrics":
			_, _ = w.Write([]byte(metrics.String()))
		case "/v1/models":
			_, _ = w.Write([]byte(`{"data":[{"id":"Qwen/Qwen3-8B","owned_by":"vllm"}]}`))
		case "/version":
			_, _ = w.Write([]byte(`{"version":"0.11.2"}`))
		}
	}))
	ollama := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte("Ollama is running"))
		case "/api/ps":
			_, _ = w.Write([]byte(`{"models":[{"name":"llama3.2:3b","size":3355443200,"size_vram":3221225472,"context_length":8192}]}`))
		case "/api/version":
			_, _ = w.Write([]byte(`{"version":"0.12.3"}`))
		}
	}))
	saved := modelPorts
	defer func() { modelPorts = saved }()

	measure := func(name string, ports map[int][]string) {
		modelPorts = ports
		m := newModelReader()
		clock := time.Now()
		m.now = func() time.Time { return clock }
		_ = m.read() // first look
		const n = 60 // an hour of one-minute samples: 6 looks for new servers, like on a real server
		var ms runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&ms)
		before, alloc, start := cpuNow(), ms.TotalAlloc, time.Now()
		var got []modelServer
		for i := 0; i < n; i++ {
			clock = clock.Add(time.Minute)
			got = m.read()
		}
		runtime.ReadMemStats(&ms)
		t.Logf("%s: %d server(s) found; per sample CPU %v, wall %v, allocated %d KB", name, len(got),
			(cpuNow()-before)/n, time.Since(start)/n, (ms.TotalAlloc-alloc)/n/1024)
	}
	measure("no model server (/proc/net/tcp read every 10 minutes)", map[int][]string{11434: {"ollama"}, 8000: {"vllm"}, 9931: {"llamacpp"}, 8080: {"llamacpp"}})
	measure(fmt.Sprintf("Ollama + vLLM (%d KB of metrics)", metrics.Len()/1024), map[int][]string{ollama: {"ollama"}, vllm: {"vllm"}})
	b, _ := os.ReadFile("/proc/self/status")
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "VmRSS:") {
			t.Logf("process %s", l)
		}
	}
}
