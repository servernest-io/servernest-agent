// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build realengine

package agent

// Measures what the self-hosted app reader costs (#198), with real /proc reading and real HTTP against local
// stand-ins that answer with the recorded n8n, Nextcloud, Uptime Kuma and Qdrant pages (Qdrant with 20
// collections). Not part of the normal tests:
//
//	go test -tags realengine -run TestSelfHostedRealCost -v ./internal/agent

import (
	"fmt"
	"net"
	"net/http"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func shCPU() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func shServe(t *testing.T, pages map[string]string) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if b, ok := pages[r.URL.Path]; ok {
				_, _ = w.Write([]byte(b))
				return
			}
			if strings.HasPrefix(r.URL.Path, "/collections/") {
				_, _ = w.Write([]byte(pages["/collections/docs"]))
				return
			}
			http.NotFound(w, r)
		}))
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestSelfHostedRealCost(t *testing.T) {
	var cols []string
	for i := 0; i < 20; i++ {
		cols = append(cols, fmt.Sprintf(`{"name":"c%d"}`, i))
	}
	n8n := shServe(t, map[string]string{"/": recorded(t, "n8n-home.html"), "/healthz": recorded(t, "n8n-healthz.json"), "/healthz/readiness": recorded(t, "n8n-readiness.json")})
	nc := shServe(t, map[string]string{"/status.php": recorded(t, "nextcloud-status.json")})
	kuma := shServe(t, map[string]string{"/api/entry-page": recorded(t, "uptimekuma-entry-page.json")})
	qd := shServe(t, map[string]string{"/": recorded(t, "qdrant-root.json"), "/readyz": recorded(t, "qdrant-readyz.txt"),
		"/collections":      `{"result":{"collections":[` + strings.Join(cols, ",") + `]},"status":"ok","time":0.00001}`,
		"/collections/docs": recorded(t, "qdrant-collection-docs.json"), "/telemetry": recorded(t, "qdrant-telemetry.json")})

	saved := selfHostedPorts
	defer func() { selfHostedPorts = saved }()
	measure := func(name string, ports map[int][]string) {
		selfHostedPorts = ports
		r := newSelfHostedReader()
		clock := time.Now()
		r.now = func() time.Time { return clock }
		_ = r.read(t.Context(), nil) // first look
		const n = 60                 // an hour of one-minute samples: 6 looks for new apps, like on a real server
		var ms runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&ms)
		before, alloc, start := shCPU(), ms.TotalAlloc, time.Now()
		var got []selfHostedApp
		for i := 0; i < n; i++ {
			clock = clock.Add(time.Minute)
			got = r.read(t.Context(), nil)
		}
		runtime.ReadMemStats(&ms)
		t.Logf("%s: %d app(s); per sample CPU %v, wall %v, allocated %d KB", name, len(got),
			(shCPU()-before)/n, time.Since(start)/n, (ms.TotalAlloc-alloc)/n/1024)
	}
	measure("no self-hosted app (/proc/net/tcp read every 10 minutes)", saved)
	measure("n8n + Nextcloud + Uptime Kuma + Qdrant with 20 collections", map[int][]string{n8n: {"n8n"}, nc: {"nextcloud"}, kuma: {"uptimekuma"}, qd: {"qdrant"}})
}
