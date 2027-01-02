// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// An app that accepts the connection but never answers must not hold up the agent (#198 review): one sample
// of all apps takes at most selfHostedBudget, the app keeps its last result instead of being called stopped,
// and a stopping agent is not kept waiting at all.
func TestSelfHostedBudgetWithHangingApp(t *testing.T) {
	old := selfHostedBudget
	selfHostedBudget = 300 * time.Millisecond
	defer func() { selfHostedBudget = old }()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no local TCP:", err)
	}
	var mu sync.Mutex
	var held []net.Conn
	defer func() {
		_ = l.Close()
		mu.Lock()
		for _, c := range held {
			_ = c.Close()
		}
		mu.Unlock()
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c) // kept open, never answered
			mu.Unlock()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port

	r := newSelfHostedReader() // the real localhttp client
	r.webManaged = func() bool { return false }
	r.find.lookedAt = time.Now() // no search for new apps in this test
	r.find.known[port] = &foundService{kind: "qdrant", host: "127.0.0.1", lastUp: time.Now()}
	r.last[port] = selfHostedApp{Kind: "qdrant", Port: port, Up: true, Version: "1.15.5"}

	start := time.Now()
	got := r.read(context.Background(), nil)
	if took := time.Since(start); took > 1500*time.Millisecond {
		t.Fatalf("read took %v with a hanging app, want about %v", took, selfHostedBudget)
	}
	if len(got) != 1 || !got[0].Up || got[0].Version != "1.15.5" {
		t.Fatalf("read() = %+v, want the last result repeated", got)
	}

	// The agent is stopping: read returns at once.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start = time.Now()
	r.read(ctx, nil)
	if took := time.Since(start); took > 100*time.Millisecond {
		t.Fatalf("read took %v after the agent stopped", took)
	}
}

// When ServerNest runs websites with this server's web server, ports 80 and 8080 are its own: status.php is
// never asked there, so a customer's script of that name never runs (#198 review).
func TestSelfHostedSkipsServerNestWebServer(t *testing.T) {
	r, f, now := newFakeSelfHosted()
	managed := true
	r.webManaged = func() bool { return managed }
	f.listen[80] = true
	f.set("http://127.0.0.1:80/status.php", 200, recorded(t, "nextcloud-status.json"))
	if got := r.read(context.Background(), nil); got != nil {
		t.Fatalf("read() = %+v, want nothing on ServerNest's web server", got)
	}
	for _, u := range f.asked {
		if strings.Contains(u, "status.php") {
			t.Fatalf("asked %s on ServerNest's web server", u)
		}
	}

	// A Nextcloud found before ServerNest ran sites here is forgotten, and no longer asked.
	managed = false
	*now = now.Add(2 * time.Hour)
	r.find.lookedAt = time.Time{}
	if got := r.read(context.Background(), nil); len(got) != 1 || got[0].Kind != "nextcloud" {
		t.Fatalf("read() = %+v, want Nextcloud on port 80", got)
	}
	managed = true
	f.asked = nil
	if got := r.read(context.Background(), nil); got != nil || len(f.asked) != 0 {
		t.Fatalf("read() = %+v, asked %v; want nothing", got, f.asked)
	}
}
