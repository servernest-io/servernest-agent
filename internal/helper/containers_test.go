// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"
)

type fakeInfo struct{ mode fs.FileMode }

func (f fakeInfo) Name() string       { return "x" }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return false }
func (f fakeInfo) Sys() any           { return nil }

var (
	idWeb = strings.Repeat("a", 64)
	idDB  = strings.Repeat("b", 64)
)

type fakeEngine struct {
	list    string
	inspect map[string]string
	files   map[string]string
	gets    []string
	fail    bool
	stats   int
}

func newFake() (*Containers, *fakeEngine, *time.Time) {
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	e := &fakeEngine{
		list: `[{"Id":"` + idWeb + `","Names":["/shop-web-1"],"Image":"nginx:1.27","State":"running","Status":"Up 2 hours (healthy)",
			"Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"web","secret.token":"hunter2"}},
			{"Id":"` + idDB + `","Names":["/old-db"],"Image":"mariadb:11","State":"exited","Status":"Exited (137) 1 hour ago","Labels":{}},
			{"Id":"not-an-id","Names":["/weird"],"Image":"x","State":"running","Status":"Up"}]`,
		inspect: map[string]string{
			idWeb: `{"RestartCount":2,"State":{"Status":"running","StartedAt":"2026-11-14T10:00:00Z","Health":{"Status":"healthy"}},"HostConfig":{"RestartPolicy":{"Name":"unless-stopped"}},
				"Config":{"Env":["DB_PASSWORD=hunter2"]}}`,
			idDB: `{"RestartCount":0,"State":{"Status":"exited","OOMKilled":true,"ExitCode":137,"FinishedAt":"2026-11-14T11:00:00Z","StartedAt":"0001-01-01T00:00:00Z"},"HostConfig":{"RestartPolicy":{"Name":"no"}}}`,
		},
		files: map[string]string{
			"/cg/system.slice/docker-" + idWeb + ".scope/cpu.stat":       "usage_usec 1000000\nuser_usec 1\n",
			"/cg/system.slice/docker-" + idWeb + ".scope/memory.current": "268435456\n",
			"/cg/system.slice/docker-" + idWeb + ".scope/memory.max":     "max\n",
		},
	}
	c := &Containers{
		Now:      func() time.Time { return now },
		CgroupFS: "/cg",
		CPUs:     4,
		Stat: func(p string) (os.FileInfo, error) {
			e.stats++
			if p == "/var/run/docker.sock" && !e.fail {
				return fakeInfo{mode: os.ModeSocket}, nil
			}
			if _, ok := e.files[p]; ok {
				return fakeInfo{}, nil
			}
			return nil, os.ErrNotExist
		},
		ReadFile: func(p string) ([]byte, error) {
			if v, ok := e.files[p]; ok {
				return []byte(v), nil
			}
			return nil, os.ErrNotExist
		},
		Get: func(_ context.Context, socket, path string, _ int64) ([]byte, error) {
			e.gets = append(e.gets, path)
			if e.fail {
				return nil, errors.New("connection refused")
			}
			if path == "/containers/json?all=1" {
				return []byte(e.list), nil
			}
			id := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/json")
			if v, ok := e.inspect[id]; ok {
				return []byte(v), nil
			}
			return nil, errors.New("404")
		},
	}
	return c, e, &now
}

func TestContainersSummary(t *testing.T) {
	c, e, now := newFake()
	r := c.Sample(context.Background())
	if r == nil || r.Engine != "docker" || len(r.Containers) != 2 {
		t.Fatalf("report %+v", r)
	}
	// Sorted by Compose project, then name: "" (old-db) before "shop".
	db, web := r.Containers[0], r.Containers[1]
	if web.ID != idWeb[:12] || web.Name != "shop-web-1" || web.Project != "shop" || web.Service != "web" || web.Health != "healthy" ||
		web.Restarts != 2 || web.RestartPolicy != "unless-stopped" || web.ExitCode != nil || web.StartedAt == "" {
		t.Fatalf("web %+v", web)
	}
	if web.MemMB == nil || *web.MemMB != 256 || web.MemLimitMB != nil || web.CPUPct != nil {
		t.Fatalf("web usage on the first sample %+v", web)
	}
	if db.ExitCode == nil || *db.ExitCode != 137 || !db.OOMKilled || db.StartedAt != "" || db.FinishedAt == "" || db.MemMB != nil {
		t.Fatalf("db %+v", db)
	}

	// One minute later: 6 CPU-seconds of 4 CPUs × 60 s = 2.5 %. The stopped container is not asked again.
	e.gets = nil
	*now = now.Add(time.Minute)
	e.files["/cg/system.slice/docker-"+idWeb+".scope/cpu.stat"] = "usage_usec 7000000\n"
	r = c.Sample(context.Background())
	if got := r.Containers[1].CPUPct; got == nil || *got != 2.5 {
		t.Fatalf("cpu %v", got)
	}
	for _, g := range e.gets {
		if strings.Contains(g, idDB) {
			t.Fatalf("stopped container asked again: %v", e.gets)
		}
	}
	// Only fixed GET questions were asked.
	for _, g := range e.gets {
		if g != "/containers/json?all=1" && !strings.HasPrefix(g, "/containers/"+idWeb) {
			t.Fatalf("unexpected question %q", g)
		}
	}
}

func TestContainersNothingSecretIsSent(t *testing.T) {
	c, _, _ := newFake()
	r := c.Sample(context.Background())
	for _, s := range r.Containers {
		for _, v := range []string{s.Name, s.Image, s.Project, s.Service, s.Health, s.RestartPolicy} {
			if strings.Contains(v, "hunter2") {
				t.Fatalf("secret leaked in %+v", s)
			}
		}
	}
}

func TestContainersNoEngineCostsAlmostNothing(t *testing.T) {
	c, e, now := newFake()
	e.fail = true // no socket
	for i := 0; i < 10; i++ {
		if r := c.Sample(context.Background()); r != nil {
			t.Fatal("report without an engine")
		}
		*now = now.Add(time.Minute)
	}
	if len(e.gets) != 0 {
		t.Fatalf("asked a socket that does not exist: %v", e.gets)
	}
	// One look at each socket path in those 10 minutes, the next one at the 10-minute mark.
	if e.stats != len(containerSockets) {
		t.Fatalf("stat calls %d", e.stats)
	}
	c.Sample(context.Background())
	if e.stats != 2*len(containerSockets) {
		t.Fatalf("stat calls after 10 minutes %d", e.stats)
	}
}

func TestContainersBackOffWhenTheEngineFails(t *testing.T) {
	c, e, now := newFake()
	if c.Sample(context.Background()) == nil {
		t.Fatal("first sample")
	}
	e.fail = true // the socket file stays, but the engine is down
	e.files["/var/run/docker.sock"] = ""
	c.Stat = func(p string) (os.FileInfo, error) { return fakeInfo{mode: os.ModeSocket}, nil }
	e.gets = nil
	for i := 0; i < 5; i++ {
		*now = now.Add(time.Minute)
		if c.Sample(context.Background()) != nil {
			t.Fatal("report while the engine is down")
		}
	}
	if len(e.gets) != 1 {
		t.Fatalf("asked %d times in 5 minutes, want 1 (then wait)", len(e.gets))
	}
	*now = now.Add(5 * time.Minute)
	e.fail = false
	if c.Sample(context.Background()) == nil {
		t.Fatal("no report after the engine came back")
	}
}

func TestContainersTooMany(t *testing.T) {
	c, e, _ := newFake()
	var b strings.Builder
	b.WriteString("[")
	for i := 0; i < maxContainers+20; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		id := strings.Repeat("c", 60) + strings.Repeat("0", 4-len(itoa(i))) + itoa(i)
		state := "exited"
		if i%2 == 0 {
			state = "running"
		}
		b.WriteString(`{"Id":"` + id + `","Names":["/c` + itoa(i) + `"],"Image":"x","State":"` + state + `","Status":"s"}`)
	}
	b.WriteString("]")
	e.list = b.String()
	r := c.Sample(context.Background())
	if r == nil || len(r.Containers) != maxContainers || !r.Truncated {
		t.Fatalf("got %d truncated=%v", len(r.Containers), r.Truncated)
	}
	if n := len(e.gets) - 1; n > maxInspects {
		t.Fatalf("%d inspects, cap is %d", n, maxInspects)
	}
}

func itoa(i int) string {
	const d = "0123456789"
	if i < 10 {
		return d[i : i+1]
	}
	return itoa(i/10) + d[i%10:i%10+1]
}

func TestContainersPublishedProxyPorts(t *testing.T) {
	c, e, _ := newFake()
	e.list = `[{"Id":"` + idWeb + `","Names":["/n8n"],"Image":"n8nio/n8n:1.x","State":"running","Status":"Up",
		"Labels":{},"Ports":[
			{"IP":"127.0.0.1","PrivatePort":5678,"PublicPort":5678,"Type":"tcp"},
			{"IP":"::","PrivatePort":5678,"PublicPort":5678,"Type":"tcp"},
			{"IP":"0.0.0.0","PrivatePort":3001,"PublicPort":3001,"Type":"tcp"},
			{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":80,"Type":"tcp"},
			{"IP":"127.0.0.1","PrivatePort":5678,"PublicPort":5679,"Type":"udp"},
			{"IP":"127.0.0.1","PrivatePort":2375,"PublicPort":2375,"Type":"tcp"},
			{"IP":"127.0.0.1","PrivatePort":5432,"PublicPort":5432,"Type":"tcp"},
			{"IP":"10.0.0.5","PrivatePort":8080,"PublicPort":8080,"Type":"tcp"},
			{"PrivatePort":9000,"Type":"tcp"}
		]}]`
	r := c.Sample(context.Background())
	if r == nil || len(r.Containers) != 1 {
		t.Fatalf("report %+v", r)
	}
	got := r.Containers[0].Ports
	if len(got) != 2 || got[0] != 3001 || got[1] != 5678 {
		t.Fatalf("ports = %v, want [3001 5678]", got)
	}

	// Cap at maxContainerPorts.
	var many []listedPort
	for p := 4000; p < 4030; p++ {
		many = append(many, listedPort{IP: "127.0.0.1", PublicPort: p, Type: "tcp"})
	}
	capped := publishedProxyPorts(many)
	if len(capped) != maxContainerPorts || capped[0] != 4000 || capped[len(capped)-1] != 4000+maxContainerPorts-1 {
		t.Fatalf("capped = %v (len %d), want len %d", capped, len(capped), maxContainerPorts)
	}
}
