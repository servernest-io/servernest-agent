// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Docker and Podman containers (#165), read by the helper once a minute with the app stats.
//
// Read-only by design: the agent never gets the Docker socket. Only the helper (root) asks it, and only
// these fixed questions: GET /containers/json and GET /containers/<id>/json. Nothing is started, stopped or
// changed, and nothing from the socket is reachable through the helper's own socket. What goes into the
// stats file is a short summary: name, image, state, health, restarts, exit code, CPU and memory, and the
// Compose project and service. No environment, command, mounts or other labels (they can hold secrets).
//
// Cost (owner rule): CPU and memory come from the containers' cgroup files, not Docker's stats API (which
// is slow and heavy). Servers without Docker or Podman pay one stat() every 10 minutes. Stopped containers
// are only looked at again when Docker reports a change. Errors back off from 5 to 30 minutes.

var containerSockets = []struct{ path, engine string }{
	{"/var/run/docker.sock", "docker"},
	{"/run/docker.sock", "docker"},
	{"/run/podman/podman.sock", "podman"},
}

const (
	containerLookEvery   = 10 * time.Minute // look for a socket again on servers without one
	containerTimeout     = 3 * time.Second  // per request
	containerSampleLimit = 10 * time.Second // whole sample
	containerBackoffMin  = 5 * time.Minute
	containerBackoffMax  = 30 * time.Minute
	maxContainers        = 200
	maxContainerPorts    = 16  // published TCP host ports reported per container (#588)
	maxInspects          = 100 // per sample; the rest reuse what was seen before
	containerListMax     = 8 << 20
	containerInspectMax  = 1 << 20
)

// ContainerStat is one container as sent to the dashboard.
type ContainerStat struct {
	ID            string   `json:"id"` // first 12 characters, as Docker shows it
	Name          string   `json:"name"`
	Image         string   `json:"image"`
	State         string   `json:"state"`            // running, exited, restarting, paused, created, dead
	Health        string   `json:"health,omitempty"` // starting, healthy, unhealthy; empty without a health check
	Restarts      int      `json:"restarts"`
	ExitCode      *int     `json:"exit_code,omitempty"`
	OOMKilled     bool     `json:"oom_killed,omitempty"`
	RestartPolicy string   `json:"restart_policy,omitempty"`
	StartedAt     string   `json:"started_at,omitempty"`
	FinishedAt    string   `json:"finished_at,omitempty"`
	Project       string   `json:"project,omitempty"` // Docker Compose project
	Service       string   `json:"service,omitempty"` // Docker Compose service
	Ports         []int    `json:"ports,omitempty"`   // published local TCP host ports safe for "App on a port" (#588)
	CPUPct        *float64 `json:"cpu_pct,omitempty"` // share of all the server's CPUs since the last sample
	MemMB         *int64   `json:"mem_mb,omitempty"`
	MemLimitMB    *int64   `json:"mem_limit_mb,omitempty"` // only when the container has a limit
}

// ContainerReport is what the stats file carries: which engine, and its containers.
type ContainerReport struct {
	Engine     string          `json:"engine"`
	Containers []ContainerStat `json:"containers"`
	Truncated  bool            `json:"truncated,omitempty"`
}

type listedPort struct {
	IP          string `json:"IP"`
	PrivatePort int    `json:"PrivatePort"`
	PublicPort  int    `json:"PublicPort"`
	Type        string `json:"Type"`
}

type listedContainer struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	State  string            `json:"State"`
	Status string            `json:"Status"`
	Labels map[string]string `json:"Labels"`
	Ports  []listedPort      `json:"Ports"`
}

type inspectedContainer struct {
	RestartCount int `json:"RestartCount"`
	State        struct {
		Status     string `json:"Status"`
		OOMKilled  bool   `json:"OOMKilled"`
		ExitCode   int    `json:"ExitCode"`
		StartedAt  string `json:"StartedAt"`
		FinishedAt string `json:"FinishedAt"`
		Health     *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
	HostConfig struct {
		RestartPolicy struct {
			Name string `json:"Name"`
		} `json:"RestartPolicy"`
	} `json:"HostConfig"`
}

type cpuSample struct {
	usec int64
	at   time.Time
}

// Containers reads the summary. The zero value is not usable; use NewContainers.
type Containers struct {
	Now      func() time.Time
	Stat     func(string) (os.FileInfo, error)
	ReadFile func(string) ([]byte, error)
	CgroupFS string // "/sys/fs/cgroup"
	CPUs     int
	// Get asks the socket one GET question; replaced in tests.
	Get func(ctx context.Context, socket, path string, limit int64) ([]byte, error)

	socket, engine string
	lookedAt       time.Time
	failures       int
	retryAt        time.Time
	inspected      map[string]inspectedContainer // full id → last answer
	status         map[string]string             // full id → list Status when inspected
	cpu            map[string]cpuSample
	cgroup         map[string]string // full id → cgroup folder ("" when not found)
}

func NewContainers() *Containers {
	return &Containers{Now: time.Now, Stat: os.Stat, ReadFile: os.ReadFile, CgroupFS: "/sys/fs/cgroup", CPUs: runtime.NumCPU(), Get: socketGet}
}

var containerID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Sample returns the containers, or nil when there is no container engine (nothing is sent then).
func (c *Containers) Sample(ctx context.Context) *ContainerReport {
	if c == nil {
		return nil
	}
	now := c.Now()
	if c.socket == "" {
		if !c.lookedAt.IsZero() && now.Sub(c.lookedAt) < containerLookEvery {
			return nil
		}
		c.lookedAt = now
		for _, s := range containerSockets {
			if fi, err := c.Stat(s.path); err == nil && fi.Mode()&os.ModeSocket != 0 {
				c.socket, c.engine = s.path, s.engine
				break
			}
		}
		if c.socket == "" {
			return nil
		}
	}
	if now.Before(c.retryAt) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, containerSampleLimit)
	defer cancel()
	rep, err := c.sample(ctx, now)
	if err != nil {
		// The engine is stopped or the socket is gone: back off, and look for the socket again later.
		c.failures++
		wait := containerBackoffMin << min(c.failures-1, 3)
		c.retryAt = now.Add(min(wait, containerBackoffMax))
		if _, serr := c.Stat(c.socket); serr != nil {
			c.socket, c.lookedAt = "", now
		}
		return nil
	}
	c.failures, c.retryAt = 0, time.Time{}
	return rep
}

func (c *Containers) sample(ctx context.Context, now time.Time) (*ContainerReport, error) {
	b, err := c.Get(ctx, c.socket, "/containers/json?all=1", containerListMax)
	if err != nil {
		return nil, err
	}
	var list []listedContainer
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("container list: %w", err)
	}
	rep := &ContainerReport{Engine: c.engine, Containers: []ContainerStat{}}
	if len(list) > maxContainers {
		sort.Slice(list, func(i, j int) bool { return list[i].State == "running" && list[j].State != "running" })
		list, rep.Truncated = list[:maxContainers], true
	}
	if c.inspected == nil {
		c.inspected, c.status, c.cpu, c.cgroup = map[string]inspectedContainer{}, map[string]string{}, map[string]cpuSample{}, map[string]string{}
	}
	seen := map[string]bool{}
	inspects := 0
	for _, l := range list {
		if !containerID.MatchString(l.ID) {
			continue
		}
		seen[l.ID] = true
		// Running containers change all the time; stopped ones only when Docker says so.
		in, ok := c.inspected[l.ID]
		if (!ok || l.State == "running" || l.State == "restarting" || c.status[l.ID] != l.Status) && inspects < maxInspects {
			inspects++
			if b, err := c.Get(ctx, c.socket, "/containers/"+l.ID+"/json", containerInspectMax); err == nil {
				var fresh inspectedContainer
				if json.Unmarshal(b, &fresh) == nil {
					in, ok = fresh, true
					c.inspected[l.ID], c.status[l.ID] = fresh, l.Status
				}
			}
		}
		rep.Containers = append(rep.Containers, c.stat(l, in, ok, now))
	}
	for id := range c.inspected {
		if !seen[id] {
			delete(c.inspected, id)
			delete(c.status, id)
			delete(c.cpu, id)
			delete(c.cgroup, id)
		}
	}
	sort.Slice(rep.Containers, func(i, j int) bool {
		a, b := rep.Containers[i], rep.Containers[j]
		if a.Project != b.Project {
			return a.Project < b.Project
		}
		return a.Name < b.Name
	})
	return rep, nil
}

func (c *Containers) stat(l listedContainer, in inspectedContainer, inspected bool, now time.Time) ContainerStat {
	name := l.ID[:12]
	if len(l.Names) > 0 {
		name = strings.TrimPrefix(l.Names[0], "/")
	}
	s := ContainerStat{ID: l.ID[:12], Name: clip(name, 128), Image: clip(l.Image, 200), State: clip(l.State, 16),
		Project: clip(l.Labels["com.docker.compose.project"], 64), Service: clip(l.Labels["com.docker.compose.service"], 64),
		Ports: publishedProxyPorts(l.Ports)}
	if inspected {
		s.Restarts = in.RestartCount
		s.OOMKilled = in.State.OOMKilled
		s.RestartPolicy = clip(in.HostConfig.RestartPolicy.Name, 32)
		if in.State.Health != nil {
			s.Health = clip(in.State.Health.Status, 16)
		}
		if t := in.State.StartedAt; t != "" && !strings.HasPrefix(t, "0001-") {
			s.StartedAt = clip(t, 40)
		}
		if l.State != "running" {
			code := in.State.ExitCode
			s.ExitCode = &code
			if t := in.State.FinishedAt; t != "" && !strings.HasPrefix(t, "0001-") {
				s.FinishedAt = clip(t, 40)
			}
		}
	}
	if l.State == "running" {
		c.usage(l.ID, now, &s)
	} else {
		delete(c.cpu, l.ID)
	}
	return s
}

// publishedProxyPorts returns sorted, unique local TCP host ports that can safely be
// fronted by an "App on a port" domain (#588). Excludes UDP, unpublished ports,
// non-local interface bindings, privileged ports, and ServerNest/database/Docker API ports.
func publishedProxyPorts(ports []listedPort) []int {
	if len(ports) == 0 {
		return nil
	}
	seen := make(map[int]bool, len(ports))
	var out []int
	for _, p := range ports {
		if p.Type != "" && !strings.EqualFold(p.Type, "tcp") {
			continue
		}
		if p.PublicPort < proxyMinPort || p.PublicPort > proxyMaxPort {
			continue
		}
		if _, reserved := proxyReservedPorts[p.PublicPort]; reserved {
			continue
		}
		switch p.IP {
		case "", "127.0.0.1", "0.0.0.0", "::", "::1":
		default:
			continue
		}
		if !seen[p.PublicPort] {
			seen[p.PublicPort] = true
			out = append(out, p.PublicPort)
		}
	}
	sort.Ints(out)
	if len(out) > maxContainerPorts {
		out = out[:maxContainerPorts]
	}
	return out
}

// usage reads CPU and memory from the container's cgroup (v2). Unknown layouts give no numbers, not an error.
func (c *Containers) usage(id string, now time.Time, s *ContainerStat) {
	dir, ok := c.cgroup[id]
	if !ok {
		for _, p := range []string{"system.slice/docker-" + id + ".scope", "docker/" + id, "machine.slice/libpod-" + id + ".scope/container", "machine.slice/libpod-" + id + ".scope"} {
			full := filepath.Join(c.CgroupFS, p)
			if _, err := c.Stat(filepath.Join(full, "cpu.stat")); err == nil {
				dir = full
				break
			}
		}
		c.cgroup[id] = dir
	}
	if dir == "" {
		return
	}
	if b, err := c.ReadFile(filepath.Join(dir, "memory.current")); err == nil {
		if v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
			mb := v >> 20
			s.MemMB = &mb
		}
	}
	if b, err := c.ReadFile(filepath.Join(dir, "memory.max")); err == nil {
		if v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil { // "max" means no limit
			mb := v >> 20
			s.MemLimitMB = &mb
		}
	}
	b, err := c.ReadFile(filepath.Join(dir, "cpu.stat"))
	if err != nil {
		return
	}
	var usec int64 = -1
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "usage_usec "); ok {
			usec, _ = strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			break
		}
	}
	if usec < 0 {
		return
	}
	prev, had := c.cpu[id]
	c.cpu[id] = cpuSample{usec: usec, at: now}
	elapsed := now.Sub(prev.at).Microseconds()
	if !had || elapsed <= 0 || usec < prev.usec || c.CPUs < 1 {
		return
	}
	pct := float64(usec-prev.usec) / float64(elapsed*int64(c.CPUs)) * 100
	pct = float64(int64(min(pct, 100)*10+0.5)) / 10
	s.CPUPct = &pct
}

// socketGet asks the engine's socket one question, with a time limit and a size limit.
func socketGet(ctx context.Context, socket, path string, limit int64) ([]byte, error) {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, containerTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://engine"+path, nil)
	if err != nil {
		return nil, err
	}
	res, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("engine answered %d", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("engine answer too large")
	}
	return b, nil
}
