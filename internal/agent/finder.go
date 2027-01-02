// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"context"
	"fmt"
	"io"
	"sort"
	"time"
)

// portFinder finds services on this machine the cheap way (#167, #198): it reads /proc/net/tcp to see which
// of a few known ports have something listening, and only then asks that port what it is. A port is trusted
// only when identify says the answer proves it. Anything else is remembered as "not ours" and left alone
// for an hour, so a customer's own app on the same port is asked at most once an hour.
//
// The AI model servers reader (models.go, #167) does the same by hand; it can move onto this type.
type portFinder struct {
	open     func(string) (io.ReadCloser, error)
	ports    map[int][]string                                                       // port → kinds that use it by default
	identify func(ctx context.Context, kind, base string) (version string, ok bool) // base is http://host:port
	known    map[int]*foundService
	notOurs  map[int]time.Time
	lookedAt time.Time
}

type foundService struct {
	kind    string
	host    string // "127.0.0.1" or "[::1]"
	version string // what identify read, if anything
	lastUp  time.Time
}

const (
	finderNotOurs     = time.Hour        // a port that answered as something else
	finderForgetAfter = 24 * time.Hour   // a service gone that long is no longer reported as stopped
	finderLookEvery   = 10 * time.Minute // /proc/net/tcp lists every connection, which is large on a busy server
)

func newPortFinder(ports map[int][]string, identify func(ctx context.Context, kind, base string) (string, bool)) *portFinder {
	return &portFinder{open: openFile, ports: ports, identify: identify, known: map[int]*foundService{}, notOurs: map[int]time.Time{}}
}

// look searches for new services every 10 minutes. Known services are asked directly each minute instead.
// When ctx ends part way, the ports not asked yet are asked next time.
func (f *portFinder) look(ctx context.Context, now time.Time) {
	if !f.lookedAt.IsZero() && now.Sub(f.lookedAt) < finderLookEvery {
		return
	}
	f.lookedAt = now
	ports := make([]int, 0, len(f.ports))
	for p := range f.ports {
		if f.known[p] == nil {
			ports = append(ports, p)
		}
	}
	if len(ports) == 0 {
		return
	}
	sort.Ints(ports)
	listening := listeningPorts(f.open, ports)
	for _, p := range ports {
		if !listening[p] {
			continue
		}
		if t, ok := f.notOurs[p]; ok && now.Sub(t) < finderNotOurs {
			continue
		}
		if ctx.Err() != nil {
			f.lookedAt = time.Time{} // out of time: look again at the next sample
			return
		}
		s := f.ask(ctx, p)
		if ctx.Err() != nil && s == nil {
			f.lookedAt = time.Time{} // cut short: not proof that the port is someone else's
			return
		}
		if s != nil {
			delete(f.notOurs, p)
			s.lastUp = now
			f.known[p] = s
			continue
		}
		f.notOurs[p] = now
	}
}

func (f *portFinder) ask(ctx context.Context, p int) *foundService {
	for _, host := range []string{"127.0.0.1", "[::1]"} {
		for _, kind := range f.ports[p] {
			if v, ok := f.identify(ctx, kind, fmt.Sprintf("http://%s:%d", host, p)); ok {
				return &foundService{kind: kind, host: host, version: v}
			}
		}
	}
	return nil
}

// list returns the known ports in order.
func (f *portFinder) list() []int {
	ports := make([]int, 0, len(f.known))
	for p := range f.known {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports
}

// answered records one sample. It returns false when the service has been silent for a day: it is then
// forgotten and no longer reported as stopped (it was probably removed).
func (f *portFinder) answered(p int, up bool, now time.Time) bool {
	s := f.known[p]
	if s == nil {
		return false
	}
	if up {
		s.lastUp = now
		return true
	}
	if now.Sub(s.lastUp) > finderForgetAfter {
		delete(f.known, p)
		return false
	}
	return true
}
