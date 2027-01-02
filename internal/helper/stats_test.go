// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppStats(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	createShop(t, env)
	logp := filepath.Join(f.root, "/var/log/nginx/servernest-shop.access.log")
	_ = os.MkdirAll(filepath.Dir(logp), 0o755)
	line := func(code int) string {
		return fmt.Sprintf(`1.2.3.4 - - [08/Nov/2026:10:00:00 +0000] "GET /x HTTP/1.1" %d 12 "-" "curl"`+"\n", code)
	}
	_ = os.WriteFile(logp, []byte(line(200)+line(200)), 0o644) // before the first sample: not counted
	// One PHP-FPM worker of the app, one of another user.
	for pid, uid := range map[string]int{"100": os.Getuid(), "101": 99999} {
		_ = os.MkdirAll(filepath.Join(f.root, "/proc", pid), 0o755)
		_ = os.WriteFile(filepath.Join(f.root, "/proc", pid, "comm"), []byte("php-fpm8.4\n"), 0o644)
		_ = os.WriteFile(filepath.Join(f.root, "/proc", pid, "status"), []byte(fmt.Sprintf("Name:\tphp-fpm8.4\nUid:\t%d\t%d\t%d\t%d\n", uid, uid, uid, uid)), 0o644)
	}
	_ = os.WriteFile(filepath.Join(f.root, "/srv/apps/shop/public/big.bin"), make([]byte, 3<<20), 0o644)

	now := time.Date(2026, 11, 8, 10, 0, 0, 0, time.UTC)
	s := &Stats{Env: env, Out: filepath.Join(f.root, "stats.json"), Now: func() time.Time { return now }}
	first := s.Sample(context.Background())
	if len(first) != 1 || first[0].Requests != 0 || first[0].Workers != 1 || first[0].DiskMB == nil || *first[0].DiskMB < 3 {
		t.Fatalf("first %+v", first)
	}

	fh, _ := os.OpenFile(logp, os.O_APPEND|os.O_WRONLY, 0o644)
	_, _ = fh.WriteString(line(200) + line(404) + line(500) + line(503) + `1.2.3.4 - - [x] "GET /half`) // last line not finished
	fh.Close()
	now = now.Add(time.Minute)
	got := s.Sample(context.Background())[0]
	if got.Requests != 4 || got.S4xx != 1 || got.S5xx != 2 || got.Seconds != 60 || got.DiskMB == nil {
		t.Fatalf("second %+v", got)
	}

	// The log was rotated: the new file is counted from its start.
	_ = os.Rename(logp, logp+".1")
	_ = os.WriteFile(logp, []byte(line(200)), 0o644)
	now = now.Add(time.Minute)
	if got := s.Sample(context.Background())[0]; got.Requests != 1 || got.S5xx != 0 {
		t.Fatalf("after rotation %+v", got)
	}

	if err := s.Write(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(s.Out)
	var v struct {
		At   string    `json:"at"`
		Apps []AppStat `json:"apps"`
	}
	if json.Unmarshal(b, &v) != nil || len(v.Apps) != 1 || !strings.HasPrefix(v.At, "2026-11-08T10:02") {
		t.Fatalf("file %s", b)
	}
	if fi, _ := os.Stat(s.Out); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}

// PHP-FPM warns about a full pool only once until it starts a new worker, so a full pool is also
// counted when all of the app's workers are running.
func TestStatsPoolFullWithoutWarning(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	createShop(t, env)
	s := &Stats{Env: env, Out: filepath.Join(f.root, "stats.json"), Now: time.Now}
	addWorkers := func(n int) {
		for i := 0; i < n; i++ {
			pid := filepath.Join(f.root, "/proc", fmt.Sprint(200+i))
			_ = os.MkdirAll(pid, 0o755)
			_ = os.WriteFile(filepath.Join(pid, "comm"), []byte("php-fpm8.4\n"), 0o644)
			_ = os.WriteFile(filepath.Join(pid, "status"), []byte(fmt.Sprintf("Name:\tphp-fpm8.4\nUid:\t%d\t%d\t%d\t%d\n", os.Getuid(), os.Getuid(), os.Getuid(), os.Getuid())), 0o644)
		}
	}
	addWorkers(defaultPHPWorkers - 1)
	if got := s.Sample(context.Background())[0]; got.MaxedOut != 0 {
		t.Fatalf("4 of 5 workers counted as full: %+v", got)
	}
	addWorkers(defaultPHPWorkers)
	if got := s.Sample(context.Background())[0]; got.Workers != defaultPHPWorkers || got.MaxedOut != 1 {
		t.Fatalf("5 of 5 workers not counted as full: %+v", got)
	}
}

func TestStatsSkipLinkedLog(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	createShop(t, env)
	logp := filepath.Join(f.root, "/var/log/nginx/servernest-shop.access.log")
	_ = os.MkdirAll(filepath.Dir(logp), 0o755)
	_ = os.Symlink("/etc/shadow", logp)
	s := &Stats{Env: env, Now: time.Now}
	s.Sample(context.Background())
	if got := s.Sample(context.Background())[0]; got.Requests != 0 {
		t.Fatalf("followed a link: %+v", got)
	}
}

func TestDBStats(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	_ = os.WriteFile(filepath.Join(f.root, "/usr/sbin/mariadbd"), nil, 0o755)
	questions, slow := 1000, 5
	failDB := false
	env.RunInput = func(_ context.Context, stdin, name string, _ ...string) (string, error) {
		if name != "mariadb" || !strings.HasPrefix(stdin, "SELECT ") || failDB {
			return "", errors.New("no")
		}
		return fmt.Sprintf("QUESTIONS\t%d\nSLOW_QUERIES\t%d\nTHREADS_CONNECTED\t4\nMAX_CONNECTIONS\t151\nLONG_QUERY_TIME\t10.000000\nVERSION\t10.11.14-MariaDB-0+deb12u2\n", questions, slow), nil
	}
	now := time.Date(2026, 11, 8, 10, 0, 0, 0, time.UTC)
	s := &Stats{Env: env, Now: func() time.Time { return now }}
	ctx := context.Background()
	if s.SampleDB(ctx) != nil {
		t.Fatal("first sample only sets the starting point")
	}
	questions, slow, now = 1600, 7, now.Add(time.Minute)
	d := s.SampleDB(ctx)
	if d == nil || d.Queries != 600 || d.Slow != 2 || d.Connections != 4 || d.MaxConnections != 151 || d.Seconds != 60 || d.LongQuerySecs != 10 {
		t.Fatalf("db %+v", d)
	}
	questions, slow, now = 50, 0, now.Add(time.Minute) // MariaDB restarted
	if d = s.SampleDB(ctx); d == nil || d.Queries != 50 || d.Slow != 0 || d.Engine != "MariaDB" || d.Version != "10.11.14" {
		t.Fatalf("after restart %+v", d)
	}
	failDB, now = true, now.Add(time.Minute)
	if s.SampleDB(ctx) != nil {
		t.Fatal("sample while MariaDB is down")
	}
}

// servernest.io#337: a missing or dead PHP-FPM socket is reported, so the dashboard can alert at once.
func TestStatsPHPSocket(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	createShop(t, env)
	s := &Stats{Env: env, Out: filepath.Join(f.root, "stats.json"), Now: time.Now}
	rec, err := env.readApp("shop")
	if err != nil {
		t.Fatal(err)
	}
	sock := env.path(socketPath(rec.Name, rec.PHPVersion))
	_ = os.Remove(sock)
	if got := s.Sample(context.Background())[0].PHPSocket; got != "missing" {
		t.Fatalf("no socket: %q", got)
	}
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		t.Fatal(err)
	}
	if len(sock) > 100 {
		t.Skip("temporary path too long for a unix socket")
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Sample(context.Background())[0].PHPSocket; got != "ok" {
		t.Fatalf("listening socket: %q", got)
	}
	// A socket file left behind by a stopped PHP-FPM refuses connections.
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = l.Close()
	if got := s.Sample(context.Background())[0].PHPSocket; got != "refused" {
		t.Fatalf("dead socket: %q", got)
	}
	// A plain file where the socket should be is not a socket.
	_ = os.Remove(sock)
	_ = os.WriteFile(sock, nil, 0o644)
	if got := s.Sample(context.Background())[0].PHPSocket; got != "missing" {
		t.Fatalf("plain file: %q", got)
	}
}
