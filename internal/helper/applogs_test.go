// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func logsDo(env *AppEnv, payload string) (map[string]any, error) {
	out, err := AppLogActions(env)["app.logs.read"](context.Background(), phpOp("app.logs.read", payload))
	if err != nil {
		return nil, err
	}
	return out.(map[string]any), nil
}

func writeLog(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLogsReadAndHideSecrets(t *testing.T) {
	f, env := shellSys(t)
	writeLog(t, filepath.Join(f.root, nginxLogDir, "servernest-shop.access.log"),
		`1.2.3.4 "GET /a?id=7&api_key=abc123&token=zzz HTTP/1.1" 200`+"\n"+`second password=hunter2 end`+"\n")
	m, err := logsDo(env, `{"name":"shop","log":"access"}`)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(m["lines"].([]string), "\n")
	for _, secret := range []string{"abc123", "zzz", "hunter2"} {
		if strings.Contains(got, secret) {
			t.Errorf("%s not hidden: %s", secret, got)
		}
	}
	if !strings.Contains(got, "id=7") || m["found"] != true {
		t.Errorf("result: %v", m)
	}
}

func TestLogsMissingAndRefused(t *testing.T) {
	f, env := shellSys(t)
	m, err := logsDo(env, `{"name":"shop","log":"error"}`)
	if err != nil || m["found"] != false {
		t.Fatalf("missing log: %v %v", m, err)
	}
	for _, bad := range []string{`{"name":"shop","log":"../../etc/shadow"}`, `{"name":"../x","log":"error"}`, `{"name":"nope","log":"error"}`, `{"name":"shop","log":"error","path":"/etc/shadow"}`} {
		if _, err := logsDo(env, bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	// A link planted by the app must not be followed.
	secret := filepath.Join(f.root, "secret")
	writeLog(t, secret, "root-only\n")
	dir := filepath.Join(f.root, appsDir, "shop", "logs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(dir, "php-error.log")); err != nil {
		t.Fatal(err)
	}
	if m, err := logsDo(env, `{"name":"shop","log":"php"}`); err == nil {
		t.Errorf("link followed: %v", m)
	}
	// Nor may the logs folder itself lead elsewhere.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(secret), dir); err != nil {
		t.Fatal(err)
	}
	if m, err := logsDo(env, `{"name":"shop","log":"php"}`); err == nil {
		t.Errorf("folder link followed: %v", m)
	}
}

func TestLogsFitOneMessage(t *testing.T) {
	var b strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&b, "line %d %s\n", i, strings.Repeat(`"x`, 300))
	}
	r := strings.NewReader(b.String())
	lines, truncated, err := tailLog(r, int64(b.Len()))
	if err != nil || !truncated || len(lines) == 0 || len(lines) >= logMaxLines {
		t.Fatalf("%d lines, truncated %v, err %v", len(lines), truncated, err)
	}
	if !strings.HasPrefix(lines[len(lines)-1], "line 1999 ") {
		t.Errorf("newest line missing: %.20s", lines[len(lines)-1])
	}
}
