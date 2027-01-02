// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

func TestRedisEnableIsolatedPerApp(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	pub, priv, _ := box.GenerateKey(rand.Reader)
	h := RedisActions(env)
	key := base64.StdEncoding.EncodeToString(pub[:])

	for _, bad := range []string{`{"name":"shop","memory_mb":8,"reveal_key":"` + key + `"}`, `{"name":"shop","memory_mb":4096,"reveal_key":"` + key + `"}`,
		`{"name":"shop","memory_mb":64}`, `{"name":"../x","memory_mb":64,"reveal_key":"` + key + `"}`, `{"name":"shop","memory_mb":64,"reveal_key":"` + key + `","port":6379}`} {
		if _, err := h["app.redis.enable"](context.Background(), phpOp("app.redis.enable", bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}

	out, err := h["app.redis.enable"](context.Background(), phpOp("app.redis.enable", `{"name":"shop","memory_mb":64,"reveal_key":"`+key+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	sealed, _ := base64.StdEncoding.DecodeString(m["sealed_password"].(string))
	pw, ok := box.OpenAnonymous(nil, sealed, pub, priv)
	if !ok || len(pw) != 32 {
		t.Fatal("sealed password does not open")
	}
	calls := strings.Join(f.calls, "\n")
	for _, want := range []string{"apt-get install -y --no-install-recommends redis-server", "systemctl disable --now redis-server.service",
		"apt-get install -y --no-install-recommends php8.4-redis", "systemctl enable --now servernest-redis@shop.service", "systemctl reload php8.4-fpm"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing call %q", want)
		}
	}
	unit := f.read(t, filepath.Join(unitDir, redisTemplate))
	for _, want := range []string{"User=app-%i", "RestrictAddressFamilies=AF_UNIX", "ProtectSystem=strict", "RuntimeDirectoryMode=0700", "CapabilityBoundingSet=\n"} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit misses %q", want)
		}
	}
	conf := f.read(t, redisConf("shop"))
	sum := sha256.Sum256(pw)
	for _, want := range []string{"port 0\n", "unixsocket /run/servernest-redis/shop/redis.sock\n", "unixsocketperm 700\n", "maxmemory 64mb\n",
		"maxmemory-policy allkeys-lru\n", "save \"\"\n", "enable-debug-command no\n", "-@admin -@dangerous", "#" + hex.EncodeToString(sum[:])} {
		if !strings.Contains(conf, want) {
			t.Errorf("config misses %q", want)
		}
	}
	if strings.Contains(conf, string(pw)) {
		t.Fatal("plain password in the Redis config")
	}
	if !strings.Contains(f.read(t, redisCredFile("shop")), "REDIS_PASSWORD="+string(pw)+"\n") {
		t.Fatal("connection file")
	}
	if !strings.Contains(f.read(t, redisDropIn("shop")), "MemoryMax=128M") {
		t.Fatal("memory backstop")
	}

	// Changing the memory keeps the password.
	out, err = h["app.redis.enable"](context.Background(), phpOp("app.redis.enable", `{"name":"shop","memory_mb":128}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, has := out.(map[string]any)["sealed_password"]; has {
		t.Fatal("password changed on a memory change")
	}
	conf = f.read(t, redisConf("shop"))
	if !strings.Contains(conf, "maxmemory 128mb\n") || !strings.Contains(conf, "#"+hex.EncodeToString(sum[:])) {
		t.Fatalf("memory change:\n%s", conf)
	}

	// Switching PHP version brings the redis extension along.
	phpRepoOn(t, f)
	if _, err := PHPActions(env)["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2"}`)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "apt-get install -y --no-install-recommends php8.2-redis") {
		t.Fatal("redis extension not installed for the new version")
	}

	if _, err := h["app.redis.disable"](context.Background(), phpOp("app.redis.disable", `{"name":"shop"}`)); err != nil {
		t.Fatal(err)
	}
	if f.exists(redisConf("shop")) || f.exists(redisCredFile("shop")) || f.exists(redisDropIn("shop")) {
		t.Fatal("files left after turning Redis off")
	}
	rec, _ := env.readApp("shop")
	if rec.Redis != nil {
		t.Fatal("record still has Redis")
	}
}
