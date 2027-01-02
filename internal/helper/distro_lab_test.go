// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build labdistro

package helper

// Lab-only test for servernest.io#77: installs the web server, PHP, MariaDB,
// PostgreSQL and Redis with the agent's own code on the system it runs on, so each
// distribution and version is tried for real. It changes that system, so it only
// builds with -tags labdistro and only runs with SN_LAB_DISTRO=1. Throwaway
// containers only (infrastructure/testlab/run-distro.sh), never a customer server:
//
//	go test -c -tags labdistro -o distrotry ./internal/helper
//	SN_LAB_DISTRO=1 SN_PHP=8.4 SN_MARIADB=11.8 SN_PG=17 ./distrotry -test.run TestLabDistro -test.v
//
// An empty SN_MARIADB or SN_PG skips that step (MySQL conflicts with MariaDB, so it is left out). SN_REDIS=0 skips Redis.
// Each step prints "ok   <step>" or "FAIL <step>: <error>", for the results table.

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLabDistro(t *testing.T) {
	if os.Getenv("SN_LAB_DISTRO") != "1" {
		t.Skip("lab only")
	}
	// The same choice the agent makes at start (cmd/servernest-agent/main.go).
	if HasZypper("/") {
		UseSUSELayout()
	} else if !HasAPT("/") {
		UseRHELLayout()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	defer cancel()
	env := &AppEnv{Run: SystemExec, RunInput: SystemExecInput, RunEnv: SystemExecEnv, RunLarge: SystemExecLarge,
		StateDir: t.TempDir(), Lookup: LookupUser}
	step := func(name string, f func() error) bool {
		if err := f(); err != nil {
			t.Errorf("FAIL %s: %s", name, strings.ReplaceAll(err.Error(), "\n", " "))
			return false
		}
		t.Logf("ok   %s", name)
		return true
	}
	t.Logf("layout: rhel=%v suse=%v EL major=%s native PHP=%q", rhelLayout, suseLayout, rhelMajor, rhelPHP)

	step("web server", func() error { return env.ensureStack(ctx, false) })
	php := os.Getenv("SN_PHP")
	phpOK := php != "" && step("PHP "+php, func() error {
		_, err := env.phpInstall(ctx, phpOp("php.install", `{"version":"`+php+`"}`))
		if err == nil {
			_, err = env.Run(ctx, phpCli(php), "-r", "echo PHP_VERSION;")
		}
		return err
	})
	if v := os.Getenv("SN_MARIADB"); v != "" {
		step("MariaDB "+v, func() error {
			if err := env.addMariaDBRepo(ctx, v); err != nil {
				return err
			}
			if err := env.ensureMariaDB(ctx); err != nil {
				return err
			}
			_, err := env.Run(ctx, "systemctl", "is-active", "--quiet", "mariadb")
			return err
		})
	}
	if v := os.Getenv("SN_PG"); v != "" {
		step("PostgreSQL "+v, func() error {
			if err := env.ensurePostgres(ctx, v); err != nil {
				return err
			}
			_, err := env.pgSQL(ctx, "postgres", "SELECT 1")
			return err
		})
	}
	if os.Getenv("SN_REDIS") != "0" {
		step("Redis", func() error {
			rec := appRecord{Name: "labtest", Runtime: "php", PHPVersion: php}
			if !phpOK { // without PHP only the server itself can be tried
				rec.PHPVersion = ""
			}
			if rec.PHPVersion == "" {
				pkg := "redis-server"
				if rhelLayout {
					pkg = "valkey"
				}
				if err := aptInstall(ctx, env.Run, pkg); err != nil {
					return err
				}
			} else if err := env.ensureRedis(ctx, rec); err != nil {
				return err
			}
			_, err := env.Run(ctx, redisBin, "--version")
			return err
		})
	}
}
