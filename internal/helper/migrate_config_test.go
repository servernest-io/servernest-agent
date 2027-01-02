// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"strings"
	"testing"
)

const movePW = "Abc_def-123456789012345678901234"

func TestMoveWPConfig(t *testing.T) {
	wp := func(name, pw string) string {
		return "<?php\ndefine( 'DB_NAME', " + name + " );\ndefine( 'DB_USER', 'shop' );\ndefine( 'DB_PASSWORD', " + pw + " );\n"
	}
	for _, tc := range []struct {
		name, src, db, pw string
		ok                bool
	}{
		{"single quotes", wp("'shop'", "'old'"), "shop", movePW, true},
		{"double quotes", wp(`"shop"`, `"old"`), "shop", movePW, true},
		{"empty old password", wp("'shop'", "''"), "shop", movePW, true},
		{"other database", wp("'blog'", "'old'"), "shop", movePW, false},
		{"look-alike database", wp("'shop2'", "'old'"), "shop", movePW, false},
		{"name from getenv", wp("getenv('DB')", "'old'"), "shop", movePW, false},
		{"password from getenv", wp("'shop'", "getenv('PW')"), "shop", movePW, false},
		{"password with variable", wp("'shop'", `"$x"`), "shop", movePW, false},
		{"two passwords", wp("'shop'", "'old'") + "define( 'DB_PASSWORD', 'x' );\n", "shop", movePW, false},
		{"bad new password", wp("'shop'", "'old'"), "shop", "it's'bad", false},
		{"short new password", wp("'shop'", "'old'"), "shop", "short", false},
		{"bad database name", wp("'shop'", "'old'"), "Shop;", movePW, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, ok := moveWPConfig(tc.src, tc.db, tc.pw)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v\n%s", ok, tc.ok, out)
			}
			if !ok {
				if out != tc.src {
					t.Fatal("a refused file must come back unchanged")
				}
				return
			}
			if !strings.Contains(out, "define( 'DB_PASSWORD', '"+tc.pw+"' )") || strings.Contains(out, "old") {
				t.Fatalf("password not set:\n%s", out)
			}
			if !strings.Contains(out, "'DB_USER', 'shop'") {
				t.Fatal("other lines must stay as they were")
			}
		})
	}
}

func TestMoveEnv(t *testing.T) {
	for _, tc := range []struct {
		name, src, want string
		ok              bool
	}{
		{"laravel", "APP_URL=https://x.test\nDB_DATABASE=shop\nDB_USERNAME=shop\nDB_PASSWORD=old\n", "DB_PASSWORD=" + movePW, true},
		{"quoted and export", "export DB_DATABASE=\"shop\"\nexport DB_PASSWORD='old'\n", "DB_PASSWORD=" + movePW, true},
		{"database url", `DATABASE_URL="mysql://shopuser:old@localhost:3306/shop?serverVersion=8.0"` + "\n", `DATABASE_URL="mysql://shopuser:` + movePW + `@localhost:3306/shop?serverVersion=8.0"`, true},
		{"postgres url", "DATABASE_URL=postgresql://shop:old@127.0.0.1/shop\n", `DATABASE_URL="postgresql://shop:` + movePW + `@127.0.0.1/shop"`, true},
		{"other database", "DB_DATABASE=blog\nDB_PASSWORD=old\n", "", false},
		{"look-alike database", "DB_DATABASE=shop2\nDB_PASSWORD=old\n", "", false},
		{"url to other database", "DATABASE_URL=mysql://shop:old@localhost/blog\n", "", false},
		{"no password line", "DB_DATABASE=shop\n", "", false},
		{"empty", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, ok := moveEnv(tc.src, "shop", movePW)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v\n%s", ok, tc.ok, out)
			}
			if !ok {
				if out != tc.src {
					t.Fatal("a refused file must come back unchanged")
				}
				return
			}
			if !strings.Contains(out, tc.want) || strings.Contains(out, ":old@") || strings.Contains(out, "=old") {
				t.Fatalf("got:\n%s\nwant a line %q", out, tc.want)
			}
		})
	}
	if _, ok := moveEnv("DB_DATABASE=shop\nDB_PASSWORD=old\n", "shop", "has space in it 123"); ok {
		t.Fatal("a password outside the safe characters must never be written")
	}
}

func FuzzMoveConfig(f *testing.F) {
	f.Add("define( 'DB_NAME', 'shop' );\ndefine( 'DB_PASSWORD', 'x' );", "DB_DATABASE=shop\nDB_PASSWORD=x")
	f.Add(`define("DB_NAME","shop");define("DB_PASSWORD","");`, "DATABASE_URL=mysql://a:b@h/shop")
	f.Fuzz(func(t *testing.T, wp, env string) {
		for _, fn := range []func(string, string, string) (string, bool){moveWPConfig, moveEnv} {
			for _, src := range []string{wp, env} {
				out, ok := fn(src, "shop", movePW)
				if !ok && out != src {
					t.Fatal("refused input changed")
				}
				if ok && !strings.Contains(out, movePW) {
					t.Fatal("reported set but the password is not there")
				}
			}
		}
	})
}
