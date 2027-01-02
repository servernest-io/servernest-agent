// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build labweb

package helper

// Lab-only proof for servernest.io#327: own web server rules per site on real Nginx and
// Apache. Builds only with -tags labweb, runs only with SN_LAB_WEB=1, in a throwaway
// container (infrastructure/testlab/run-ownrules.sh):
//
//	go test -c -tags labweb -o webtry ./internal/helper
//	SN_LAB_WEB=1 SN_LAB_STACK=nginx ./webtry -test.run TestLabOwnRules -test.v
//
// A static site "shop" (shop.lab.test). An own rule answers /own; an own rule that tries to
// serve hidden files must lose to ServerNest's block; a broken file is refused with its name
// and the site keeps working; a file others can write is refused; a site change keeps the files.

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

func TestLabOwnRules(t *testing.T) {
	if os.Getenv("SN_LAB_WEB") != "1" {
		t.Skip("lab only")
	}
	ctx := context.Background()
	stack := os.Getenv("SN_LAB_STACK")
	if stack == "" {
		stack = stackNginx
	}
	run := func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := SystemExecLarge(ctx, name, args...)
		if err != nil {
			t.Logf("$ %s %s -> %v\n%s", name, strings.Join(args, " "), err, labTail(out))
		}
		return out, err
	}
	env := &AppEnv{Run: run, RunInput: SystemExecInput, RunEnv: SystemExecEnv, RunLarge: SystemExecLarge, Stream: SystemStream,
		StateDir: "/var/lib/servernest-labrules", Lookup: LookupUser}
	// The same handlers as the agent, limited per system family as it does.
	h := map[string]ops.Handler{}
	for _, m := range []map[string]ops.Handler{StackActions(env), AppActions(env), CustomActions(env)} {
		for k, v := range m {
			h[k] = v
		}
	}
	rhel := false
	switch {
	case HasAPT("/"):
	case HasDNF("/"):
		UseRHELLayout() // as the agent does at start on these systems
		LimitToPreview(h)
		rhel = true
	default:
		UseSUSELayout()
		LimitToSUSE(h)
		rhel = true
	}
	act := func(typ, payload string) (any, error) {
		fn, ok := h[typ]
		if !ok {
			t.Fatalf("%s is not offered on this system", typ)
		}
		return fn(ctx, phpOp(typ, payload))
	}
	if rhel {
		stack = stackNginx // Nginx only on these systems
	} else if _, err := act("web.stack.set", `{"stack":"`+stack+`"}`); err != nil {
		t.Fatalf("web.stack.set: %v", err)
	}
	if _, err := act("app.create", `{"name":"shop","domain":"shop.lab.test","runtime":"static"}`); err != nil {
		t.Fatalf("app.create: %v", err)
	}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "PRETTY_NAME=") {
				t.Logf("system: %s, stack: %s", strings.Trim(l[12:], `"`), stack)
			}
		}
	}
	_ = os.WriteFile(filepath.Join(appsDir, "shop", "public", ".env"), []byte("SECRET=1\n"), 0o644)

	kind, dir := "nginx", customNginxDir("shop")
	ownOK := "location = /own { default_type text/plain; return 200 \"own-rule\"; }\n" +
		"location ~ /\\.env { allow all; }\n" // must lose to ServerNest's hidden-file block
	broken := "rewrit ^/x /y;\n"
	if stack == stackApache {
		kind, dir = "apache", customApacheDir("shop")
		ownOK = "Redirect 302 /own /own-target\n" +
			"<LocationMatch \"/\\.env\">\n    Require all granted\n</LocationMatch>\n" // must lose to ServerNest's block
		broken = "Rewrit ^/x /y\n"
	}
	own := filepath.Join(dir, "lab.conf")
	t.Logf("| Step | Result |")
	t.Logf("|---|---|")
	step := func(name string, ok bool, detail string) {
		t.Helper()
		res := "ok"
		if !ok {
			res = "FAIL"
			t.Errorf("%s: %s", name, detail)
		}
		t.Logf("| %s | %s %s |", name, res, labClip(detail))
	}

	if err := os.WriteFile(own, []byte(ownOK), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := act("app.rules.apply", `{"name":"shop"}`)
	step("apply a good "+kind+" file", err == nil, labErr(err)+" "+labClip(fmt.Sprint(out)))
	time.Sleep(2 * time.Second)
	st, loc := ownGet("/own")
	if stack == stackApache {
		step("own rule answers /own", st == 302 && strings.HasSuffix(loc, "/own-target"), strconv.Itoa(st)+" "+loc)
	} else {
		step("own rule answers /own", st == 200, strconv.Itoa(st))
	}
	st, _ = ownGet("/.env")
	step("hidden file still blocked (ServerNest's rule wins)", st == 403 || st == 404, strconv.Itoa(st))

	// A site change rewrites the config; the own file stays as it was.
	rec, _ := env.readApp("shop")
	web, err := env.openWeb(ctx, "shop", false)
	if err == nil {
		err = env.applyWeb(ctx, web, rec, "the site")
	}
	b, _ := os.ReadFile(own)
	step("site change keeps the own file", err == nil && string(b) == ownOK, labErr(err))

	// A broken file: refused with its name, the site keeps answering.
	_ = os.WriteFile(own, []byte(broken), 0o644)
	_, err = act("app.rules.apply", `{"name":"shop"}`)
	step("broken file refused with its name", err != nil && strings.Contains(err.Error(), "lab.conf"), labErr(err))
	st, _ = ownGet("/")
	step("site still answers after the refusal", st == 200, strconv.Itoa(st))

	// A file others can write: refused before anything is written.
	_ = os.WriteFile(own, []byte(ownOK), 0o644)
	_ = os.Chmod(own, 0o666)
	_, err = act("app.rules.apply", `{"name":"shop"}`)
	step("file others can write refused", err != nil && strings.Contains(err.Error(), "chmod go-w"), labErr(err))
	_ = os.Chmod(own, 0o644)
	_, err = act("app.rules.apply", `{"name":"shop"}`)
	step("fixed file applied again", err == nil, labErr(err))
}

// ownGet asks this machine's port 80 for shop.lab.test, without following redirects.
func ownGet(path string) (int, string) {
	c, err := net.DialTimeout("tcp", "127.0.0.1:80", 5*time.Second)
	if err != nil {
		return 0, err.Error()
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("GET " + path + " HTTP/1.1\r\nHost: shop.lab.test\r\nConnection: close\r\n\r\n")); err != nil {
		return 0, err.Error()
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Location")
}

func labErr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
