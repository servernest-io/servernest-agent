// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"servernest.io/agent/internal/ops"
)

func TestWazuhRejectsBadServerAddresses(t *testing.T) {
	for _, bad := range []string{"", "a b", "x;rm -rf /", "<address>", "a..b", "-x"} {
		e := &AppEnv{Root: t.TempDir(), StateDir: t.TempDir()}
		payload := []byte(`{"manager":` + quote(bad) + `,"sealed_secret":""}`)
		if _, err := e.wazuhInstall(context.Background(), &ops.Operation{Payload: payload}); err == nil || !strings.Contains(err.Error(), "address") {
			t.Fatalf("%q: got %v", bad, err)
		}
	}
}

func quote(s string) string { return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"` }

func TestWazuhManagerIsReadFromConfig(t *testing.T) {
	root := t.TempDir()
	e := &AppEnv{Root: root}
	conf := filepath.Join(root, wazuhConf)
	if err := os.MkdirAll(filepath.Dir(conf), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte("<client><address>MANAGER_IP</address></client>"), 0o640); err != nil {
		t.Fatal(err)
	}
	if got := e.wazuhManager(); got != "" {
		t.Fatalf("placeholder counts as not set: %q", got)
	}
	if err := os.WriteFile(conf, []byte("<client><address>10.0.0.5</address></client>"), 0o640); err != nil {
		t.Fatal(err)
	}
	if got := e.wazuhManager(); got != "10.0.0.5" {
		t.Fatalf("got %q", got)
	}
}

func TestWazuhAlertsHidesRawLogs(t *testing.T) {
	_, env := newFakeSys(t, true, true)
	f := env.path(wazuhAlertsFile)
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		t.Fatal(err)
	}
	body := `{"timestamp":"t1","rule":{"level":3,"id":"1","description":"low"},"agent":{"name":"a"}}
not json
{"timestamp":"t2","rule":{"level":7,"id":"5710","description":"bad login"},"agent":{"name":"web1"},"full_log":"password=secret"}
{"timestamp":"t3","rule":{"level":12,"id":"9","description":"worse"},"agent":{"name":"web2"}}
{"timestamp":"t4","rule":{"level":7,"id":"35100","description":"CIS Benchmark: Ensure inactive password lock is 30 days or less.","groups":["sca"]},"agent":{"name":"web2"}}
`
	if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	got, ok := env.wazuhAlerts()
	// The SCA settings check (t4) is advice, not an attack: skipped (servernest.io#203).
	if !ok || len(got) != 2 || got[0].At != "t3" || got[1].Agent != "web1" {
		t.Fatalf("%v %+v", ok, got)
	}
}

func TestWazuhAlertsNotAServer(t *testing.T) {
	_, env := newFakeSys(t, true, true)
	if _, ok := env.wazuhAlerts(); ok {
		t.Fatal("agent-only server reported as Wazuh server")
	}
}

func TestWazuhManagerConfig(t *testing.T) {
	in := "<auth>\n<use_password>no</use_password>\n</auth>\n<indexer>\n<hosts>\n<host>https://0.0.0.0:9200</host>\n</hosts>\n</indexer>\n<other>x</other>"
	out, err := wazuhManagerConfig([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<use_password>yes</use_password>", "<host>https://127.0.0.1:9200</host>", "<other>x</other>"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("wazuhManagerConfig() is missing %q in %s", want, out)
		}
	}
	// Run twice, the same result.
	again, err := wazuhManagerConfig(out)
	if err != nil || string(again) != string(out) {
		t.Errorf("wazuhManagerConfig() is not stable: %v", err)
	}
	// A file without the parts we change is refused, not half changed.
	if _, err := wazuhManagerConfig([]byte("<auth></auth>")); err == nil {
		t.Error("wazuhManagerConfig() accepted a file without the enrolment setting")
	}
}
