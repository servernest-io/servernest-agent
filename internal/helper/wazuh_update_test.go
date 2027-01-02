// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

func TestWazuhVersionLess(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		less bool
	}{
		{"4.14.10", "4.14.11", true}, {"4.14.11", "4.14.10", false}, {"4.14.10", "4.14.10", false},
		{"4.9.0", "4.14.0", true}, {"v4.14.9-1", "4.14.10", true}, {"", "4.14.11", false},
		{"4.14", "4.14.11", false}, {"4.14.x", "4.14.11", false}, {"4.14.10", "junk", false},
	} {
		if got := wazuhVersionLess(tc.a, tc.b); got != tc.less {
			t.Errorf("%q < %q = %v", tc.a, tc.b, got)
		}
	}
}

func TestWazuhBackup(t *testing.T) {
	_, e := newFakeSys(t, false, false)
	mustWrite(t, e.path("/var/ossec/etc/ossec.conf"), "<ossec_config/>")
	mustWrite(t, e.path("/var/ossec/etc/client.keys"), "001 web1 any key")
	mustWrite(t, e.path("/etc/wazuh-indexer/opensearch.yml"), "x")
	mustWrite(t, e.path("/var/ossec/logs/alerts/alerts.json"), "not in the backup")
	_ = os.Symlink("/etc/passwd", e.path("/var/ossec/etc/link"))
	outside := t.TempDir()
	mustWrite(t, filepath.Join(outside, "shadow"), "secret")
	_ = os.Symlink(outside, e.path("/var/ossec/etc/linkdir")) // a folder link must not be followed either
	start := time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)
	var p string
	for i := 0; i < 5; i++ {
		var err error
		if p, err = e.wazuhBackup(start.Add(time.Duration(i)*time.Minute), "4.14.10"); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.HasSuffix(p, "wazuh-20261125-100400-4.14.10.tar.gz") {
		t.Fatalf("name %s", p)
	}
	if m, _ := filepath.Glob(e.path(wazuhBackupDir + "/wazuh-*.tar.gz")); len(m) != wazuhBackupsKept {
		t.Fatalf("kept %d backups", len(m))
	}
	if fi, _ := os.Stat(e.path(p)); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if fi, _ := os.Stat(e.path(wazuhBackupDir)); fi.Mode().Perm() != 0o700 {
		t.Fatalf("folder mode %v", fi.Mode())
	}
	f, _ := os.Open(e.path(p))
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	got := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		got[h.Name] = string(b)
	}
	if got["var/ossec/etc/client.keys"] != "001 web1 any key" || got["etc/wazuh-indexer/opensearch.yml"] != "x" {
		t.Fatalf("missing files: %v", keysOf(got))
	}
	for name := range got {
		if strings.Contains(name, "alerts") || strings.HasSuffix(name, "/link") || strings.Contains(name, "linkdir") || strings.HasPrefix(name, "/") || strings.Contains(name, "..") || got[name] == "secret" {
			t.Errorf("unexpected entry %q", name)
		}
	}
}

func keysOf(m map[string]string) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	return k
}

// updateServer is a Wazuh server with the given installed version; restarts work, ports never open.
func updateServer(t *testing.T, installed string) (*[]string, *AppEnv) {
	t.Helper()
	return updateServerParts(t, installed, nil)
}

// updateServerParts: parts maps a package to its own version (a stopped earlier update).
func updateServerParts(t *testing.T, installed string, parts map[string]string) (*[]string, *AppEnv) {
	t.Helper()
	_, e := hardenServer(t, wazuhAPIYMLText)
	calls := &[]string{}
	e.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		c := name + " " + strings.Join(args, " ")
		*calls = append(*calls, c)
		if name == "dpkg-query" {
			if v, ok := parts[args[len(args)-1]]; ok {
				return v + "-1", nil
			}
			return installed + "-1", nil
		}
		return "", nil
	}
	// A stand-in for Wazuh's template, with its hash pinned for this test only.
	tmpl := []byte(`{"index_patterns":["wazuh-alerts-4.x-*"]}`)
	sum := sha256.Sum256(tmpl)
	oldDL := wazuhTemplateDL
	wazuhTemplateDL = wazuhDownload{URL: oldDL.URL, SHA256: hex.EncodeToString(sum[:]), Max: oldDL.Max}
	t.Cleanup(func() { wazuhTemplateDL = oldDL })
	e.Fetch = func(ctx context.Context, url string, w io.Writer, max int64) error {
		_, err := w.Write(tmpl)
		return err
	}
	return calls, e
}

func TestWazuhServerUpdateRefuses(t *testing.T) {
	op := &ops.Operation{Payload: json.RawMessage(`{}`)}
	for _, v := range []string{wazuhServerVersion, "9.0.0"} {
		calls, e := updateServer(t, v)
		if _, err := e.wazuhServerUpdate(context.Background(), op); err == nil || !strings.Contains(err.Error(), "nothing to update") {
			t.Fatalf("%s: got %v", v, err)
		}
		for _, c := range *calls {
			if strings.HasPrefix(c, "systemctl") || strings.HasPrefix(c, "apt-get") {
				t.Fatalf("%s: changed something: %q", v, *calls)
			}
		}
	}
	_, e := updateServer(t, "4.14.10")
	if _, err := e.wazuhServerUpdate(context.Background(), &ops.Operation{Payload: json.RawMessage(`{"version":"1.0.0"}`)}); err == nil {
		t.Fatal("a payload was accepted: only this agent's version may be installed")
	}
}

func TestWazuhServerUpdateStopsBeforeAnythingWhenTheDownloadFails(t *testing.T) {
	calls, e := updateServer(t, "4.14.10")
	e.Fetch = func(ctx context.Context, url string, w io.Writer, max int64) error { return os.ErrNotExist }
	if _, err := e.wazuhServerUpdate(context.Background(), &ops.Operation{Payload: json.RawMessage(`{}`)}); err == nil || !strings.Contains(err.Error(), "did not start") {
		t.Fatalf("got %v", err)
	}
	for _, c := range *calls {
		if strings.HasPrefix(c, "systemctl") || strings.HasPrefix(c, "apt-get") {
			t.Fatalf("changed something before the download: %q", *calls)
		}
	}
	if m, _ := filepath.Glob(e.path(wazuhBackupDir + "/wazuh-*-4.14.10.tar.gz")); len(m) != 1 {
		t.Fatal("no backup before the update")
	}
}

func TestWazuhServerUpdateOrderAndFailure(t *testing.T) {
	calls, e := updateServer(t, "4.14.10")
	// Nothing listens on 9200 in a test: the update stops at the search database.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := e.wazuhServerUpdate(ctx, &ops.Operation{Payload: json.RawMessage(`{}`)})
	if err == nil || !strings.Contains(err.Error(), "while updating wazuh-indexer") || !strings.Contains(err.Error(), wazuhBackupDir) {
		t.Fatalf("got %v", err)
	}
	want := []string{
		"apt-get update",
		"systemctl stop wazuh-dashboard",
		"systemctl stop filebeat",
		"apt-get install -y --no-install-recommends --allow-change-held-packages -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold wazuh-indexer=" + wazuhServerVersion + "-1",
		"systemctl restart wazuh-indexer",
		"systemctl start wazuh-indexer", "systemctl start wazuh-manager", "systemctl start filebeat", "systemctl start wazuh-dashboard",
		"apt-mark hold wazuh-indexer wazuh-manager filebeat wazuh-dashboard",
	}
	var got []string
	for _, c := range *calls {
		if !strings.HasPrefix(c, "dpkg-query") {
			got = append(got, c)
		}
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestWazuhServerUpdateFinishesAStoppedUpdate(t *testing.T) {
	// An earlier try updated the search database and the manager, then stopped.
	calls, e := updateServerParts(t, "4.14.10", map[string]string{"wazuh-indexer": wazuhServerVersion, "wazuh-manager": wazuhServerVersion})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := e.wazuhServerUpdate(ctx, &ops.Operation{Payload: json.RawMessage(`{}`)})
	if err == nil || strings.Contains(err.Error(), "nothing to update") {
		t.Fatalf("a half-done update was not picked up: %v", err)
	}
	if ranCmd(*calls, "apt-get install -y --no-install-recommends --allow-change-held-packages -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold wazuh-indexer=") {
		t.Fatalf("installed a part that was already updated: %q", *calls)
	}
	if m, _ := filepath.Glob(e.path(wazuhBackupDir + "/wazuh-*-4.14.10.tar.gz")); len(m) != 1 {
		t.Fatal("the backup is not named after the oldest part")
	}
}
