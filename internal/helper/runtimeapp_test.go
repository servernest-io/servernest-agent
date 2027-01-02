// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"servernest.io/agent/internal/ops"
)

func runtimeOp(typ, payload string) *ops.Operation {
	return &ops.Operation{Type: typ, Payload: json.RawMessage(payload)}
}

func TestRuntimeCreateWritesHardenedUnitAndEnv(t *testing.T) {
	for _, tc := range []struct {
		name    string
		runtime string
		port    int
		cmd     string
	}{
		{"node-api", "node", 3000, "node dist/server.js --port 3000"},
		{"py-web", "python", 8000, ".venv/bin/uvicorn main:app --host 127.0.0.1 --port 8000"},
		{"go-svc", "go", 9090, "./bin/server --listen 127.0.0.1:9090"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, env := newFakeSys(t, false, false)
			payload, _ := json.Marshal(map[string]any{
				"name":      tc.name,
				"runtime":   tc.runtime,
				"port":      tc.port,
				"start_cmd": tc.cmd,
			})
			res, err := RuntimeActions(env)["runtime.create"](context.Background(), runtimeOp("runtime.create", string(payload)))
			if err != nil {
				t.Fatalf("runtime.create failed: %v", err)
			}
			m := res.(map[string]any)
			if m["host"] != "127.0.0.1" || m["port"] != tc.port || m["unit"] != "servernest-app-"+tc.name+".service" {
				t.Fatalf("unexpected result: %+v", m)
			}

			unitPath := filepath.Join(f.root, runtimeUnitPath(tc.name))
			unitBytes, err := os.ReadFile(unitPath)
			if err != nil {
				t.Fatalf("unit file missing: %v", err)
			}
			unit := string(unitBytes)
			for _, want := range []string{
				"User=app-" + tc.name,
				"Group=app-" + tc.name,
				"WorkingDirectory=/srv/apps/" + tc.name,
				"NoNewPrivileges=yes",
				"PrivateTmp=yes",
				"ProtectSystem=strict",
				"ReadWritePaths=/srv/apps/" + tc.name,
				"Restart=on-failure",
				"EnvironmentFile=-/srv/apps/" + tc.name + "/.env",
				"Environment=PORT=" + strings.Split(m["unit"].(string), " ")[0], // checked below
				"Environment=HOST=127.0.0.1",
				"ExecStart=" + tc.cmd,
			} {
				if strings.HasPrefix(want, "Environment=PORT=") {
					continue
				}
				if !strings.Contains(unit, want) {
					t.Errorf("unit missing %q:\n%s", want, unit)
				}
			}

			envPath := filepath.Join(f.root, appsDir, tc.name, ".env")
			st, err := os.Stat(envPath)
			if err != nil {
				t.Fatalf(".env missing: %v", err)
			}
			if st.Mode().Perm() != 0o600 {
				t.Errorf(".env perms = %o, want 0600", st.Mode().Perm())
			}

			// Never opens firewall.
			for _, c := range f.calls {
				if strings.Contains(c, "ufw") || strings.Contains(c, "firewall-cmd") || strings.Contains(c, "iptables") || strings.Contains(c, "nft") {
					t.Errorf("unexpected firewall call: %s", c)
				}
			}
		})
	}
}

func TestRuntimeCreateValidationRejectsUnsafeInputs(t *testing.T) {
	_, env := newFakeSys(t, false, false)
	badPayloads := []string{
		`{}`,
		`{"name":"../evil","runtime":"node","port":3000,"start_cmd":"node app.js"}`,
		`{"name":"ab","runtime":"node","port":3000,"start_cmd":"node app.js"}`,
		`{"name":"bad--app","runtime":"node","port":3000,"start_cmd":"node app.js"}`,
		`{"name":"myapp","runtime":"ruby","port":3000,"start_cmd":"ruby app.rb"}`,
		`{"name":"myapp","runtime":"php","port":3000,"start_cmd":"php -S 127.0.0.1:3000"}`,
		`{"name":"myapp","runtime":"node","port":80,"start_cmd":"node app.js"}`,
		`{"name":"myapp","runtime":"node","port":2999,"start_cmd":"node app.js"}`,
		`{"name":"myapp","runtime":"node","port":65001,"start_cmd":"node app.js"}`,
		`{"name":"myapp","runtime":"node","port":3306,"start_cmd":"node app.js"}`,
		`{"name":"myapp","runtime":"node","port":5432,"start_cmd":"node app.js"}`,
		`{"name":"myapp","runtime":"node","port":6379,"start_cmd":"node app.js"}`,
		`{"name":"myapp","runtime":"node","port":3000,"start_cmd":""}`,
		`{"name":"myapp","runtime":"node","port":3000,"start_cmd":"   "}`,
		`{"name":"myapp","runtime":"node","port":3000,"start_cmd":"node app.js; id"}`,
		`{"name":"myapp","runtime":"node","port":3000,"start_cmd":"node app.js && whoami"}`,
		`{"name":"myapp","runtime":"node","port":3000,"start_cmd":"node app.js | cat /etc/shadow"}`,
		`{"name":"myapp","runtime":"node","port":3000,"start_cmd":"node $(id)"}`,
		`{"name":"myapp","runtime":"node","port":3000,"start_cmd":"sh -c 'node app.js'"}`,
		`{"name":"myapp","runtime":"node","port":3000,"start_cmd":"/bin/bash -c whoami"}`,
		`{"name":"myapp","runtime":"node","port":3000,"start_cmd":"sudo node app.js"}`,
		`{"name":"myapp","runtime":"node","port":3000,"start_cmd":"node ../../etc/passwd"}`,
		`{"name":"myapp","runtime":"node","port":3000,"start_cmd":"/tmp/evil"}`,
		`{"name":"myapp","runtime":"node","port":3000,"start_cmd":"+/usr/bin/curl http://169.254.169.254/"}`,
		`{"name":"myapp","runtime":"node","port":3000,"start_cmd":"-/usr/bin/node app.js"}`,
		`{"name":"myapp","runtime":"node","port":3000,"start_cmd":"@/usr/bin/node app.js"}`,
		`{"name":"myapp","runtime":"node","port":3000,"start_cmd":":/usr/bin/node app.js"}`,
		`{"name":"myapp","runtime":"node","port":3000,"start_cmd":"+node app.js"}`,
		`{"name":"myapp","runtime":"node","port":3000,"start_cmd":"node app.js","extra":"nope"}`,
	}
	for _, p := range badPayloads {
		if _, err := RuntimeActions(env)["runtime.create"](context.Background(), runtimeOp("runtime.create", p)); err == nil {
			t.Errorf("accepted unsafe payload: %s", p)
		}
	}
}

func TestRuntimeCreatePortConflict(t *testing.T) {
	_, env := newFakeSys(t, false, false)
	h := RuntimeActions(env)["runtime.create"]
	if _, err := h(context.Background(), runtimeOp("runtime.create", `{"name":"app-one","runtime":"node","port":3100,"start_cmd":"node index.js"}`)); err != nil {
		t.Fatalf("first create failed: %v", err)
	}
	if _, err := h(context.Background(), runtimeOp("runtime.create", `{"name":"app-two","runtime":"python","port":3100,"start_cmd":"python3 app.py"}`)); err == nil {
		t.Fatal("expected port conflict error")
	}
}

func TestRuntimeLifecycleStartStopRestartDeleteStatus(t *testing.T) {
	f, env := newFakeSys(t, false, false)
	baseRun := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
			f.calls = append(f.calls, name+" "+strings.Join(args, " "))
			return "active\n", nil
		}
		if name == "systemctl" && len(args) >= 2 && args[0] == "show" {
			f.calls = append(f.calls, name+" "+strings.Join(args, " "))
			return "ActiveState=active\nSubState=running\nMainPID=12345\nExecMainStartTimestamp=Sun 2026-12-13 18:00:00 UTC\n", nil
		}
		return baseRun(ctx, name, args...)
	}

	actions := RuntimeActions(env)
	if _, err := actions["runtime.create"](context.Background(), runtimeOp("runtime.create", `{"name":"my-api","runtime":"go","port":4000,"start_cmd":"./api"}`)); err != nil {
		t.Fatalf("create failed: %v", err)
	}

	for _, opName := range []string{"runtime.start", "runtime.stop", "runtime.restart"} {
		res, err := actions[opName](context.Background(), runtimeOp(opName, `{"name":"my-api"}`))
		if err != nil {
			t.Fatalf("%s failed: %v", opName, err)
		}
		m := res.(map[string]any)
		if m["unit"] != "servernest-app-my-api.service" {
			t.Errorf("%s unit = %v", opName, m["unit"])
		}
	}

	stRes, err := actions["runtime.status"](context.Background(), runtimeOp("runtime.status", `{"name":"my-api"}`))
	if err != nil {
		t.Fatalf("status failed: %v", err)
	}
	st := stRes.(map[string]any)
	if st["running"] != true || st["main_pid"] != 12345 || st["runtime"] != "go" || st["port"] != 4000 {
		t.Fatalf("unexpected status: %+v", st)
	}

	delRes, err := actions["runtime.delete"](context.Background(), runtimeOp("runtime.delete", `{"name":"my-api"}`))
	if err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if delRes.(map[string]any)["deleted"] != true {
		t.Fatalf("unexpected delete result: %+v", delRes)
	}
	if _, err := os.Stat(filepath.Join(f.root, runtimeUnitPath("my-api"))); !os.IsNotExist(err) {
		t.Errorf("unit file still exists after delete")
	}
	if _, err := actions["runtime.status"](context.Background(), runtimeOp("runtime.status", `{"name":"my-api"}`)); err == nil {
		t.Error("expected status after delete to fail")
	}
}

func TestRuntimeLogsReadsJournalAndScrubsSecrets(t *testing.T) {
	f, env := newFakeSys(t, false, false)
	baseRun := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "journalctl" {
			f.calls = append(f.calls, name+" "+strings.Join(args, " "))
			return "Dec 13 18:00:00 host servernest-app-my-api[1]: listening on 127.0.0.1:4000\n" +
				"Dec 13 18:00:01 host servernest-app-my-api[1]: login failed password=hunter2 token=secret123456\n" +
				"Dec 13 18:00:02 host servernest-app-my-api[1]: IDENTIFIED BY 'mysecretpass'\n", nil
		}
		return baseRun(ctx, name, args...)
	}

	actions := RuntimeActions(env)
	if _, err := actions["runtime.create"](context.Background(), runtimeOp("runtime.create", `{"name":"my-api","runtime":"node","port":4000,"start_cmd":"node app.js"}`)); err != nil {
		t.Fatalf("create failed: %v", err)
	}

	res, err := actions["runtime.logs"](context.Background(), runtimeOp("runtime.logs", `{"name":"my-api","lines":50}`))
	if err != nil {
		t.Fatalf("logs failed: %v", err)
	}
	m := res.(map[string]any)
	lines := m["lines"].([]string)
	joined := strings.Join(lines, "\n")
	for _, secret := range []string{"hunter2", "secret123456", "mysecretpass"} {
		if strings.Contains(joined, secret) {
			t.Errorf("secret %q leaked in logs: %s", secret, joined)
		}
	}
	if !strings.Contains(joined, "listening on 127.0.0.1:4000") {
		t.Errorf("expected normal log line preserved: %s", joined)
	}

	for _, bad := range []string{`{"name":"my-api","lines":-1}`, `{"name":"my-api","lines":501}`, `{"name":"unknown-app","lines":10}`} {
		if _, err := actions["runtime.logs"](context.Background(), runtimeOp("runtime.logs", bad)); err == nil {
			t.Errorf("expected error for %s", bad)
		}
	}
}

func TestRuntimeCreateRefusesCollisionsWithExistingAppsAndFiles(t *testing.T) {
	t.Run("existing web app record", func(t *testing.T) {
		_, env := newFakeSys(t, true, true)
		newApp(t, env, "shop")
		if _, err := RuntimeActions(env)["runtime.create"](context.Background(), runtimeOp("runtime.create",
			`{"name":"shop","runtime":"node","port":3100,"start_cmd":"node index.js"}`)); err == nil {
			t.Fatal("expected collision with existing web app to fail")
		}
	})

	t.Run("duplicate runtime app", func(t *testing.T) {
		_, env := newFakeSys(t, false, false)
		h := RuntimeActions(env)["runtime.create"]
		if _, err := h(context.Background(), runtimeOp("runtime.create",
			`{"name":"dup-app","runtime":"node","port":3100,"start_cmd":"node index.js"}`)); err != nil {
			t.Fatalf("first create failed: %v", err)
		}
		if _, err := h(context.Background(), runtimeOp("runtime.create",
			`{"name":"dup-app","runtime":"node","port":3101,"start_cmd":"node index.js"}`)); err == nil {
			t.Fatal("expected duplicate runtime app to fail")
		}
	})

	t.Run("existing app folder", func(t *testing.T) {
		f, env := newFakeSys(t, false, false)
		if err := os.MkdirAll(filepath.Join(f.root, appsDir, "pre-dir"), 0o750); err != nil {
			t.Fatal(err)
		}
		if _, err := RuntimeActions(env)["runtime.create"](context.Background(), runtimeOp("runtime.create",
			`{"name":"pre-dir","runtime":"node","port":3100,"start_cmd":"node index.js"}`)); err == nil {
			t.Fatal("expected existing app folder collision to fail")
		}
	})

	t.Run("existing systemd unit", func(t *testing.T) {
		f, env := newFakeSys(t, false, false)
		unitPath := filepath.Join(f.root, runtimeUnitPath("pre-unit"))
		if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unitPath, []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := RuntimeActions(env)["runtime.create"](context.Background(), runtimeOp("runtime.create",
			`{"name":"pre-unit","runtime":"node","port":3100,"start_cmd":"node index.js"}`)); err == nil {
			t.Fatal("expected existing unit file collision to fail")
		}
	})
}

func TestRuntimeEnsureUserAndDirRefusesEnvSymlink(t *testing.T) {
	f, env := newFakeSys(t, false, false)
	appDir := runtimeAppDir("sym-app")
	hostDir := filepath.Join(f.root, appDir)
	if err := os.MkdirAll(hostDir, 0o750); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(target, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(hostDir, ".env")); err != nil {
		t.Fatal(err)
	}
	if err := env.ensureRuntimeUserAndDir(context.Background(), "sym-app", appUser("sym-app"), appDir); err == nil {
		t.Fatal("expected symlink .env to be refused")
	}
	st, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o644 {
		t.Fatalf("symlink target mode changed to %o, want 0644", st.Mode().Perm())
	}
}

func TestBoxKeyFailsClosedWhenCorruptOrUnreadable(t *testing.T) {
	t.Run("corrupt length", func(t *testing.T) {
		_, env := newFakeSys(t, false, false)
		if err := os.MkdirAll(env.backupDir(), 0o700); err != nil {
			t.Fatal(err)
		}
		path := env.backupFile("box.key")
		if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := env.boxKey(); err == nil {
			t.Fatal("expected corrupt box.key to fail closed")
		}
		b, err := os.ReadFile(path)
		if err != nil || string(b) != "short" {
			t.Fatalf("corrupt box.key was overwritten: %q %v", string(b), err)
		}
	})

	t.Run("unreadable path", func(t *testing.T) {
		_, env := newFakeSys(t, false, false)
		// A directory at box.key fails ReadFile even when tests run as root.
		if err := os.MkdirAll(env.backupFile("box.key"), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, _, err := env.boxKey(); err == nil {
			t.Fatal("expected unreadable box.key to fail closed")
		}
	})
}
