// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build labegress

package helper

// Lab-only test for servernest.io#281: real restic backups through the egress check, against a
// two real S3 servers (SeaweedFS and Versity S3 Gateway; path-style and virtual-host-style buckets) and a
// real SFTP server on a non-22 port.
// Throwaway containers only (infrastructure/testlab/run-egress.sh sets them up), never a customer server:
//
//	go test -c -tags labegress -o egresstry ./internal/helper
//	SN_LAB_EGRESS=1 SN_LAB_S3_HOSTS=s3.lab,vgw.lab SN_LAB_PINNED="s3.lab=10.89.0.5,acme-vhost.s3.lab=10.89.0.5,..." ./egresstry -test.run TestLabEgress -test.v
//
// SN_LAB_PINNED names are known only to this test's resolver, not to /etc/hosts: restic can reach
// them only through the egress proxy, so a working backup proves restic used the proxy. Other names
// (s3b.lab, sftp.lab, loop.lab -> 127.0.0.1, meta.lab -> 169.254.169.254) come from /etc/hosts
// through the real resolver. The S3 keys must be the ones configurePayload uses.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

type labDials struct {
	mu   sync.Mutex
	list []string
}

func (d *labDials) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.list = append(d.list, addr)
	d.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

func (d *labDials) take() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	l := d.list
	d.list = nil
	return l
}

// labPinned reads SN_LAB_PINNED (name=ip,...): the names only the test's resolver knows.
func labPinned() map[string]string {
	pinned := map[string]string{}
	for _, kv := range strings.Split(os.Getenv("SN_LAB_PINNED"), ",") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			pinned[k] = v
		}
	}
	return pinned
}

// labOnlyDialed fails the test unless there were dials and every one went to ip:9000, the checked
// address of the S3 server under test (so a run on vgw.lab can't quietly talk to s3.lab).
func labOnlyDialed(t *testing.T, what string, dials []string, ip string) {
	t.Helper()
	want := net.JoinHostPort(ip, "9000")
	if ip == "" || len(dials) == 0 {
		t.Errorf("FAIL %s: no pinned address or no connections through the helper's dialer (%v)", what, dials)
		return
	}
	for _, a := range dials {
		if a != want {
			t.Errorf("FAIL %s: dialled %s, want only %s", what, a, want)
			return
		}
	}
	t.Logf("ok   %s: %d connections, all to %s", what, len(dials), want)
}

func labEnv(t *testing.T) (*AppEnv, *labDials) {
	t.Helper()
	pinned := labPinned()
	d := &labDials{}
	env := &AppEnv{Run: SystemExec, RunInput: SystemExecInput, RunEnv: SystemExecEnv, RunLarge: SystemExecLarge,
		StateDir: t.TempDir(), Lookup: LookupUser, Dial: d.dial,
		Resolve: func(ctx context.Context, host string) ([]string, error) {
			if a, ok := pinned[host]; ok {
				return []string{a}, nil
			}
			return LookupHost(ctx, host)
		}}
	return env, d
}

func TestLabEgress(t *testing.T) {
	if os.Getenv("SN_LAB_EGRESS") != "1" {
		t.Skip("lab only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	step := func(name string, err error) bool {
		if err != nil {
			t.Errorf("FAIL %s: %s", name, strings.ReplaceAll(err.Error(), "\n", " "))
			return false
		}
		t.Logf("ok   %s", name)
		return true
	}
	run := "servernest/lab" + strconv.FormatInt(time.Now().Unix(), 10) // a new repository folder per run
	refused := func(name string, err error, want string) {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("FAIL %s: got %v, want a refusal containing %q", name, err, want)
			return
		}
		t.Logf("ok   %s (refused: %s)", name, err)
	}

	// One run per S3 server (SN_LAB_S3_HOSTS, default s3.lab): different implementations, same checks.
	s3hosts := strings.Split(os.Getenv("SN_LAB_S3_HOSTS"), ",")
	if s3hosts[0] == "" {
		s3hosts = []string{"s3.lab"}
	}
	for _, s3host := range s3hosts {
		// (1) S3, path-style, name known only to the test resolver.
		t.Run("s3-path-style-"+s3host, func(t *testing.T) {
			env, d := labEnv(t)
			h := BackupActions(env)
			op, _, _ := configurePayload(t, env, map[string]any{"endpoint": "https://" + s3host + ":9000", "bucket": "acme-path", "region": "us-east-1", "prefix": run})
			_, err := h["backup.configure"](ctx, op)
			step("S3 path-style configure (restic init via proxy) on "+s3host, err)
			_, err = h["backup.run"](ctx, &ops.Operation{Payload: json.RawMessage(`{}`)})
			step("S3 path-style backup.run on "+s3host, err)
			out, err := h["backup.snapshots"](ctx, &ops.Operation{Payload: json.RawMessage(`{}`)})
			step("S3 path-style snapshots on "+s3host, err)
			t.Logf("snapshots: %v", out)
			labOnlyDialed(t, "S3 path-style dials on "+s3host, d.take(), labPinned()[s3host])
		})

		// (2) Virtual-host-style bucket: restic forced to <bucket>.<endpoint> (as minio-go does for AWS).
		t.Run("s3-virtual-host-"+s3host, func(t *testing.T) {
			env, d := labEnv(t)
			h := BackupActions(env)
			op, _, _ := configurePayload(t, env, map[string]any{"endpoint": "https://" + s3host + ":9000", "bucket": "acme-vhost", "region": "us-east-1", "prefix": run})
			if _, err := h["backup.configure"](ctx, op); !step("S3 virtual-host configure on "+s3host, err) {
				return
			}
			cfg, err := env.loadBackupConfig("")
			if !step("load settings", err) {
				return
			}
			d.take()
			out, err := env.restic(ctx, cfg, "-o", "s3.bucket-lookup=dns", "backup", "--json", "--quiet", "--tag", "servernest", env.StateDir+"/backup/box.key")
			if !step("S3 virtual-host restic backup (-o s3.bucket-lookup=dns) on "+s3host, err) {
				t.Logf("restic: %s", out)
			}
			out, err = env.restic(ctx, cfg, "-o", "s3.bucket-lookup=dns", "snapshots", "--json", "--no-lock")
			step("S3 virtual-host snapshots on "+s3host, err)
			t.Logf("snapshots: %s", strings.TrimSpace(out))
			labOnlyDialed(t, "S3 virtual-host dials on "+s3host, d.take(), labPinned()["acme-vhost."+s3host])
		})
	}

	// Real resolver through /etc/hosts too (no test pin), path-style.
	t.Run("s3-real-resolver", func(t *testing.T) {
		env, d := labEnv(t)
		h := BackupActions(env)
		op, _, _ := configurePayload(t, env, map[string]any{"endpoint": "https://s3b.lab:9000", "bucket": "acme-real", "region": "us-east-1", "prefix": run})
		_, err := h["backup.configure"](ctx, op)
		step("S3 via /etc/hosts configure", err)
		t.Logf("dials: %v", d.take())
	})

	// Refusals: names that point to this server or to metadata, and literal forms.
	t.Run("s3-refusals", func(t *testing.T) {
		env, d := labEnv(t)
		h := BackupActions(env)
		for ep, want := range map[string]string{"https://loop.lab:9000": "not allowed", "https://meta.lab": "not allowed",
			"https://127.1:9000": "not a valid address", "http://127.0.0.1:9000": "use https", "https://[::ffff:127.0.0.1]:9000": "not allowed"} {
			op, _, _ := configurePayload(t, env, map[string]any{"endpoint": ep, "bucket": "acme-bad", "region": "us-east-1"})
			_, err := h["backup.configure"](ctx, op)
			refused("S3 endpoint "+ep, err, want)
		}
		if l := d.take(); len(l) != 0 {
			t.Errorf("FAIL refused endpoints were dialled: %v", l)
		}
	})

	// (3) SFTP on port 2222, password login, host key confirmed, then a run with the existing pin.
	t.Run("sftp-2222", func(t *testing.T) {
		env, d := labEnv(t)
		h := BackupActions(env)
		out, err := h["backup.prepare"](ctx, &ops.Operation{Payload: json.RawMessage(`{"ssh_key":true}`)})
		if !step("SFTP prepare", err) {
			return
		}
		hk, _ := base64.StdEncoding.DecodeString(out.(map[string]any)["public_key"].(string))
		var helperPub [32]byte
		copy(helperPub[:], hk)
		sealed, _ := box.SealAnonymous(nil, []byte(os.Getenv("SN_LAB_SFTP_PASSWORD")), &helperPub, rand.Reader)
		rpub, _, _ := box.GenerateKey(rand.Reader)
		payload := func(host, fp string) *ops.Operation {
			b, _ := json.Marshal(map[string]any{"type": "sftp", "host": host, "port": 2222, "user": "bk", "path": "backups",
				"prefix": strings.TrimPrefix(run, "servernest/"), "auth": "password", "allow_private": true, "host_key_fingerprint": fp,
				"sealed_secret": base64.StdEncoding.EncodeToString(sealed), "reveal_key": base64.StdEncoding.EncodeToString(rpub[:])})
			return &ops.Operation{Payload: b}
		}
		res, err := h["backup.configure"](ctx, payload("sftp.lab", ""))
		if !step("SFTP host keys fetched", err) {
			return
		}
		keys, _ := res.(map[string]any)["host_keys"].([]hostKey)
		if len(keys) == 0 {
			t.Errorf("FAIL no host keys: %v", res)
			return
		}
		t.Logf("host keys: %v", keys)
		_, err = h["backup.configure"](ctx, payload("sftp.lab", keys[0].Fingerprint))
		step("SFTP configure with confirmed key (restic init over ssh to the checked IP)", err)
		kh, _ := os.ReadFile(env.knownHostsFile(""))
		t.Logf("known_hosts: %s", strings.TrimSpace(string(kh)))
		_, err = h["backup.run"](ctx, &ops.Operation{Payload: json.RawMessage(`{}`)})
		step("SFTP backup.run with the existing known_hosts pin", err)
		snaps, err := h["backup.snapshots"](ctx, &ops.Operation{Payload: json.RawMessage(`{}`)})
		step("SFTP snapshots", err)
		t.Logf("snapshots: %v", snaps)
		cfg, _ := env.loadBackupConfig("")
		addr, _ := env.egressResolve(ctx, cfg.SFTPHost, cfg.allowPrivate())
		cmd, _ := env.sftpCommand(cfg, addr)
		t.Logf("ssh command: %s", cmd)
		t.Logf("dials: %v", d.take())

		_, err = h["backup.configure"](ctx, payload("loop.lab", ""))
		refused("SFTP host loop.lab (127.0.0.1)", err, "not allowed")
		_, err = h["backup.configure"](ctx, payload("meta.lab", ""))
		refused("SFTP host meta.lab (169.254.169.254)", err, "not allowed")
		_, err = h["backup.configure"](ctx, payload("127.1", ""))
		refused("SFTP host 127.1", err, "not a valid address")
	})
}
