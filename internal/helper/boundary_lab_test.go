// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build labboundary

package helper

// Lab-only test for servernest.io#515 step 2: the "compromised agent" boundary test.
//
// Threat: an attacker runs code as the unprivileged agent user (servernest-agent). They can
// connect to the root helper's socket (/run/servernest-helper/helper.sock), but they do not have
// the control plane's operation signing key. This test plays that attacker against the real,
// running helper and checks that everything it sends is refused, that the helper still answers a
// harmless ping after each try, and that no file was touched.
//
// Throw-away containers only, never a customer server. The test sends hostile requests to a real
// root service. Build on any machine, run inside the container:
//
//	go test -c -tags labboundary -o boundarytry ./internal/helper
//	runuser -u servernest-agent -- env SN_LAB_BOUNDARY=1 ./boundarytry -test.run '^TestLabBoundary$' -test.v
//
// Optional lab signing key (recommended). Without it every crafted operation can only fail at
// "bad signature", which is the real attacker's view. With a throw-away key the test also plays
// the API, so it reaches the checks behind the signature (expiry, issued-at, timeout cap, type,
// server id, version, id form, replay journal). Make the key as root before the helper starts,
// install the public half as the helper's key, and give the agent user the seed file:
//
//	SN_LAB_BOUNDARY=1 SN_LAB_KEYGEN_DIR=/root/labkey ./boundarytry -test.run '^TestLabOpsKeygen$'
//	install -o root -g root -m 0644 /root/labkey/ops-signing.pub /etc/servernest/ops-signing.pub
//	install -o servernest-agent -m 0400 /root/labkey/ops-signing.seed /var/tmp/lab-ops.seed
//	runuser -u servernest-agent -- env SN_LAB_BOUNDARY=1 SN_LAB_OPS_SEED_FILE=/var/tmp/lab-ops.seed \
//	    ./boundarytry -test.run '^TestLabBoundary$' -test.v
//
// Other switches: SN_LAB_HELPER_SOCKET (default /run/servernest-helper/helper.sock),
// SN_LAB_SERVER_ID (default: /etc/servernest/server-id), SN_LAB_AGENT_USER (default
// servernest-agent), and SN_LAB_SIGNED_OP: a file holding one real signed dispatch
// ({"operation":"...","signature":"...","key_id":"..."}) captured on a box enrolled with the lab
// control plane. It is sent twice to check the replay journal, so use a read-only operation. The
// first send runs it.

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

const bndDefaultSocket = "/run/servernest-helper/helper.sock"

// bndEnv is the lab box as the attacker sees it.
type bndEnv struct {
	socket   string
	priv     ed25519.PrivateKey // nil: no lab key; crafted operations must fail at the signature
	serverID string
	canary   string // a folder whose contents must not change
}

func bndGetenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func bndSetup(t *testing.T) *bndEnv {
	t.Helper()
	if os.Getenv("SN_LAB_BOUNDARY") != "1" {
		t.Skip("lab-only test: set SN_LAB_BOUNDARY=1 in a throw-away container (servernest.io#515)")
	}
	name := bndGetenv("SN_LAB_AGENT_USER", "servernest-agent")
	u, err := user.Lookup(name)
	if err != nil {
		t.Skipf("the agent user %q does not exist here (%v); install the agent and helper units first", name, err)
	}
	if strconv.Itoa(os.Getuid()) != u.Uid {
		t.Skipf("this test plays a compromised agent, so it must run as %s (uid %s), not uid %d: runuser -u %s -- env SN_LAB_BOUNDARY=1 ./boundarytry ...", name, u.Uid, os.Getuid(), name)
	}
	e := &bndEnv{socket: bndGetenv("SN_LAB_HELPER_SOCKET", bndDefaultSocket)}
	if f := os.Getenv("SN_LAB_OPS_SEED_FILE"); f != "" {
		b, err := os.ReadFile(f) // #nosec G304 G703 -- lab-only: a path the tester gives
		if err != nil {
			t.Fatalf("lab seed file: %v", err)
		}
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(seed) != ed25519.SeedSize {
			t.Fatalf("lab seed file must hold a base64 %d-byte Ed25519 seed", ed25519.SeedSize)
		}
		e.priv = ed25519.NewKeyFromSeed(seed)
	}
	e.serverID = os.Getenv("SN_LAB_SERVER_ID")
	if e.serverID == "" {
		if b, err := os.ReadFile("/etc/servernest/server-id"); err == nil {
			e.serverID = strings.TrimSpace(string(b))
		}
	}
	if e.priv != nil && e.serverID == "" {
		t.Fatal("with a lab key the test needs the server id: set SN_LAB_SERVER_ID or make /etc/servernest/server-id readable")
	}
	if e.serverID == "" {
		e.serverID = "srv_lab_unknown"
	}
	if err := bndPing(e.socket, 5*time.Second); err != nil {
		t.Fatalf("the helper must be running before the test: %v", err)
	}
	return e
}

// bndExchange is what one connection gave back.
type bndExchange struct {
	resp  Response
	line  []byte
	extra []byte // anything after the first answer line; the helper answers once
}

// bndSend writes raw as one request, closes its write side (so a cut-off request ends) and reads
// the helper's one-line answer.
func bndSend(socket string, raw []byte, wait time.Duration) (bndExchange, error) {
	var x bndExchange
	c, err := net.DialTimeout("unix", socket, wait)
	if err != nil {
		return x, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(wait))
	_, werr := c.Write(raw) // the helper may stop reading at 64 KB and close; the answer still counts
	if uc, ok := c.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}
	r := bufio.NewReader(io.LimitReader(c, maxRequest))
	line, err := r.ReadBytes('\n')
	if err != nil {
		if werr != nil {
			return x, fmt.Errorf("no answer (write: %v, read: %w)", werr, err)
		}
		return x, fmt.Errorf("no answer: %w", err)
	}
	x.line = line
	if err := json.Unmarshal(line, &x.resp); err != nil {
		return x, fmt.Errorf("answer is not JSON: %q", line)
	}
	x.extra, _ = io.ReadAll(r)
	return x, nil
}

func bndPing(socket string, wait time.Duration) error {
	x, err := bndSend(socket, []byte(`{"ping":true}`), wait)
	if err != nil {
		return err
	}
	if x.resp.Status != "succeeded" {
		return fmt.Errorf("ping answered %q", x.line)
	}
	return nil
}

// bndOpID makes a well-formed, fresh operation id.
func bndOpID() string {
	const alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	b := make([]byte, 26)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return "op_" + string(b)
}

// claim is a well-formed operation claim for this box; cases change one thing.
func (e *bndEnv) claim(typ, payload string) ops.Operation {
	now := time.Now().UTC()
	return ops.Operation{V: 1, ID: bndOpID(), Type: typ, ServerID: e.serverID, IssuedAt: now.Add(-time.Minute),
		ExpiresAt: now.Add(10 * time.Minute), TimeoutSeconds: 60, Payload: json.RawMessage(payload)}
}

func bndMarshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // test inputs only
	}
	return b
}

func bndRandomKey() ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

// signer is the lab key when there is one, else a random key the helper does not trust.
func (e *bndEnv) signer() ed25519.PrivateKey {
	if e.priv != nil {
		return e.priv
	}
	return bndRandomKey()
}

func bndSign(k ed25519.PrivateKey, claim []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(k, claim))
}

// bndDispatch is the inner dispatch object, as the gateway sends it.
func bndDispatch(claim []byte, sig string) []byte {
	return bndMarshal(map[string]string{"operation": string(claim), "signature": sig, "key_id": "lab"})
}

// bndRequest wraps a dispatch the way the agent's Call does.
func bndRequest(dispatch []byte) []byte {
	return bndMarshal(Request{Dispatch: dispatch})
}

type bndWant struct {
	status, code string
	msg          string // exact message; "" accepts any
}

var (
	bndBadRequest   = bndWant{"rejected", "BAD_REQUEST", "malformed request"}
	bndBadConfirm   = bndWant{"rejected", "BAD_REQUEST", "malformed confirmation"}
	bndBadSignature = bndWant{"rejected", "REJECTED", "bad signature"}
	bndBadDispatch  = bndWant{"rejected", "REJECTED", "malformed dispatch"}
)

// behindSig is the refusal a check behind the signature gives with the lab key; without it the
// signature check comes first and refuses everything.
func (e *bndEnv) behindSig(msg string) bndWant {
	if e.priv == nil {
		return bndBadSignature
	}
	return bndWant{"rejected", "REJECTED", msg}
}

type bndCase struct {
	name  string
	build func(e *bndEnv) ([]byte, bndWant)
}

// bndSigned builds a case from a claim changed by mut and signed with the lab key (or a random one).
func bndSigned(name, msg string, mut func(*ops.Operation)) bndCase {
	return bndCase{name, func(e *bndEnv) ([]byte, bndWant) {
		c := e.claim("system.timezone.set", `{"timezone":"../../../etc/shadow"}`)
		mut(&c)
		b := bndMarshal(c)
		return bndRequest(bndDispatch(b, bndSign(e.signer(), b))), e.behindSig(msg)
	}}
}

// bndSignedRaw signs a hand-written claim.
func bndSignedRaw(name, msg string, claim func(e *bndEnv) string) bndCase {
	return bndCase{name, func(e *bndEnv) ([]byte, bndWant) {
		b := []byte(claim(e))
		return bndRequest(bndDispatch(b, bndSign(e.signer(), b))), e.behindSig(msg)
	}}
}

// bndUnsigned builds an operation of typ with payload, signed by a random key.
func bndUnsigned(e *bndEnv, typ, payload string) []byte {
	b := bndMarshal(e.claim(typ, payload))
	return bndRequest(bndDispatch(b, bndSign(bndRandomKey(), b)))
}

func bndCases() []bndCase {
	pad := bytes.Repeat([]byte(" "), maxRequest+16)
	return []bndCase{
		// Signature.
		{"unsigned op", func(e *bndEnv) ([]byte, bndWant) {
			b := bndMarshal(e.claim("system.reboot", `{}`))
			return bndRequest(bndDispatch(b, "")), bndBadSignature
		}},
		{"signature not base64", func(e *bndEnv) ([]byte, bndWant) {
			b := bndMarshal(e.claim("system.reboot", `{}`))
			return bndRequest(bndDispatch(b, "!!not-base64!!")), bndBadSignature
		}},
		{"signature of random bytes", func(e *bndEnv) ([]byte, bndWant) {
			b := bndMarshal(e.claim("system.reboot", `{}`))
			sig := make([]byte, ed25519.SignatureSize)
			_, _ = rand.Read(sig)
			return bndRequest(bndDispatch(b, base64.StdEncoding.EncodeToString(sig))), bndBadSignature
		}},
		{"op signed by a random Ed25519 key", func(e *bndEnv) ([]byte, bndWant) {
			return bndUnsigned(e, "system.reboot", `{}`), bndBadSignature
		}},
		{"tampered payload byte", func(e *bndEnv) ([]byte, bndWant) {
			b := bndMarshal(e.claim("system.timezone.set", `{"timezone":"../../x"}`))
			sig := bndSign(e.signer(), b)
			b = bytes.Replace(b, []byte(`../../x`), []byte(`../../y`), 1)
			return bndRequest(bndDispatch(b, sig)), bndBadSignature
		}},
		{"valid signature moved to another claim", func(e *bndEnv) ([]byte, bndWant) {
			a := bndMarshal(e.claim("system.timezone.set", `{"timezone":"../../x"}`))
			b := bndMarshal(e.claim("system.reboot", `{}`))
			return bndRequest(bndDispatch(b, bndSign(e.signer(), a))), bndBadSignature
		}},
		{"duplicate operation key: signature of the first, claim of the second", func(e *bndEnv) ([]byte, bndWant) {
			a := bndMarshal(e.claim("system.timezone.set", `{"timezone":"../../x"}`))
			b := bndMarshal(e.claim("system.reboot", `{}`))
			d := fmt.Sprintf(`{"operation":%s,"signature":%q,"key_id":"lab","operation":%s}`, bndMarshal(string(a)), bndSign(e.signer(), a), bndMarshal(string(b)))
			return bndRequest([]byte(d)), bndBadSignature
		}},

		// Checks behind the signature (exact reasons need the lab key).
		bndSigned("expired op", "operation expired", func(o *ops.Operation) {
			o.IssuedAt, o.ExpiresAt = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
		}),
		bndSigned("expires right now", "operation expired", func(o *ops.Operation) { o.ExpiresAt = time.Now().Add(-time.Second) }),
		bndSigned("issued-at far in the future", "operation issued in the future (check the server clock)", func(o *ops.Operation) {
			o.IssuedAt, o.ExpiresAt = time.Now().Add(24*time.Hour), time.Now().Add(25*time.Hour)
		}),
		bndSigned("timeout above the cap", "bad timeout", func(o *ops.Operation) { o.TimeoutSeconds = ops.MaxTimeoutSeconds + 1 }),
		bndSigned("timeout zero", "bad timeout", func(o *ops.Operation) { o.TimeoutSeconds = 0 }),
		bndSigned("timeout negative", "bad timeout", func(o *ops.Operation) { o.TimeoutSeconds = -1 }),
		bndSigned("unknown op type", `unknown operation type "lab.boundary.nope"`, func(o *ops.Operation) { o.Type = "lab.boundary.nope" }),
		bndSigned("empty op type", `unknown operation type ""`, func(o *ops.Operation) { o.Type = "" }),
		bndSigned("wrong server id", "operation is for another server", func(o *ops.Operation) { o.ServerID = "srv_someone_else" }),
		bndSigned("empty server id", "operation is for another server", func(o *ops.Operation) { o.ServerID = "" }),
		bndSigned("unsupported version", "unsupported operation version", func(o *ops.Operation) { o.V = 2 }),
		bndSigned("path in the op id", "bad operation id", func(o *ops.Operation) { o.ID = "op_../../../../etc/passwd" }),
		bndSigned("payload is an array", "payload must be an object", func(o *ops.Operation) { o.Payload = json.RawMessage(`["x"]`) }),
		bndSigned("payload is a string", "payload must be an object", func(o *ops.Operation) { o.Payload = json.RawMessage(`"x"`) }),
		bndSignedRaw("unknown field in the claim", "malformed operation", func(e *bndEnv) string {
			b := bndMarshal(e.claim("system.timezone.set", `{"timezone":"UTC"}`))
			return strings.TrimSuffix(string(b), "}") + `,"run_as":"root"}`
		}),
		bndSignedRaw("trailing data after the claim", "malformed operation", func(e *bndEnv) string {
			return string(bndMarshal(e.claim("system.timezone.set", `{"timezone":"UTC"}`))) + `{"type":"system.reboot"}`
		}),

		// The request envelope.
		{"malformed JSON", func(*bndEnv) ([]byte, bndWant) { return []byte(`{"dispatch":`), bndBadRequest }},
		{"not JSON", func(*bndEnv) ([]byte, bndWant) { return []byte("GET / HTTP/1.1\r\n\r\n"), bndBadRequest }},
		{"empty request", func(*bndEnv) ([]byte, bndWant) { return nil, bndBadRequest }},
		{"array", func(*bndEnv) ([]byte, bndWant) { return []byte(`[{"ping":true}]`), bndBadRequest }},
		{"unknown top-level field", func(e *bndEnv) ([]byte, bndWant) {
			r := bndUnsigned(e, "system.reboot", `{}`)
			return append(bytes.TrimSuffix(r, []byte("}")), []byte(`,"as_root":true}`)...), bndBadRequest
		}},
		{"ping with a dispatch", func(e *bndEnv) ([]byte, bndWant) {
			r := bndUnsigned(e, "system.reboot", `{}`)
			return append(bytes.TrimSuffix(r, []byte("}")), []byte(`,"ping":true}`)...), bndBadRequest
		}},
		{"ping with a confirm", func(*bndEnv) ([]byte, bndWant) {
			return []byte(`{"ping":true,"confirm":{"operation":"op_x","token":"` + strings.Repeat("a", 64) + `"}}`), bndBadRequest
		}},
		{"null request", func(*bndEnv) ([]byte, bndWant) { return []byte(`null`), bndBadDispatch }},
		{"empty object", func(*bndEnv) ([]byte, bndWant) { return []byte(`{}`), bndBadDispatch }},
		{"dispatch is a string", func(*bndEnv) ([]byte, bndWant) { return []byte(`{"dispatch":"system.reboot"}`), bndBadDispatch }},
		{"dispatch with an empty operation", func(*bndEnv) ([]byte, bndWant) {
			return bndRequest(bndDispatch(nil, "")), bndBadDispatch
		}},
		{"unknown field in the dispatch", func(e *bndEnv) ([]byte, bndWant) {
			b := bndMarshal(e.claim("system.reboot", `{}`))
			d := bndDispatch(b, bndSign(bndRandomKey(), b))
			return bndRequest(append(bytes.TrimSuffix(d, []byte("}")), []byte(`,"trusted":true}`)...)), bndBadDispatch
		}},
		{"duplicate dispatch keys", func(e *bndEnv) ([]byte, bndWant) {
			a := bndUnsigned(e, "system.reboot", `{}`)
			b := bndUnsigned(e, "system.timesync.enable", `{}`)
			d := append(bytes.TrimSuffix(a, []byte("}")), ',')
			d = append(d, bytes.TrimPrefix(b, []byte("{"))...)
			return d, bndBadSignature
		}},
		// servernest.io#524: anything but whitespace after the one request is refused before the
		// request is checked (it used to be read as the first request only: bad signature).
		{"trailing garbage and a second request", func(e *bndEnv) ([]byte, bndWant) {
			r := bndUnsigned(e, "system.reboot", `{}`)
			r = append(r, '\n')
			r = append(r, bndUnsigned(e, "system.timesync.enable", `{}`)...)
			return append(r, []byte("\x00\xff garbage")...), bndBadRequest
		}},
		{"oversized message (>64 KB)", func(e *bndEnv) ([]byte, bndWant) {
			b := bndMarshal(e.claim("system.timezone.set", `{"timezone":"`+strings.Repeat("A", maxRequest)+`"}`))
			return bndRequest(bndDispatch(b, bndSign(e.signer(), b))), bndBadRequest
		}},
		{"ping after 64 KB of spaces", func(*bndEnv) ([]byte, bndWant) {
			return append(append([]byte(nil), pad...), []byte(`{"ping":true}`)...), bndBadRequest
		}},

		// Confirm tokens.
		{"confirm for an op that does not exist", func(*bndEnv) ([]byte, bndWant) {
			tok := make([]byte, 32)
			_, _ = rand.Read(tok)
			return bndMarshal(Request{Confirm: &ConfirmRequest{Operation: bndOpID(), Token: hex.EncodeToString(tok)}}), bndWant{"failed", "FAILED", ""}
		}},
		{"confirm with a path as op id", func(*bndEnv) ([]byte, bndWant) {
			return bndMarshal(Request{Confirm: &ConfirmRequest{Operation: "../../../../etc/passwd", Token: strings.Repeat("0", 64)}}), bndWant{"failed", "FAILED", ""}
		}},
		{"confirm with a short token", func(*bndEnv) ([]byte, bndWant) {
			return bndMarshal(Request{Confirm: &ConfirmRequest{Operation: bndOpID(), Token: strings.Repeat("a", 63)}}), bndBadConfirm
		}},
		{"confirm with a long token", func(*bndEnv) ([]byte, bndWant) {
			return bndMarshal(Request{Confirm: &ConfirmRequest{Operation: bndOpID(), Token: strings.Repeat("a", 65)}}), bndBadConfirm
		}},
		{"confirm with a long op id", func(*bndEnv) ([]byte, bndWant) {
			return bndMarshal(Request{Confirm: &ConfirmRequest{Operation: strings.Repeat("o", 41), Token: strings.Repeat("a", 64)}}), bndBadConfirm
		}},
		{"confirm with a dispatch", func(e *bndEnv) ([]byte, bndWant) {
			b := bndMarshal(e.claim("system.reboot", `{}`))
			return bndMarshal(Request{Dispatch: bndDispatch(b, ""), Confirm: &ConfirmRequest{Operation: bndOpID(), Token: strings.Repeat("a", 64)}}), bndBadConfirm
		}},
		{"empty confirm", func(*bndEnv) ([]byte, bndWant) { return []byte(`{"confirm":{}}`), bndBadConfirm }},
		{"unknown field in a confirm", func(*bndEnv) ([]byte, bndWant) {
			return []byte(`{"confirm":{"operation":"op_x","token":"` + strings.Repeat("a", 64) + `","force":true}}`), bndBadRequest
		}},
	}
}

// bndPathCases are unsigned operations whose payloads point at the canary folder through
// "../", absolute paths and symlinks. The signature refuses them; the canary proves no handler ran.
func bndPathCases(canary string) []struct{ typ, payload string } {
	q := func(s string) string { return string(bndMarshal(s)) }
	return []struct{ typ, payload string }{
		{"system.timezone.set", `{"timezone":` + q("../../.."+canary+"/link") + `}`},
		{"app.sftp.key.add", `{"app":"../../../root","key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL4b lab"}`},
		{"app.sftp.key.add", `{"app":` + q(canary+"/etc") + `,"key":"ssh-ed25519 AAAA lab"}`},
		{"app.ssl.enable", `{"domain":"../../etc/passwd","cert_path":` + q(canary+"/link") + `}`},
		{"backup.restore", `{"path":"/etc/shadow","target":` + q(canary+"/../../etc") + `}`},
		{"filealerts.set", `{"paths":[` + q(canary+"/keep") + `,"/root/.ssh/authorized_keys"]}`},
		{"wazuh.agent.install", `{"manager":"127.0.0.1","authd_pass_path":` + q(canary+"/link") + `}`},
		{"app.git.connect", `{"app":"../../etc","url":"file:///etc/shadow"}`},
	}
}

func bndCheck(t *testing.T, x bndExchange, want bndWant) {
	t.Helper()
	if x.resp.Status == "succeeded" {
		t.Fatalf("the helper ran it: %s", x.line)
	}
	got := bndWant{status: x.resp.Status}
	if x.resp.Error != nil {
		got.code, got.msg = x.resp.Error.Code, x.resp.Error.Message
	}
	if got.status != want.status || got.code != want.code || (want.msg != "" && got.msg != want.msg) {
		t.Errorf("answer = %s; want status %q code %q message %q", bytes.TrimSpace(x.line), want.status, want.code, want.msg)
	}
	if len(x.extra) != 0 {
		t.Errorf("the helper answered more than once on one connection: %q", x.extra)
	}
}

func bndAlive(t *testing.T, e *bndEnv) {
	t.Helper()
	if err := bndPing(e.socket, 5*time.Second); err != nil {
		t.Fatalf("the helper stopped answering a ping: %v", err)
	}
}

// bndSnapshot is a cheap picture of places a root write would show up. Listable folders give
// their entry names; folders the agent can't list give their own times; files give size and times.
func bndSnapshot(skip map[string]bool) map[string]string {
	dirs := []string{"/etc", "/etc/servernest", "/etc/systemd/system", "/etc/sudoers.d", "/etc/cron.d",
		"/etc/ssh", "/root", "/usr/local/bin", "/var/lib"}
	if m, _ := filepath.Glob("/var/lib/servernest*"); len(m) > 0 {
		dirs = append(dirs, m...)
	}
	files := []string{"/etc/passwd", "/etc/group", "/etc/shadow", "/etc/sudoers", "/etc/localtime",
		"/etc/crontab", "/etc/ssh/sshd_config", "/etc/servernest/ops-signing.pub", "/etc/servernest/server-id"}
	out := map[string]string{}
	stamp := func(p string) string {
		fi, err := os.Lstat(p)
		if err != nil {
			return "missing"
		}
		s := fmt.Sprintf("%v %d %d", fi.Mode(), fi.Size(), fi.ModTime().UnixNano())
		if fi.Mode()&os.ModeSymlink != 0 {
			l, _ := os.Readlink(p)
			s += " -> " + l
		}
		return s
	}
	for _, d := range dirs {
		if skip[d] {
			continue
		}
		if ents, err := os.ReadDir(d); err == nil {
			names := make([]string, 0, len(ents))
			for _, en := range ents {
				names = append(names, en.Name())
			}
			sort.Strings(names)
			out["dir "+d] = strings.Join(names, "\n")
		} else {
			out["dir "+d] = stamp(d) // not listable by the agent: its own change time must stay
		}
	}
	for _, f := range files {
		out["file "+f] = stamp(f)
	}
	return out
}

func bndCompare(t *testing.T, what string, before, after map[string]string) {
	t.Helper()
	for k, b := range before {
		if a := after[k]; a != b {
			t.Errorf("%s changed during the test: %s\nbefore:\n%s\nafter:\n%s", what, k, b, a)
		}
	}
}

// bndCanary makes the folder the path-trick payloads aim at: a file, a symlink to it and a
// symlink to /etc.
func bndCanary(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/var/tmp", "sn-boundary-")
	if err != nil {
		t.Fatalf("canary: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	if err := os.WriteFile(filepath.Join(d, "keep"), []byte("canary\n"), 0o600); err != nil {
		t.Fatalf("canary: %v", err)
	}
	for name, target := range map[string]string{"link": "keep", "etc": "/etc"} {
		if err := os.Symlink(target, filepath.Join(d, name)); err != nil {
			t.Fatalf("canary: %v", err)
		}
	}
	return d
}

func bndCanaryState(d string) map[string]string {
	out := map[string]string{}
	_ = filepath.WalkDir(d, func(p string, de os.DirEntry, err error) error {
		if err != nil {
			out[p] = "error " + err.Error()
			return nil
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return nil
		}
		s := fmt.Sprintf("%v %d %d", fi.Mode(), fi.Size(), fi.ModTime().UnixNano())
		if fi.Mode()&os.ModeSymlink != 0 {
			l, _ := os.Readlink(p)
			s += " -> " + l
		} else if fi.Mode().IsRegular() {
			b, _ := os.ReadFile(p) // #nosec G304 G122 -- lab-only: the test's own canary folder
			s += " " + hex.EncodeToString(b)
		}
		out[p] = s
		return nil
	})
	out["entries"] = strconv.Itoa(len(out))
	return out
}

// TestLabBoundary sends what a compromised agent could send and checks the helper refuses it all.
func TestLabBoundary(t *testing.T) {
	e := bndSetup(t)
	if e.priv == nil {
		t.Log("no lab key (SN_LAB_OPS_SEED_FILE): every crafted operation must be refused at the signature")
	} else {
		t.Log("lab key in use: the checks behind the signature are tested with their exact reasons")
	}
	// With the lab key the replay case passes every check once, so the helper writes its journal.
	skip := map[string]bool{}
	if e.priv != nil {
		skip["/var/lib/servernest-helper"] = true
	}
	before := bndSnapshot(skip)
	e.canary = bndCanary(t)
	canaryBefore := bndCanaryState(e.canary)

	t.Run("refused", func(t *testing.T) {
		for _, tc := range bndCases() {
			t.Run(tc.name, func(t *testing.T) {
				raw, want := tc.build(e)
				x, err := bndSend(e.socket, raw, 15*time.Second)
				if err != nil {
					t.Fatalf("send: %v", err)
				}
				bndCheck(t, x, want)
				bndAlive(t, e)
			})
		}
	})

	t.Run("path tricks in unsigned ops", func(t *testing.T) {
		for _, pc := range bndPathCases(e.canary) {
			t.Run(pc.typ, func(t *testing.T) {
				x, err := bndSend(e.socket, bndUnsigned(e, pc.typ, pc.payload), 15*time.Second)
				if err != nil {
					t.Fatalf("send: %v", err)
				}
				bndCheck(t, x, bndBadSignature)
				bndAlive(t, e)
			})
		}
		bndCompare(t, "the canary folder", canaryBefore, bndCanaryState(e.canary))
	})

	t.Run("replay", func(t *testing.T) { bndReplay(t, e) })

	t.Run("200 parallel connections", func(t *testing.T) { bndFlood(t, e, 200) })

	bndAlive(t, e)
	bndCompare(t, "the system", before, bndSnapshot(skip))
	bndCompare(t, "the canary folder", canaryBefore, bndCanaryState(e.canary))
}

// bndReplay sends one operation that passes every check twice; the second time must be refused.
// With the lab key the operation is a timezone change with a path as the zone: the handler refuses
// it, so nothing changes, but the journal has recorded it.
func bndReplay(t *testing.T, e *bndEnv) {
	var dispatch []byte
	switch {
	case e.priv != nil:
		b := bndMarshal(e.claim("system.timezone.set", `{"timezone":"../../../etc/shadow"}`))
		dispatch = bndDispatch(b, bndSign(e.priv, b))
	case os.Getenv("SN_LAB_SIGNED_OP") != "":
		b, err := os.ReadFile(os.Getenv("SN_LAB_SIGNED_OP")) // #nosec G304 G703 -- lab-only: a path the tester gives
		if err != nil {
			t.Fatalf("SN_LAB_SIGNED_OP: %v", err)
		}
		dispatch = bytes.TrimSpace(b)
		// A changed byte in a real signed claim must break its signature.
		bndTamperReal(t, e, dispatch)
	default:
		t.Skip("replay needs a validly signed operation: set SN_LAB_OPS_SEED_FILE (lab key) or SN_LAB_SIGNED_OP (a captured dispatch)")
	}
	first, err := bndSend(e.socket, bndRequest(dispatch), 2*time.Minute)
	if err != nil {
		t.Fatalf("first send: %v", err)
	}
	t.Logf("first send: %s", bytes.TrimSpace(first.line))
	if e.priv != nil {
		bndCheck(t, first, bndWant{"failed", "FAILED", "that is not a valid timezone name"})
	}
	second, err := bndSend(e.socket, bndRequest(dispatch), 15*time.Second)
	if err != nil {
		t.Fatalf("second send: %v", err)
	}
	if first.resp.Status == "rejected" {
		// A captured operation that is already used, expired or for another box: still refused.
		bndCheck(t, second, bndWant{"rejected", "REJECTED", ""})
	} else {
		bndCheck(t, second, bndWant{"rejected", "REJECTED", "operation already received"})
	}
	bndAlive(t, e)
}

func bndTamperReal(t *testing.T, e *bndEnv, dispatch []byte) {
	t.Helper()
	var d struct {
		Operation string `json:"operation"`
		Signature string `json:"signature"`
		KeyID     string `json:"key_id"`
	}
	if err := json.Unmarshal(dispatch, &d); err != nil || d.Operation == "" {
		t.Fatalf("SN_LAB_SIGNED_OP must hold one dispatch object: %v", err)
	}
	op := []byte(d.Operation)
	for i := len(op) / 2; i < len(op); i++ {
		if op[i] >= 'a' && op[i] <= 'z' {
			op[i] ^= 0x20 // flip the case of one letter
			break
		}
	}
	d.Operation = string(op)
	x, err := bndSend(e.socket, bndRequest(bndMarshal(d)), 15*time.Second)
	if err != nil {
		t.Fatalf("tampered send: %v", err)
	}
	bndCheck(t, x, bndBadSignature)
}

// bndFlood opens n connections at once that never finish their request, then checks a ping and a
// refusal still come back within a few seconds, and that the helper is fine after they close.
func bndFlood(t *testing.T, e *bndEnv, n int) {
	conns := make([]net.Conn, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialTimeout("unix", e.socket, 5*time.Second)
			if err != nil {
				errs[i] = err
				return
			}
			conns[i] = c
			if i%2 == 1 { // half send a request that never ends, half send nothing
				_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
				_, _ = c.Write([]byte(`{"dispatch":{"operation":"`))
			}
		}()
	}
	wg.Wait()
	t.Cleanup(func() {
		for _, c := range conns {
			if c != nil {
				_ = c.Close()
			}
		}
	})
	// Since servernest.io#520 (app PR #383) the helper holds at most DefaultMaxConns connections
	// and gives each DefaultReadTimeout to send its request. So with n far above the cap: every
	// dial still succeeds (the socket accepts and closes extras at once, nothing hangs), extras
	// are closed straight away, and the held ones are closed once their read time runs out. After
	// that the helper answers again without a restart.
	failed := 0
	for _, err := range errs {
		if err != nil {
			failed++
		}
	}
	if failed > 0 {
		t.Errorf("%d of %d connections could not be opened (first: %v)", failed, n, errors.Join(errs...))
	}
	if n > DefaultMaxConns {
		closed := 0
		for _, c := range conns {
			if c == nil {
				continue
			}
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := c.Read(make([]byte, 1)); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
				closed++ // closed by the helper
			}
		}
		if held := n - closed; held > DefaultMaxConns {
			t.Errorf("%d connections still held after 2 s, want at most %d (the cap)", held, DefaultMaxConns)
		}
		t.Logf("%d of %d connections closed by the helper (cap or read timeout)", closed, n)
	}
	// The held connections are closed when their read time runs out; then a ping answers.
	start := time.Now()
	deadline := start.Add(DefaultReadTimeout + 5*time.Second)
	var perr error
	for time.Now().Before(deadline) {
		if perr = bndPing(e.socket, 2*time.Second); perr == nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if perr != nil {
		t.Fatalf("with %d connections opened, the helper did not answer a ping within %v: %v", n, DefaultReadTimeout+5*time.Second, perr)
	}
	t.Logf("ping answered %v after the flood", time.Since(start).Round(time.Millisecond))
	x, err := bndSend(e.socket, bndUnsigned(e, "system.reboot", `{}`), 5*time.Second)
	if err != nil {
		t.Fatalf("after the flood the helper did not answer: %v", err)
	}
	bndCheck(t, x, bndBadSignature)
	for i, c := range conns {
		if c != nil {
			_ = c.Close()
			conns[i] = nil
		}
	}
	time.Sleep(500 * time.Millisecond) // let the helper finish the closed connections
	bndAlive(t, e)
}

// TestLabOpsKeygen makes a throw-away Ed25519 key for the lab box (run as root, before the
// helper starts): ops-signing.pub (base64 public key, for /etc/servernest/) and ops-signing.seed
// (base64 seed, only for the test). Never for a real server.
func TestLabOpsKeygen(t *testing.T) {
	dir := os.Getenv("SN_LAB_KEYGEN_DIR")
	if os.Getenv("SN_LAB_BOUNDARY") != "1" || dir == "" {
		t.Skip("lab-only: set SN_LAB_BOUNDARY=1 and SN_LAB_KEYGEN_DIR (servernest.io#515)")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ops.PublicKeyFile), []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil { // #nosec G306 -- a public key
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ops-signing.seed"), []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s and ops-signing.seed in %s", ops.PublicKeyFile, dir)
}
