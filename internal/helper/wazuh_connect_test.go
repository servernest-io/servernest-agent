// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

const testKeyLine = "007 shop-server any 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// fakeConnectAPI stands in for the Wazuh API of the customer's Wazuh server (servernest.io#434).
type fakeConnectAPI struct {
	existing   string // status of an existing machine with the same name, "" for none
	groupErr   bool
	groupQuiet bool // refuses the group change the way Wazuh does: HTTP 200 with error 1
	groupLate  int  // refuses this many times first, then accepts
	groupTries int
	key        string // what POST /agents answers as the key, base64
	calls      []string
}

func (f *fakeConnectAPI) start(t *testing.T, e *AppEnv) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls = append(f.calls, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
		if r.URL.Path == "/security/user/authenticate" {
			_, _ = w.Write([]byte(`{"data":{"token":"tok"},"error":0}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/agents":
			if f.existing == "" {
				_, _ = w.Write([]byte(`{"data":{"affected_items":[]},"error":0}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"id":"004","status":"` + f.existing + `"}]},"error":0}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/agents":
			_, _ = w.Write([]byte(`{"data":{"affected_items":["` + r.URL.Query().Get("agents_list") + `"]},"error":0}`))
		case r.Method == http.MethodPost && r.URL.Path == "/agents":
			var b map[string]string
			if json.NewDecoder(r.Body).Decode(&b) != nil || b["ip"] != "any" || len(b) != 2 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"data":{"id":"007","key":"` + f.key + `"},"error":0}`))
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/agents/007/group/"):
			f.groupTries++
			switch {
			case f.groupErr:
				w.WriteHeader(http.StatusInternalServerError)
			case f.groupQuiet || f.groupTries <= f.groupLate:
				// What Wazuh really does when it refuses: HTTP 200, error 1, the machine under failed_items.
				_, _ = w.Write([]byte(`{"data":{"affected_items":[],"failed_items":[{"error":{"code":1701,"message":"Agent does not exist"},"id":["007"]}]},"error":1}`))
			default:
				_, _ = w.Write([]byte(`{"data":{"affected_items":["007"],"failed_items":[]},"error":0}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	e.WazuhAPI, e.WazuhAPIURL = srv.Client(), srv.URL
}

func connectServer(t *testing.T, api *fakeConnectAPI) *AppEnv {
	t.Helper()
	old := wazuhGroupRetry
	wazuhGroupRetry = 0
	t.Cleanup(func() { wazuhGroupRetry = old })
	_, e := newFakeSys(t, false, false)
	mustWrite(t, e.path(wazuhAPILoginFile), "api-pass")
	mustWrite(t, e.path(wazuhAnalysisd), "")
	if api.key == "" {
		api.key = base64.StdEncoding.EncodeToString([]byte(testKeyLine))
	}
	api.start(t, e)
	return e
}

func addPayload(name, group string, pub *[32]byte) []byte {
	b, _ := json.Marshal(map[string]string{"name": name, "group": group, "box_key": base64.StdEncoding.EncodeToString(pub[:])})
	return b
}

func TestWazuhServerAgentAddSealsTheKeyForTheTargetOnly(t *testing.T) {
	api := &fakeConnectAPI{}
	e := connectServer(t, api)
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	out, err := e.wazuhServerAgentAdd(context.Background(), &ops.Operation{Payload: addPayload("shop-server", "linux-web", pub)})
	if err != nil {
		t.Fatal(err)
	}
	res := out.(map[string]any)
	if res["id"] != "007" || res["group"] != "linux-web" {
		t.Fatalf("result = %v", res)
	}
	raw, _ := base64.StdEncoding.DecodeString(res["sealed_key"].(string))
	if strings.Contains(string(raw), "0123456789abcdef") {
		t.Fatal("the key is readable in the result")
	}
	opened, ok := box.OpenAnonymous(nil, raw, pub, priv)
	if !ok || string(opened) != testKeyLine {
		t.Fatalf("the target can't open its key: %q", opened)
	}
	other, otherPriv, _ := box.GenerateKey(rand.Reader)
	if _, ok := box.OpenAnonymous(nil, raw, other, otherPriv); ok {
		t.Fatal("another key opened the sealed machine key")
	}
	if want := "PUT /agents/007/group/linux-web?force_single_group=true"; !strings.Contains(strings.Join(api.calls, "\n"), want) {
		t.Fatalf("no group set: %v", api.calls)
	}
}

func TestWazuhServerAgentAddRefusals(t *testing.T) {
	pub, _, _ := box.GenerateKey(rand.Reader)
	for _, tc := range []struct {
		name, machine, group string
		api                  fakeConnectAPI
		want                 string
	}{
		{"odd name", "shop server", "linux-web", fakeConnectAPI{}, "name"},
		{"name with a path", "../x", "linux-web", fakeConnectAPI{}, "name"},
		{"group not on the list", "shop", "windows-desktop", fakeConnectAPI{}, "group"},
		{"group with a path", "shop", "linux-web/../x", fakeConnectAPI{}, "group"},
		{"an active machine has the name", "shop", "linux-web", fakeConnectAPI{existing: "active"}, "already connected"},
		{"key for another machine", "shop", "linux-web", fakeConnectAPI{key: base64.StdEncoding.EncodeToString([]byte(testKeyLine))}, "key"},
		{"key that isn't base64", "shop-server", "linux-web", fakeConnectAPI{key: "%%%"}, "key"},
		{"key with a second line", "shop-server", "linux-web", fakeConnectAPI{key: base64.StdEncoding.EncodeToString([]byte(testKeyLine + "\n008 x any " + strings.Repeat("a", 64)))}, "key"},
		{"group can't be set", "shop-server", "linux-web", fakeConnectAPI{groupErr: true}, "group"},
		{"group refused with HTTP 200", "shop-server", "linux-web", fakeConnectAPI{groupQuiet: true}, "group"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := tc.api
			e := connectServer(t, &api)
			_, err := e.wazuhServerAgentAdd(context.Background(), &ops.Operation{Payload: addPayload(tc.machine, tc.group, pub)})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error about %q", err, tc.want)
			}
			if tc.api.groupErr && !strings.Contains(strings.Join(api.calls, "\n"), "DELETE /agents?agents_list=007") {
				t.Fatalf("the half-made machine was left behind: %v", api.calls)
			}
		})
	}
}

func TestWazuhServerAgentAddRetriesALateGroup(t *testing.T) {
	api := &fakeConnectAPI{groupLate: 2}
	e := connectServer(t, api)
	pub, _, _ := box.GenerateKey(rand.Reader)
	if _, err := e.wazuhServerAgentAdd(context.Background(), &ops.Operation{Payload: addPayload("shop-server", "linux-web", pub)}); err != nil {
		t.Fatal(err)
	}
	if api.groupTries != 3 {
		t.Fatalf("group tries = %d, want 3", api.groupTries)
	}
}

func TestWazuhServerAgentAddReplacesAnEarlierTry(t *testing.T) {
	for _, status := range []string{"never_connected", "disconnected", "pending"} {
		api := &fakeConnectAPI{existing: status}
		e := connectServer(t, api)
		pub, _, _ := box.GenerateKey(rand.Reader)
		if _, err := e.wazuhServerAgentAdd(context.Background(), &ops.Operation{Payload: addPayload("shop-server", "linux-server", pub)}); err != nil {
			t.Fatalf("%s: %v", status, err)
		}
		if !strings.Contains(strings.Join(api.calls, "\n"), "DELETE /agents?agents_list=004") {
			t.Fatalf("%s: the earlier entry was not replaced: %v", status, api.calls)
		}
	}
}

func TestWazuhServerAgentAddOnlyOnAWazuhServer(t *testing.T) {
	_, e := newFakeSys(t, false, false)
	pub, _, _ := box.GenerateKey(rand.Reader)
	if _, err := e.wazuhServerAgentAdd(context.Background(), &ops.Operation{Payload: addPayload("shop", "linux-web", pub)}); err == nil || !strings.Contains(err.Error(), "not a Wazuh server") {
		t.Fatalf("got %v", err)
	}
	if _, err := e.wazuhServerAgentAdd(context.Background(), &ops.Operation{Payload: []byte(`{"name":"shop","group":"linux-web","box_key":"x","extra":1}`)}); err == nil {
		t.Fatal("an unknown field was accepted")
	}
}

func agentConf(t *testing.T, e *AppEnv) {
	t.Helper()
	mustWrite(t, e.path(wazuhConf), "<ossec_config><client><server><address>MANAGER_IP</address></server></client></ossec_config>")
}

func TestWazuhInstallKeyWritesClientKeysAndNoPassword(t *testing.T) {
	f, e := newFakeSys(t, false, false)
	f.users["root"], f.users["wazuh"] = true, true
	agentConf(t, e)
	mustWrite(t, e.path(wazuhPassFile), "old-password\n")
	pub, _, err := e.boxKey()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealPassword(testKeyLine, pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.wazuhInstallKey("203.0.113.10", sealed); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(e.path(wazuhClientKey))
	if err != nil || string(b) != testKeyLine+"\n" {
		t.Fatalf("client.keys = %q, %v", b, err)
	}
	if st, _ := os.Stat(e.path(wazuhClientKey)); st.Mode().Perm() != 0o640 {
		t.Fatalf("client.keys mode = %v", st.Mode().Perm())
	}
	if _, err := os.Stat(e.path(wazuhPassFile)); !os.IsNotExist(err) {
		t.Fatal("the join password file was kept")
	}
	if e.wazuhManager() != "203.0.113.10" {
		t.Fatalf("manager = %q", e.wazuhManager())
	}
}

func TestWazuhInstallKeyRefusesWhatItCantTrust(t *testing.T) {
	f, e := newFakeSys(t, false, false)
	f.users["root"], f.users["wazuh"] = true, true
	agentConf(t, e)
	other, _, _ := box.GenerateKey(rand.Reader)
	pub, _, _ := e.boxKey()
	sealedForOther, _ := sealPassword(testKeyLine, other)
	notAKey, _ := sealPassword("007 shop any short", pub)
	for name, sealed := range map[string]string{"sealed for another server": sealedForOther, "not a key line": notAKey, "not base64": "%%%"} {
		if err := e.wazuhInstallKey("203.0.113.10", sealed); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := os.Stat(e.path(wazuhClientKey)); !os.IsNotExist(err) {
		t.Fatal("a refused key still wrote client.keys")
	}
}

func TestWazuhInstallTakesAKeyOrAPasswordNotBoth(t *testing.T) {
	_, e := newFakeSys(t, false, false)
	payload := []byte(`{"manager":"203.0.113.10","sealed_secret":"abc","sealed_key":"def"}`)
	if _, err := e.wazuhInstall(context.Background(), &ops.Operation{Payload: payload}); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("got %v", err)
	}
}

func FuzzWazuhCheckKey(f *testing.F) {
	f.Add(base64.StdEncoding.EncodeToString([]byte(testKeyLine)), "007", "shop-server")
	f.Add("", "007", "x")
	f.Add(base64.StdEncoding.EncodeToString([]byte("007 shop-server any "+strings.Repeat("g", 64))), "007", "shop-server")
	f.Fuzz(func(t *testing.T, b64, id, name string) {
		line, err := wazuhCheckKey(b64, id, name)
		if err != nil {
			return
		}
		if strings.ContainsAny(line, "\r\n\x00") || !wazuhClientKeyRe.MatchString(line) || !strings.HasPrefix(line, id+" "+name+" ") {
			t.Fatalf("accepted %q for %s/%s", line, id, name)
		}
	})
}

func groupOp(id, group string) *ops.Operation {
	b, _ := json.Marshal(map[string]string{"id": id, "group": group})
	return &ops.Operation{Type: "wazuh.server.agent.group", Payload: b}
}

func TestWazuhServerAgentGroupMovesAMachine(t *testing.T) {
	api := &fakeConnectAPI{}
	e := connectServer(t, api)
	for _, g := range WazuhGroupNames() {
		mustWrite(t, e.path(wazuhSharedDir+"/"+g+"/agent.conf"), "x")
	}
	out, err := e.wazuhServerAgentGroup(context.Background(), groupOp("007", "linux-server"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.(map[string]any)["machines"]; !ok {
		t.Fatalf("no machine list in %v", out)
	}
	if want := "PUT /agents/007/group/linux-server?force_single_group=true"; !strings.Contains(strings.Join(api.calls, "\n"), want) {
		t.Fatalf("group not set: %v", api.calls)
	}
}

func TestWazuhServerAgentGroupRefusals(t *testing.T) {
	for _, tc := range []struct{ name, id, group, want string }{
		{"the Wazuh server itself", "000", "linux-server", "unknown machine"},
		{"id with a path", "../7", "linux-server", "unknown machine"},
		{"id too long", "1234567", "linux-server", "unknown machine"},
		{"group not on the list", "007", "default", "unknown group"},
		{"group with a path", "007", "linux-web/../x", "unknown group"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeConnectAPI{}
			e := connectServer(t, api)
			if _, err := e.wazuhServerAgentGroup(context.Background(), groupOp(tc.id, tc.group)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if strings.Contains(strings.Join(api.calls, "\n"), "PUT ") {
				t.Fatalf("something was changed: %v", api.calls)
			}
		})
	}
	t.Run("Wazuh refuses with HTTP 200", func(t *testing.T) {
		api := &fakeConnectAPI{groupQuiet: true}
		e := connectServer(t, api)
		for _, g := range WazuhGroupNames() {
			mustWrite(t, e.path(wazuhSharedDir+"/"+g+"/agent.conf"), "x")
		}
		if _, err := e.wazuhServerAgentGroup(context.Background(), groupOp("007", "linux-web")); err == nil {
			t.Fatal("a refused change counted as done")
		}
	})
	t.Run("not a Wazuh server", func(t *testing.T) {
		_, e := newFakeSys(t, false, false)
		if _, err := e.wazuhServerAgentGroup(context.Background(), groupOp("007", "linux-web")); err == nil || !strings.Contains(err.Error(), "not a Wazuh server") {
			t.Fatalf("got %v", err)
		}
	})
}
