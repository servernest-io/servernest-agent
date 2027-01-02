// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// The Wazuh manager's own API, on 127.0.0.1:55000 (servernest.io#266). The helper uses it to set
// the API passwords at install time, to list the machines that joined, and to remove one. Its
// login lives in a root-only file on this server.

const wazuhAPIBase = "https://127.0.0.1:55000"

// wazuhAPIClient trusts only the CA made for this Wazuh server at install time; the API's
// certificate comes from that CA and is valid for 127.0.0.1.
func (e *AppEnv) wazuhAPIClient() (*http.Client, string, error) {
	if e.WazuhAPI != nil {
		return e.WazuhAPI, e.WazuhAPIURL, nil
	}
	b, err := os.ReadFile(e.path(wazuhAPICA))
	if err != nil {
		return nil, "", errors.New("this Wazuh server was set up before ServerNest could read its machine list")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, "", errors.New("the Wazuh server's CA certificate could not be read")
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}
	return &http.Client{Timeout: 30 * time.Second, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, wazuhAPIBase, nil
}

type wazuhAPISession struct {
	c     *http.Client
	base  string
	token string
}

// wazuhAPILogin signs in as user with password.
func (e *AppEnv) wazuhAPILogin(ctx context.Context, user, password string) (*wazuhAPISession, error) {
	c, base, err := e.wazuhAPIClient()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/security/user/authenticate", nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(user, password)
	resp, err := c.Do(req)
	if err != nil {
		return nil, errors.New("the Wazuh server's API is not answering")
	}
	defer resp.Body.Close()
	var v struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&v) != nil || v.Data.Token == "" {
		return nil, errors.New("could not sign in to the Wazuh server's API")
	}
	return &wazuhAPISession{c: c, base: base, token: v.Data.Token}, nil
}

// call sends one request and decodes the "data" part of the answer into out.
func (s *wazuhAPISession) call(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.c.Do(req)
	if err != nil {
		return errors.New("the Wazuh server's API is not answering")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	var env struct {
		Data  json.RawMessage `json:"data"`
		Error int             `json:"error"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &env) != nil {
		return fmt.Errorf("the Wazuh server's API refused the request (HTTP %d)", resp.StatusCode)
	}
	if out != nil {
		return json.Unmarshal(env.Data, out)
	}
	return nil
}

// callFor is call for a change to one machine: Wazuh answers HTTP 200 even when it refused, with
// "error" set and the machine under failed_items, so the change counts only when the machine is
// listed as affected (servernest.io#434: a group change was lost this way in the lab).
func (s *wazuhAPISession) callFor(ctx context.Context, method, path, id string, body any) error {
	var v struct {
		Affected []json.RawMessage `json:"affected_items"`
		Failed   []struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		} `json:"failed_items"`
	}
	if err := s.call(ctx, method, path, body, &v); err != nil {
		return err
	}
	for _, a := range v.Affected {
		var got string
		if json.Unmarshal(a, &got) == nil && got == id {
			return nil
		}
	}
	if len(v.Failed) > 0 && v.Failed[0].Error.Message != "" {
		return fmt.Errorf("the Wazuh server refused: %s", lastLine(v.Failed[0].Error.Message, nil))
	}
	return errors.New("the Wazuh server did not confirm the change")
}

// wazuhAPISetPasswords replaces the API's well-known default passwords right after install.
func (e *AppEnv) wazuhAPISetPasswords(ctx context.Context, s wazuhSecrets) error {
	var sess *wazuhAPISession
	var err error
	// The API answers "not ready" until every manager part has started; on a first start the
	// vulnerability database is unpacked first, which can take a few minutes on slow disks.
	for i := 0; i < 120; i++ {
		if sess, err = e.wazuhAPILogin(ctx, "wazuh", "wazuh"); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	if err != nil {
		return err
	}
	var users struct {
		Items []struct {
			ID       int    `json:"id"`
			Username string `json:"username"`
		} `json:"affected_items"`
	}
	if err := sess.call(ctx, http.MethodGet, "/security/users", nil, &users); err != nil {
		return err
	}
	ids := map[string]int{}
	for _, u := range users.Items {
		ids[u.Username] = u.ID
	}
	// The signed-in user goes last: changing its password ends the session.
	for _, c := range []struct{ user, pw string }{{"wazuh-wui", s.APIWui}, {"wazuh", s.API}} {
		id, ok := ids[c.user]
		if !ok {
			return errors.New("the Wazuh API users were not found")
		}
		if err := sess.call(ctx, http.MethodPut, fmt.Sprintf("/security/users/%d", id), map[string]string{"password": c.pw}, nil); err != nil {
			return fmt.Errorf("could not set the Wazuh API password: %v", err)
		}
	}
	if err := os.MkdirAll(e.path(wazuhKeepDir), 0o700); err != nil {
		return err
	}
	return writeAtomic(e.path(wazuhAPILoginFile), s.API, 0o600)
}

// wazuhAPI signs in with the password kept on this server.
func (e *AppEnv) wazuhAPI(ctx context.Context) (*wazuhAPISession, error) {
	pw, err := os.ReadFile(e.path(wazuhAPILoginFile))
	if err != nil {
		return nil, errors.New("this Wazuh server was set up before ServerNest could read its machine list")
	}
	return e.wazuhAPILogin(ctx, "wazuh", strings.TrimSpace(string(pw)))
}

// wazuhMachine is one machine that joined the Wazuh server, in checked, plain fields.
type wazuhMachine struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	IP       string   `json:"ip"`
	OS       string   `json:"os"`
	Platform string   `json:"platform"`
	Groups   []string `json:"groups"`
	Status   string   `json:"status"`
	LastSeen string   `json:"last_seen"`
	Version  string   `json:"version"`
}

// wazuhMachinesMax keeps the list inside one result message (64 KB); the Wazuh dashboard shows all.
const wazuhMachinesMax = 150

var (
	wazuhAgentIDRe = regexp.MustCompile(`^[0-9]{3,6}$`)
	wazuhStatuses  = map[string]bool{"active": true, "disconnected": true, "pending": true, "never_connected": true}
)

// wazuhMachines lists the machines that joined, without the manager itself (ID 000).
func (e *AppEnv) wazuhMachines(ctx context.Context) ([]wazuhMachine, int, error) {
	sess, err := e.wazuhAPI(ctx)
	if err != nil {
		return nil, 0, err
	}
	q := url.Values{"limit": {fmt.Sprint(wazuhMachinesMax + 1)}, "sort": {"+name"},
		"select": {"id,name,ip,os.name,os.version,os.platform,group,status,lastKeepAlive,version"}}
	var v struct {
		Items []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			IP   string `json:"ip"`
			OS   struct {
				Name     string `json:"name"`
				Version  string `json:"version"`
				Platform string `json:"platform"`
			} `json:"os"`
			Group     []string `json:"group"`
			Status    string   `json:"status"`
			LastAlive string   `json:"lastKeepAlive"`
			Version   string   `json:"version"`
		} `json:"affected_items"`
		Total int `json:"total_affected_items"`
	}
	if err := sess.call(ctx, http.MethodGet, "/agents?"+q.Encode(), nil, &v); err != nil {
		return nil, 0, err
	}
	out := make([]wazuhMachine, 0, len(v.Items))
	for _, a := range v.Items {
		if a.ID == "000" || !wazuhAgentIDRe.MatchString(a.ID) || len(out) >= wazuhMachinesMax {
			continue
		}
		status := a.Status
		if !wazuhStatuses[status] {
			status = "unknown"
		}
		groups := make([]string, 0, len(a.Group))
		for _, g := range a.Group {
			if len(groups) < 3 {
				groups = append(groups, clip(g, 32))
			}
		}
		osName := strings.TrimSpace(a.OS.Name + " " + a.OS.Version)
		out = append(out, wazuhMachine{ID: a.ID, Name: clip(a.Name, 64), IP: clip(a.IP, 45), OS: clip(osName, 48),
			Platform: clip(a.OS.Platform, 16), Groups: groups, Status: status, LastSeen: clip(a.LastAlive, 32), Version: clip(a.Version, 24)})
	}
	total := v.Total - 1 // the manager itself
	if total < len(out) {
		total = len(out)
	}
	return out, total, nil
}

// wazuhMachineCounts is how many machines joined, by connection state.
func (e *AppEnv) wazuhMachineCounts(ctx context.Context) (map[string]int, error) {
	sess, err := e.wazuhAPI(ctx)
	if err != nil {
		return nil, err
	}
	var v struct {
		Connection map[string]int `json:"connection"`
	}
	if err := sess.call(ctx, http.MethodGet, "/agents/summary/status", nil, &v); err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, k := range []string{"active", "disconnected", "pending", "never_connected", "total"} {
		out[k] = max(v.Connection[k], 0)
	}
	// The manager counts itself as an active agent.
	if out["active"] > 0 && out["total"] > 0 {
		out["active"]--
		out["total"]--
	}
	return out, nil
}

// wazuhAgentRemove removes one machine from the Wazuh server. Its key stops working at once; to
// come back it must join again with the enrolment password.
func (e *AppEnv) wazuhAgentRemove(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		ID string `json:"id"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !wazuhAgentIDRe.MatchString(p.ID) || strings.Trim(p.ID, "0") == "" {
		return nil, errors.New("unknown machine")
	}
	if !e.wazuhIsServer() {
		return nil, errors.New("this server is not a Wazuh server")
	}
	sess, err := e.wazuhAPI(ctx)
	if err != nil {
		return nil, err
	}
	q := url.Values{"agents_list": {p.ID}, "status": {"all"}, "older_than": {"0s"}}
	var v struct {
		Items []string `json:"affected_items"`
	}
	if err := sess.call(ctx, http.MethodDelete, "/agents?"+q.Encode(), nil, &v); err != nil {
		return nil, err
	}
	if len(v.Items) != 1 || v.Items[0] != p.ID {
		return nil, errors.New("that machine is no longer on the Wazuh server")
	}
	return e.wazuhStatus(ctx), nil
}
