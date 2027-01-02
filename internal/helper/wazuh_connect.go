// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// Connecting a ServerNest server to the customer's own Wazuh server in one step (servernest.io#434).
//
// The Wazuh server registers the machine through its local API, puts it in a fixed group and seals
// the machine's key to the target server's box key. ServerNest only passes the sealed key on: it
// can't open it, and the shared enrolment password never leaves the Wazuh server. The target
// server writes the key itself, so it needs only port 1514 on the Wazuh server, not 1515.

// wazuhConnectGroups are the groups a connected server may join: fixed settings from wazuh_groups.go.
var wazuhConnectGroups = []string{"linux-server", "linux-web", "linux-db", "linux-docker"}

var (
	// wazuhMachineNameRe is the machine name on the Wazuh server: the server's ServerNest name, checked by the API too.
	wazuhMachineNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// wazuhClientKeyRe is one line of Wazuh's client.keys: ID NAME IP KEY.
	wazuhClientKeyRe = regexp.MustCompile(`^([0-9]{3,6}) ([A-Za-z0-9][A-Za-z0-9._-]{0,63}) (any|[0-9a-fA-F.:/]{2,49}) ([0-9a-f]{64})$`)
)

// wazuhServerAgentAdd runs on the customer's Wazuh server: it registers one machine and returns its
// key sealed to that machine's box key.
func (e *AppEnv) wazuhServerAgentAdd(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name   string `json:"name"`
		Group  string `json:"group"`
		BoxKey string `json:"box_key"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !wazuhMachineNameRe.MatchString(p.Name) {
		return nil, errors.New("the server name can't be used as a Wazuh machine name")
	}
	if !slices.Contains(wazuhConnectGroups, p.Group) {
		return nil, errors.New("unknown group")
	}
	key, err := parseRevealKey(p.BoxKey)
	if err != nil {
		return nil, err
	}
	if !e.wazuhIsServer() {
		return nil, errors.New("this server is not a Wazuh server")
	}
	sess, err := e.wazuhAPI(ctx)
	if err != nil {
		return nil, err
	}
	// A machine of the same name that never connected or went quiet is an earlier try: replace it.
	// One that is active is a different, working machine: leave it alone.
	var found struct {
		Items []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"affected_items"`
	}
	q := url.Values{"name": {p.Name}, "select": {"id,status"}}
	if err := sess.call(ctx, http.MethodGet, "/agents?"+q.Encode(), nil, &found); err != nil {
		return nil, err
	}
	for _, a := range found.Items {
		if a.ID == "000" {
			return nil, errors.New("that name belongs to the Wazuh server itself")
		}
		if a.Status == "active" {
			return nil, fmt.Errorf("a machine named %s is already connected and active; remove it under Machines first", p.Name)
		}
		if !wazuhAgentIDRe.MatchString(a.ID) {
			return nil, errors.New("the Wazuh server answered with an unexpected machine id")
		}
		del := url.Values{"agents_list": {a.ID}, "status": {"all"}, "older_than": {"0s"}}
		if err := sess.call(ctx, http.MethodDelete, "/agents?"+del.Encode(), nil, nil); err != nil {
			return nil, err
		}
	}
	var added struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	if err := sess.call(ctx, http.MethodPost, "/agents", map[string]string{"name": p.Name, "ip": "any"}, &added); err != nil {
		return nil, err
	}
	line, err := wazuhCheckKey(added.Key, added.ID, p.Name)
	if err != nil {
		return nil, err
	}
	if err := e.wazuhSetGroup(ctx, sess, added.ID, p.Group); err != nil {
		e.wazuhForget(ctx, sess, added.ID)
		return nil, fmt.Errorf("could not put the machine in its group: %w", err)
	}
	sealed, err := sealPassword(line, key)
	if err != nil {
		e.wazuhForget(ctx, sess, added.ID)
		return nil, err
	}
	return map[string]any{"id": added.ID, "name": p.Name, "group": p.Group, "sealed_key": sealed}, nil
}

// wazuhSetGroup puts a new machine in its group. Right after POST /agents the manager may not
// have the machine ready for groups yet, so a refusal is tried again a few times.
func (e *AppEnv) wazuhSetGroup(ctx context.Context, sess *wazuhAPISession, id, group string) error {
	q := url.Values{"force_single_group": {"true"}}
	var err error
	for try := 0; try < 5; try++ {
		if err = sess.callFor(ctx, http.MethodPut, "/agents/"+id+"/group/"+group+"?"+q.Encode(), id, nil); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wazuhGroupRetry):
		}
	}
	return err
}

// wazuhGroupRetry is the wait between group tries; tests set it to zero.
var wazuhGroupRetry = 2 * time.Second

// wazuhForget removes a half-made machine again; a failure leaves a "never connected" entry that the
// next try replaces.
func (e *AppEnv) wazuhForget(ctx context.Context, sess *wazuhAPISession, id string) {
	q := url.Values{"agents_list": {id}, "status": {"all"}, "older_than": {"0s"}}
	_ = sess.call(ctx, http.MethodDelete, "/agents?"+q.Encode(), nil, nil)
}

// wazuhCheckKey decodes the key the Wazuh API returned and checks it is one client.keys line for
// exactly this machine.
func wazuhCheckKey(b64, id, name string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", errors.New("the Wazuh server answered with a key that can't be read")
	}
	line := strings.TrimSpace(string(raw))
	m := wazuhClientKeyRe.FindStringSubmatch(line)
	if m == nil || m[1] != id || m[2] != name {
		return "", errors.New("the Wazuh server answered with a key that can't be read")
	}
	return line, nil
}

// wazuhInstallKey runs on the server that joins: it opens the sealed key and writes client.keys.
// No password file is kept, and the agent doesn't need the enrolment port.
func (e *AppEnv) wazuhInstallKey(manager, sealed string) error {
	opened, err := e.wazuhOpenPassword(sealed)
	if err != nil {
		return errors.New("the machine key could not be opened on this server")
	}
	line := string(opened)
	if !wazuhClientKeyRe.MatchString(line) {
		return errors.New("the machine key from the Wazuh server can't be read")
	}
	if err := e.wazuhConfigure(manager, nil); err != nil {
		return err
	}
	return e.wazuhWriteRootWazuh(wazuhClientKey, line+"\n", 0o640)
}

// wazuhServerAgentGroup moves a machine that already joined into one of the fixed groups
// (servernest.io#437, #424): machines that joined with the install command and no group send no
// login logs or settings checks until they are in one. Answers with the fresh machine list.
func (e *AppEnv) wazuhServerAgentGroup(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		ID    string `json:"id"`
		Group string `json:"group"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !wazuhAgentIDRe.MatchString(p.ID) || strings.Trim(p.ID, "0") == "" {
		return nil, errors.New("unknown machine")
	}
	if !slices.Contains(WazuhGroupNames(), p.Group) {
		return nil, errors.New("unknown group")
	}
	if !e.wazuhIsServer() {
		return nil, errors.New("this server is not a Wazuh server")
	}
	// The group and its settings must exist before a machine can be put in it.
	if !slices.Contains(e.wazuhGroupsPresent(), p.Group) {
		if err := e.wazuhGroupsSync(ctx); err != nil {
			return nil, err
		}
	}
	sess, err := e.wazuhAPI(ctx)
	if err != nil {
		return nil, err
	}
	if err := e.wazuhSetGroup(ctx, sess, p.ID, p.Group); err != nil {
		return nil, fmt.Errorf("could not move the machine to %s: %w", p.Group, err)
	}
	list, total, err := e.wazuhMachines(ctx)
	if err != nil {
		return nil, err
	}
	return map[string]any{"machines": list, "total": total}, nil
}
