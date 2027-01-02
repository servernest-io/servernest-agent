// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// Security settings of a Wazuh server that ServerNest keeps up to date (servernest.io#438). New
// servers get them at install. Existing ones report what is out of date, and the owner applies it
// with one click: it restarts parts of Wazuh, which briefly disconnects machines or the dashboard,
// so it never happens behind their back.

// wazuhHardFile is one managed settings file, the text it should hold and what to restart after.
type wazuhHardFile struct {
	path, owner string
	mode        os.FileMode
	want        func(old string) string
	service     string
	port        int // waited for after the restart; 0 = the Wazuh API is checked instead
}

// wazuhHardItems are the settings shown on the Wazuh server card, each a set of files.
func wazuhHardItems() map[string][]wazuhHardFile {
	return map[string][]wazuhHardFile{
		// The Wazuh server watches its own settings, users and keys live (servernest.io#438).
		"self_watch": {{path: wazuhConf, owner: "root", mode: 0o660, want: wazuhSelfWatch, service: "wazuh-manager"}},
		"api_limits": {{path: wazuhAPIConf, owner: "root", mode: 0o660, want: func(string) string { return wazuhAPIYMLText }, service: "wazuh-manager"}},
		"tls": {
			{path: wazuhIndexerYML, owner: "wazuh-indexer", mode: 0o660, want: func(string) string { return wazuhIndexerYMLText }, service: "wazuh-indexer", port: 9200},
			// The dashboard keeps listening where it does now (SSH tunnel only, or the listed addresses).
			{path: wazuhDashYML, owner: "wazuh-dashboard", mode: 0o640, want: func(old string) string {
				return wazuhDashYMLText(strings.Contains(old, "\nserver.host: 0.0.0.0\n"))
			}, service: "wazuh-dashboard", port: wazuhDashPort},
		},
	}
}

// wazuhHardening lists each setting and whether it is current, for the status page.
func (e *AppEnv) wazuhHardening() map[string]bool {
	out := map[string]bool{}
	for name, files := range wazuhHardItems() {
		ok := true
		for _, f := range files {
			b, err := os.ReadFile(e.path(f.path))
			ok = ok && err == nil && string(b) == f.want(string(b))
		}
		out[name] = ok
	}
	return out
}

// wazuhServerHarden brings the settings up to date, restarting only what changed.
func (e *AppEnv) wazuhServerHarden(ctx context.Context, op *ops.Operation) (any, error) {
	if err := emptyPayload(op); err != nil {
		return nil, err
	}
	if !e.wazuhIsServer() {
		return nil, errors.New("this server is not a Wazuh server")
	}
	// The search database first: the manager and the dashboard both talk to it.
	for _, name := range []string{"tls", "self_watch", "api_limits"} {
		for _, f := range wazuhHardItems()[name] {
			if err := e.wazuhHardApply(ctx, f); err != nil {
				return nil, err
			}
		}
	}
	return e.wazuhStatus(ctx), nil
}

// wazuhHardApply writes one file when it differs, restarts its service and waits for it. When the
// service does not come back, the old file is put back and the service restarted again.
func (e *AppEnv) wazuhHardApply(ctx context.Context, f wazuhHardFile) error {
	old, err := readRegularNoFollow(e.path(f.path), wazuhConfMax) // servernest.io#517
	if err != nil {
		return fmt.Errorf("could not read the %s settings: %w", f.service, err)
	}
	want := f.want(string(old))
	if string(old) == want {
		return nil
	}
	write := func(b []byte) error {
		if f.owner == "root" {
			// root:wazuh set on the open file before the rename, never by path afterwards (servernest.io#517).
			return e.wazuhWriteRootWazuh(f.path, string(b), f.mode)
		}
		return e.wazuhWriteOwned(f.path, b, f.mode, f.owner)
	}
	up := func() error {
		if out, err := e.Run(ctx, "systemctl", "restart", f.service); err != nil {
			return errors.New(lastLine(out, err))
		}
		if f.port == 0 {
			return e.wazuhWaitAPI(ctx, wazuhAPIComeback)
		}
		return e.wazuhWaitPort(ctx, f.port, wazuhAPIComeback, f.service)
	}
	if err := write([]byte(want)); err != nil {
		return err
	}
	if err := up(); err != nil {
		_ = write(old)
		_ = up()
		return fmt.Errorf("%s did not start with the new settings, the old ones are back: %v", f.service, err)
	}
	return nil
}

// wazuhAPIComeback is how long a part may take to come back after a restart; tests shorten it.
var wazuhAPIComeback = 3 * time.Minute

// wazuhWaitAPI waits until the helper can sign in to the Wazuh API again.
func (e *AppEnv) wazuhWaitAPI(ctx context.Context, d time.Duration) error {
	end := time.Now().Add(d)
	for {
		_, err := e.wazuhAPI(ctx)
		if err == nil {
			return nil
		}
		if time.Now().After(end) {
			return fmt.Errorf("the Wazuh API did not come back after the change: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}

// The Wazuh server's own settings, users and keys. Changes raise a file-change alert at once
// (realtime) instead of in the twice-a-day scan, and never carry the contents: authd.pass,
// client.keys and the keys under ssl/ are secrets. client.keys also changes when ServerNest adds
// or removes a machine; that alert is expected and says which file changed.
const wazuhSelfWatchDirs = "/var/ossec/etc/ossec.conf,/var/ossec/etc/internal_options.conf,/var/ossec/etc/local_internal_options.conf," +
	"/var/ossec/etc/client.keys,/var/ossec/etc/authd.pass,/var/ossec/etc/sslmanager.key,/var/ossec/etc/sslmanager.cert," +
	"/var/ossec/etc/rules,/var/ossec/etc/decoders,/var/ossec/etc/lists,/var/ossec/etc/shared," +
	"/var/ossec/api/configuration," +
	"/etc/wazuh-indexer,/etc/wazuh-dashboard,/etc/filebeat,/etc/servernest"

const (
	wazuhSelfWatchStart = "<!-- ServerNest: this Wazuh server watches its own settings (servernest.io#438). Changes here are overwritten. -->"
	wazuhSelfWatchEnd   = "<!-- ServerNest: end -->"
)

// wazuhSelfWatchBlock is a second ossec_config block; Wazuh merges it with the first.
const wazuhSelfWatchBlock = wazuhSelfWatchStart + `
<ossec_config>
  <syscheck>
    <directories realtime="yes" report_changes="no" check_all="yes">` + wazuhSelfWatchDirs + `</directories>
  </syscheck>
</ossec_config>
` + wazuhSelfWatchEnd + "\n"

// wazuhSelfWatch returns ossec.conf with our block at the end, replacing an older copy of it.
func wazuhSelfWatch(conf string) string {
	if i := strings.Index(conf, wazuhSelfWatchStart); i >= 0 {
		if j := strings.Index(conf[i:], wazuhSelfWatchEnd); j >= 0 {
			rest := strings.TrimPrefix(conf[i+j+len(wazuhSelfWatchEnd):], "\n")
			conf = conf[:i] + rest
		}
	}
	return strings.TrimRight(conf, "\n") + "\n\n" + wazuhSelfWatchBlock
}
