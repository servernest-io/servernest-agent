// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"

	"servernest.io/agent/internal/ops"
)

// A preview shows a moved app on <random>.preview.servernest.io before its domain points at the new
// server (servernest.io#267). ServerNest's proxy on the control plane checks the visitor's login and
// forwards the visit here, to port 80, with the app's own domain as Host. WordPress would send the
// visitor to its own address, so a small must-use plugin gives it the preview address instead, but
// only for requests that come from the proxy's addresses. Nothing else on the server changes.

const previewPlugin = "servernest-preview.php"

// previewHostRe: ten lowercase letters or digits, then ".preview." and the control plane's domain.
var previewHostRe = regexp.MustCompile(`^[a-z0-9]{10}\.preview\.[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63}){1,3}$`)

func previewPluginRel() string {
	return filepath.Join("public", "wp-content", "mu-plugins", previewPlugin)
}

// previewProxyIPs checks the proxy's addresses: one to four public unicast IPs.
func previewProxyIPs(in []string) ([]string, error) {
	if len(in) < 1 || len(in) > 4 {
		return nil, errors.New("invalid proxy address list")
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return nil, errors.New("invalid proxy address")
		}
		a = a.Unmap()
		if !a.IsGlobalUnicast() || a.IsPrivate() || isCGNAT(a) {
			return nil, errors.New("the proxy address must be a public address")
		}
		out = append(out, a.String())
	}
	return out, nil
}

// isCGNAT reports the shared address space 100.64.0.0/10 (RFC 6598), which IsPrivate leaves out.
func isCGNAT(a netip.Addr) bool {
	return netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// previewPluginPHP is the plugin text. host and ips are checked before they get here, so they are
// safe inside single quotes.
func previewPluginPHP(host string, ips []string) string {
	return `<?php
/*
 * Managed by ServerNest (servernest.io#267). It shows this copy on its preview address,
 * https://` + host + `, while the domain still points at the old server. Only visits that come
 * through ServerNest's preview proxy are changed. ServerNest removes this file after the switch
 * or when the preview ends.
 */
if ( in_array( $_SERVER['REMOTE_ADDR'] ?? '', array( '` + strings.Join(ips, "', '") + `' ), true ) ) {
	$_SERVER['HTTP_HOST']   = '` + host + `';
	$_SERVER['SERVER_NAME'] = '` + host + `';
	$_SERVER['HTTPS']       = 'on';
	foreach ( array( 'option_home', 'option_siteurl' ) as $servernest_filter ) {
		add_filter( $servernest_filter, function () { return 'https://` + host + `'; }, 99 );
	}
	if ( ! defined( 'DONOTCACHEPAGE' ) ) {
		define( 'DONOTCACHEPAGE', true );
	}
}
`
}

// migratePreviewSet is migrate.preview.set: add (on) or remove the preview plugin of one app.
func (e *AppEnv) migratePreviewSet(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		App      string   `json:"app"`
		Host     string   `json:"host"`
		ProxyIPs []string `json:"proxy_ips"`
		On       bool     `json:"on"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.App) {
		return nil, errors.New("unknown app")
	}
	app, err := e.readApp(p.App)
	if err != nil {
		return nil, err
	}
	job := &fwJob{e: e, rec: app}
	path := filepath.Join(appsDir, app.Name, previewPluginRel())
	if !p.On {
		if _, err := job.run(ctx, "preview-off", "could not remove the preview plugin", fwShortTimeout, "", nil, "/usr/bin/rm", "-f", "--", path); err != nil {
			return nil, err
		}
		return map[string]any{"plugin": false}, nil
	}
	if len(p.Host) > 120 || !previewHostRe.MatchString(p.Host) {
		return nil, errors.New("invalid preview address")
	}
	ips, err := previewProxyIPs(p.ProxyIPs)
	if err != nil {
		return nil, err
	}
	// Only WordPress needs it; other apps are shown as they are.
	if e.wpConfigRel(app.Name) == "" {
		return map[string]any{"plugin": false, "wordpress": false}, nil
	}
	dir := filepath.Dir(path)
	if _, err := job.run(ctx, "preview-mu", "could not make the mu-plugins folder", fwShortTimeout, "", nil, "/usr/bin/mkdir", "-p", "--", dir); err != nil {
		return nil, err
	}
	if err := job.writeFile(ctx, "preview-on", path, previewPluginPHP(p.Host, ips), false); err != nil {
		return nil, err
	}
	return map[string]any{"plugin": true, "wordpress": true}, nil
}
