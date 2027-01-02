// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"time"

	"servernest.io/agent/internal/ops"
)

// A short-lived door to the Wazuh dashboard (servernest.io#436). The owner clicks "Open Wazuh
// dashboard" in ServerNest; this lets only their current address reach port 8443, for at most an
// hour. The browser then talks straight to this server: ServerNest never carries the dashboard's
// pages, events or login.
//
// Two locks close it on time, even if ServerNest or this agent is down:
//   - the address sits in an nftables set with a timeout, so the kernel itself drops it;
//   - a systemd timer flushes the set and, when the dashboard is normally local-only, puts it
//     back on 127.0.0.1.

const (
	wazuhDoorFile     = "/etc/servernest/wazuh-door.json"
	wazuhDashLocalYML = "/etc/servernest/wazuh-dash-local.yml"
	wazuhDoorUnit     = "/etc/systemd/system/servernest-wazuh-door.service"
	wazuhDoorTimer    = "/etc/systemd/system/servernest-wazuh-door.timer"
	wazuhDoorMax      = 60 // minutes

	// After the restart the dashboard takes about half a minute to answer (servernest.io#474).
	// The wait stays well inside the operation's 180 s, leaving time to close again.
	wazuhDashURL     = "https://127.0.0.1:8443/"
	wazuhDashWaitMax = 2 * time.Minute
	wazuhDashEvery   = 2 * time.Second
	wazuhDashTryMax  = 5 * time.Second
	wazuhDoorShutMax = 45 * time.Second
)

type wazuhDoor struct {
	Addr  string `json:"addr"`
	Until int64  `json:"until"`
}

// wazuhDoorAddr checks the one address the door opens for: a single unicast address, never a range,
// loopback, link-local, multicast or "everywhere".
func wazuhDoorAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, errors.New("unknown address")
	}
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return netip.Addr{}, errors.New("this address can't be let in")
	}
	return a, nil
}

func wazuhDoorSet(a netip.Addr) string {
	if a.Is4() {
		return "door4"
	}
	return "door6"
}

// wazuhDoorUnitText closes the door: empty both sets, and put the dashboard back on 127.0.0.1 when
// that is how the customer keeps it. Fixed commands, no values from the request.
func wazuhDoorUnitText(local bool) string {
	s := `# Managed by ServerNest: closes the short-lived door to the Wazuh dashboard. Changes here are overwritten.
[Unit]
Description=ServerNest: close the Wazuh dashboard door

[Service]
Type=oneshot
ExecStart=-/usr/sbin/nft flush set inet servernest_wazuh door4
ExecStart=-/usr/sbin/nft flush set inet servernest_wazuh door6
ExecStart=/usr/bin/rm -f ` + wazuhDoorFile + "\n"
	if local {
		s += `ExecStart=/usr/bin/install -m 0640 -o wazuh-dashboard -g wazuh-dashboard ` + wazuhDashLocalYML + ` ` + wazuhDashYML + `
ExecStart=/usr/bin/systemctl restart wazuh-dashboard
`
	}
	return s
}

func wazuhDoorTimerText(d time.Duration) string {
	return `# Managed by ServerNest. Changes here are overwritten.
[Unit]
Description=ServerNest: close the Wazuh dashboard door on time

[Timer]
OnActiveSec=` + strconv.Itoa(int(d.Seconds())) + `s
AccuracySec=1s

[Install]
WantedBy=timers.target
`
}

// wazuhDoorOpen lets one address reach the dashboard for a few minutes.
func (e *AppEnv) wazuhDoorOpen(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Addr    string `json:"addr"`
		Minutes int    `json:"minutes"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	addr, err := wazuhDoorAddr(p.Addr)
	if err != nil {
		return nil, err
	}
	if p.Minutes < 1 || p.Minutes > wazuhDoorMax {
		return nil, fmt.Errorf("the dashboard can be opened for 1 to %d minutes", wazuhDoorMax)
	}
	if !e.wazuhIsServer() || !e.wazuhHasDashboard() {
		return nil, errors.New("this Wazuh server has no dashboard")
	}
	saved, _ := e.wazuhAccessSaved()
	local := len(saved.Dashboard) == 0
	// The guard table must be there first: the door is a set inside it.
	if err := e.wazuhGuardApply(ctx, saved); err != nil {
		return nil, err
	}
	d := time.Duration(p.Minutes) * time.Minute
	until := e.now().Add(d)
	// Close any earlier door now: one address at a time.
	for _, set := range []string{"door4", "door6"} {
		_, _ = e.Run(ctx, "nft", "flush", "set", "inet", "servernest_wazuh", set)
	}
	if local {
		if err := writeAtomic(e.path(wazuhDashLocalYML), wazuhDashYMLText(false), 0o600); err != nil {
			return nil, err
		}
	}
	if err := writeAtomic(e.path(wazuhDoorUnit), wazuhDoorUnitText(local), 0o644); err != nil {
		return nil, err
	}
	if err := writeAtomic(e.path(wazuhDoorTimer), wazuhDoorTimerText(d), 0o644); err != nil {
		return nil, err
	}
	b, _ := json.Marshal(wazuhDoor{Addr: addr.String(), Until: until.Unix()})
	if err := writeAtomic(e.path(wazuhDoorFile), string(b), 0o600); err != nil {
		return nil, err
	}
	if out, err := e.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return nil, fmt.Errorf("could not set the closing time: %s", lastLine(out, err))
	}
	// The timer first: if anything below fails, it still closes whatever was opened.
	if out, err := e.Run(ctx, "systemctl", "restart", "servernest-wazuh-door.timer"); err != nil {
		return nil, fmt.Errorf("could not set the closing time: %s", lastLine(out, err))
	}
	elem := "{ " + addr.String() + " timeout " + strconv.Itoa(p.Minutes) + "m }"
	if out, err := e.Run(ctx, "nft", "add", "element", "inet", "servernest_wazuh", wazuhDoorSet(addr), elem); err != nil {
		e.wazuhDoorShut(ctx)
		return nil, fmt.Errorf("could not open the door: %s", lastLine(out, err))
	}
	if local {
		if err := e.wazuhDashboardListen(ctx, true); err != nil {
			e.wazuhDoorShut(ctx)
			return nil, err
		}
		// The restart returns before the dashboard serves pages; say "open" only once it answers
		// (servernest.io#474). If it never does, close the door again.
		if err := e.wazuhDashReady(ctx); err != nil {
			sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), wazuhDoorShutMax)
			e.wazuhDoorShut(sctx)
			cancel()
			return nil, err
		}
	}
	res := e.wazuhStatus(ctx)
	res["door"] = map[string]any{"addr": addr.String(), "until": until.UTC().Format(time.RFC3339)}
	return res, nil
}

// wazuhDashReady waits until the dashboard on 127.0.0.1 answers, for at most wazuhDashWaitMax and
// never past ctx. Error texts are plain; the probe's own error is not shown.
func (e *AppEnv) wazuhDashReady(ctx context.Context) error {
	try := e.WazuhDash
	if try == nil {
		c, err := e.wazuhDashClient()
		if err != nil {
			return err
		}
		try = func(ctx context.Context) error { return wazuhDashAnswers(ctx, c, wazuhDashURL) }
	}
	wait := e.WazuhDashWait
	if wait <= 0 {
		wait = wazuhDashWaitMax
	}
	every := min(wazuhDashEvery, wait/50)
	wctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-wctx.Done():
			if ctx.Err() != nil {
				return errors.New("the wait for the Wazuh dashboard was stopped, so it was closed again")
			}
			return errors.New("the Wazuh dashboard did not answer in time, so it was closed again. Try again in a few minutes")
		case <-t.C:
		}
		tctx, tcancel := context.WithTimeout(wctx, wazuhDashTryMax)
		err := try(tctx)
		tcancel()
		if err == nil {
			return nil
		}
		t.Reset(every)
	}
}

// wazuhDashClient trusts only the CA this Wazuh server's certificates were made with; the
// dashboard's certificate is valid for 127.0.0.1. No redirects, no proxy, no kept connections.
func (e *AppEnv) wazuhDashClient() (*http.Client, error) {
	b, err := os.ReadFile(e.path(wazuhDashCerts + "/root-ca.pem"))
	if err != nil {
		return nil, errors.New("the Wazuh dashboard's CA certificate could not be read")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("the Wazuh dashboard's CA certificate could not be read")
	}
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}
	return &http.Client{Timeout: wazuhDashTryMax, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// wazuhDashAnswers asks the dashboard once. Its sign-in page or a redirect to it counts; while it
// starts it refuses connections, then answers 503 ("not ready yet").
func wazuhDashAnswers(ctx context.Context, c *http.Client, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= http.StatusInternalServerError {
		return fmt.Errorf("the dashboard answered %d", resp.StatusCode)
	}
	return nil
}

// wazuhDoorClose closes the door now.
func (e *AppEnv) wazuhDoorClose(ctx context.Context, op *ops.Operation) (any, error) {
	if err := emptyPayload(op); err != nil {
		return nil, err
	}
	if !e.wazuhIsServer() {
		return nil, errors.New("this server is not a Wazuh server")
	}
	e.wazuhDoorShut(ctx)
	if _, err := os.Stat(e.path(wazuhDoorFile)); err == nil {
		return nil, errors.New("the door could not be closed")
	}
	return e.wazuhStatus(ctx), nil
}

// wazuhDoorShut runs the closing unit now and stops its timer.
func (e *AppEnv) wazuhDoorShut(ctx context.Context) {
	if _, err := os.Stat(e.path(wazuhDoorUnit)); err == nil {
		_, _ = e.Run(ctx, "systemctl", "start", "servernest-wazuh-door.service")
	}
	_, _ = e.Run(ctx, "systemctl", "stop", "servernest-wazuh-door.timer")
	for _, set := range []string{"door4", "door6"} {
		_, _ = e.Run(ctx, "nft", "flush", "set", "inet", "servernest_wazuh", set)
	}
	_ = os.Remove(e.path(wazuhDoorFile))
}

// wazuhDoorNow is the open door, if any, for the status page.
func (e *AppEnv) wazuhDoorNow() *wazuhDoor {
	b, err := os.ReadFile(e.path(wazuhDoorFile))
	if err != nil {
		return nil
	}
	var d wazuhDoor
	if json.Unmarshal(b, &d) != nil || d.Until <= e.now().Unix() {
		return nil
	}
	if _, err := wazuhDoorAddr(d.Addr); err != nil {
		return nil
	}
	return &d
}

// wazuhDoorRestore puts an open door back after the guard table was loaded again (which empties
// its sets), for the time it has left.
func (e *AppEnv) wazuhDoorRestore(ctx context.Context) {
	d := e.wazuhDoorNow()
	if d == nil {
		return
	}
	addr, _ := wazuhDoorAddr(d.Addr)
	left := d.Until - e.now().Unix()
	if left < 1 {
		return
	}
	elem := "{ " + addr.String() + " timeout " + strconv.FormatInt(left, 10) + "s }"
	_, _ = e.Run(ctx, "nft", "add", "element", "inet", "servernest_wazuh", wazuhDoorSet(addr), elem)
}
