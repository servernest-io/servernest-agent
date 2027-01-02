// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

// Package diagnose collects read-only facts about the host for support and
// compatibility checks. It runs no shell commands and changes nothing.
package diagnose

import (
	"bufio"
	"context"
	"net"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"
)

type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | warn | fail
	Detail string `json:"detail"`
}

type Report struct {
	OSID         string  `json:"os_id"`
	OSVersion    string  `json:"os_version"`
	Architecture string  `json:"architecture"`
	Kernel       string  `json:"kernel"`
	Hostname     string  `json:"hostname"`
	Supported    bool    `json:"supported"`
	Checks       []Check `json:"checks"`
}

// Supported OS targets (PRODUCT_REQUIREMENTS §7).
// Debian 12, Ubuntu 22.04 and all but the first three are in preview; the installer says so.
var supported = map[string][]string{"ubuntu": {"20.04", "22.04", "24.04", "26.04"}, "debian": {"11", "12", "13"}, "rocky": {"9", "10"}, "almalinux": {"9", "10"}, "centos": {"9", "10"}, "fedora": {"43"}, "rhel": {"9", "10"}, "opensuse-leap": {"16"}}

// Rolling-release distributions recognized in preview regardless of VERSION_ID (#638).
var rollingSupported = map[string]bool{"opensuse-tumbleweed": true, "arch": true, "gentoo": true}

// Run gathers the report. root lets tests point at a fake filesystem ("" = "/").
func Run(ctx context.Context, root, gatewayURL string) Report {
	if root == "" {
		root = "/"
	}
	osr := parseOSRelease(root + "etc/os-release")
	r := Report{
		OSID:         osr["ID"],
		OSVersion:    osr["VERSION_ID"],
		Architecture: runtime.GOARCH,
		Kernel:       strings.TrimSpace(readFile(root + "proc/sys/kernel/osrelease")),
	}
	r.Hostname, _ = os.Hostname()

	want, known := supported[r.OSID]
	version := r.OSVersion
	if r.OSID == "rocky" || r.OSID == "almalinux" || r.OSID == "rhel" || r.OSID == "opensuse-leap" { // Rocky reports 10.2; every 10.x counts as 10.
		version, _, _ = strings.Cut(version, ".")
	}
	r.Supported = (rollingSupported[r.OSID] || (known && slices.Contains(want, version))) && r.Architecture == "amd64"
	r.Checks = append(r.Checks, check("os", r.Supported, "supported: Ubuntu 24.04, Ubuntu 26.04 or Debian 13 on amd64; in preview: Ubuntu 20.04 and 22.04, Debian 11 and 12, Rocky/AlmaLinux/Red Hat 9 and 10, CentOS Stream 9 and 10, Fedora 43, openSUSE Leap 16, openSUSE Tumbleweed, Arch Linux, Gentoo", r.OSID+" "+r.OSVersion+" "+r.Architecture))

	r.Checks = append(r.Checks, lifecycleCheck(r.OSID, r.OSVersion))

	_, err := os.Stat(root + "run/systemd/system")
	r.Checks = append(r.Checks, check("systemd", err == nil, "systemd is running", "systemd not detected"))

	r.Checks = append(r.Checks, dnsCheck(ctx, gatewayURL))
	return r
}

func check(name string, ok bool, okDetail, failDetail string) Check {
	if ok {
		return Check{Name: name, Status: "ok", Detail: okDetail}
	}
	return Check{Name: name, Status: "fail", Detail: failDetail}
}

func dnsCheck(ctx context.Context, gatewayURL string) Check {
	u, err := url.Parse(gatewayURL)
	if err != nil || u.Hostname() == "" {
		return Check{Name: "gateway_dns", Status: "fail", Detail: "invalid gateway URL"}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if _, err := net.DefaultResolver.LookupHost(ctx, u.Hostname()); err != nil {
		// warn, not fail: the gateway may not exist yet in development.
		return Check{Name: "gateway_dns", Status: "warn", Detail: "cannot resolve " + u.Hostname()}
	}
	return Check{Name: "gateway_dns", Status: "ok", Detail: "resolves " + u.Hostname()}
}

func readFile(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}

func parseOSRelease(p string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(p)
	if err != nil {
		return out
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		k, v, ok := strings.Cut(s.Text(), "=")
		if ok {
			out[k] = strings.Trim(v, `"'`)
		}
	}
	return out
}
