// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package diagnose

import (
	"strings"
	"time"
)

// lifeDates says when a system stops getting free security updates (servernest.io#226, #279).
// security: end of the vendor's regular security updates. lts: end of Debian LTS ("" when none).
type lifeDates struct{ security, lts string }

// lifecycle is a copy of apps/api/config/os_lifecycle.json, the one table the dashboard, the
// installer and diagnose use; TestLifecycleMatchesSharedTable fails when they differ. Sources and
// rules are in apps/api/config/servernest.php (above 'os_eol'): Debian from
// https://www.debian.org/releases/, Ubuntu from https://ubuntu.com/about/release-cycle, the others
// from https://endoflife.date/. Never guess a date.
var lifecycle = map[string]lifeDates{
	"debian:11": {"2024-08-14", "2026-08-31"}, "debian:12": {"2026-07-11", "2028-06-30"}, "debian:13": {"2028-08-09", "2030-06-30"},
	"ubuntu:18.04": {"2023-05-31", ""}, "ubuntu:20.04": {"2025-05-31", ""}, "ubuntu:22.04": {"2027-05-31", ""},
	"ubuntu:24.04": {"2029-05-31", ""}, "ubuntu:26.04": {"2031-05-31", ""},
	"rhel:7": {"2024-06-30", ""}, "rhel:8": {"2029-05-31", ""}, "rhel:9": {"2032-05-31", ""}, "rhel:10": {"2035-05-31", ""},
	"rocky:8": {"2029-05-31", ""}, "rocky:9": {"2032-05-31", ""}, "rocky:10": {"2035-05-31", ""},
	"almalinux:8": {"2029-05-31", ""}, "almalinux:9": {"2032-05-31", ""}, "almalinux:10": {"2035-05-31", ""},
	"centos:9": {"2027-05-31", ""}, "centos:10": {"2030-05-31", ""},
	"fedora:40": {"2025-05-13", ""}, "fedora:41": {"2025-12-15", ""}, "fedora:42": {"2026-05-27", ""}, "fedora:43": {"2026-12-01", ""},
	"opensuse-leap:15.5": {"2024-12-31", ""}, "opensuse-leap:15.6": {"2026-04-30", ""}, "opensuse-leap:16.0": {"2027-10-31", ""},
}

// lifecycleWarnDays: warn this many days before regular security updates end (same as the table).
const lifecycleWarnDays = 180

// now is the clock; tests set it.
var now = time.Now

// osLife works out the same status as the dashboard (Server::osEol): ok, ending, lts, ended or unknown.
// The full version is looked up first, then the major ("rocky:9.6" -> "rocky:9").
func osLife(id, version string, today time.Time) (status string, d lifeDates) {
	d, ok := lifecycle[id+":"+version]
	if !ok {
		major, _, _ := strings.Cut(version, ".")
		d, ok = lifecycle[id+":"+major]
	}
	if !ok {
		return "unknown", d
	}
	day := time.Date(today.Year(), today.Month(), today.Day(), 0, 0, 0, 0, time.UTC)
	end, _ := time.Parse(time.DateOnly, d.security)
	switch {
	case !end.Before(day):
		if int(end.Sub(day).Hours()/24) <= lifecycleWarnDays {
			return "ending", d
		}
		return "ok", d
	case d.lts != "":
		if lts, _ := time.Parse(time.DateOnly, d.lts); !lts.Before(day) {
			return "lts", d
		}
	}
	return "ended", d
}

// lifecycleCheck is the "os_updates" line of diagnose, in the same words as the installer.
func lifecycleCheck(id, version string) Check {
	status, d := osLife(id, version, now().UTC())
	c := Check{Name: "os_updates", Status: "warn"}
	switch status {
	case "unknown":
		c.Status, c.Detail = "ok", "no end date known for this system"
	case "ok":
		c.Status, c.Detail = "ok", "security updates until "+d.security
	case "ending":
		c.Detail = "security updates end on " + d.security + ": plan to move to a newer version"
	case "lts":
		c.Detail = "regular security updates ended on " + d.security + "; Debian LTS sends fixes for most packages until " + d.lts + ": plan to move to a newer version"
	default:
		last := d.security
		if d.lts != "" {
			last = d.lts
		}
		c.Detail = "no free security updates since " + last + ": move to a newer version soon"
		if id == "ubuntu" {
			c.Detail += " (Ubuntu Pro can extend them)"
		}
	}
	return c
}
