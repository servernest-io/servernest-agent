// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func wazuhGroupConf(t *testing.T, name string) string {
	t.Helper()
	for _, g := range wazuhGroups {
		if g.Name == name {
			return g.Conf
		}
	}
	t.Fatalf("no group %s", name)
	return ""
}

// servernest.io#440: every Linux group has the same base, plus its role's own parts.
func TestWazuhLinuxGroupsShareTheBase(t *testing.T) {
	base := []string{"/var/log/auth.log", "/var/log/secure", "/var/log/dpkg.log", "/var/log/dnf.rpm.log", "/var/log/yum.log",
		"<log_format>audit</log_format>", "/var/log/audit/audit.log", "/etc/ufw", "/etc/firewalld", "/etc/nftables.conf",
		"/etc/passwd", "/etc/shadow", "/etc/gshadow", "/root/.ssh", "<sca>"}
	role := map[string][]string{
		"linux-server": nil,
		"linux-web":    {"/etc/nginx", "/var/www", "/var/log/nginx/*access.log", "/var/log/httpd/*access_log"},
		"linux-db":     {"/etc/mysql", "/etc/postgresql", "<log_format>mysql_log</log_format>", "<log_format>postgresql_log</log_format>"},
		"linux-docker": {"/etc/docker"},
	}
	others := map[string]string{"linux-web": "/var/www", "linux-db": "/etc/mysql", "linux-docker": "/etc/docker"}
	for name, extra := range role {
		c := wazuhGroupConf(t, name)
		for _, want := range append(append([]string{}, base...), extra...) {
			if !strings.Contains(c, want) {
				t.Errorf("%s is missing %q", name, want)
			}
		}
		for o, mark := range others {
			if o != name && strings.Contains(c, mark) {
				t.Errorf("%s has %s's %q", name, o, mark)
			}
		}
		// The user and password files are watched without their contents.
		if !regexp.MustCompile(`report_changes="no">[^<]*/etc/shadow`).MatchString(c) {
			t.Errorf("%s may report the contents of /etc/shadow", name)
		}
	}
	for _, g := range wazuhGroups {
		// Machines refuse commands from the Wazuh server (#438); our own groups never send any.
		for _, bad := range []string{"<command>", "full_command", "<log_format>command", "wodle"} {
			if strings.Contains(g.Conf, bad) {
				t.Errorf("group %s has %q", g.Name, bad)
			}
		}
	}
}

func TestWazuhRoles(t *testing.T) {
	_, e := newFakeSys(t, false, false)
	if r := e.wazuhRoles(); r["database"] || r["docker"] || len(r) != 2 {
		t.Fatalf("empty server: %v", r)
	}
	for _, tc := range []struct{ file, role string }{
		{"/lib/systemd/system/mariadb.service", "database"},
		{"/usr/lib/systemd/system/postgresql-16.service", "database"},
		{"/lib/systemd/system/docker.service", "docker"},
	} {
		_, e := newFakeSys(t, false, false)
		mustWrite(t, e.path(tc.file), "[Unit]\n")
		r := e.wazuhRoles()
		for role, on := range r {
			if on != (role == tc.role) {
				t.Errorf("%s: %v", tc.file, r)
			}
		}
	}
	// A look-alike name doesn't count.
	_, e = newFakeSys(t, false, false)
	mustWrite(t, e.path("/lib/systemd/system/postgresql-exporter.service"), "x")
	_ = os.MkdirAll(e.path(filepath.Join("/lib/systemd/system", "mysql.service.d")), 0o755)
	if r := e.wazuhRoles(); r["database"] {
		t.Fatalf("look-alike counted: %v", r)
	}
}
