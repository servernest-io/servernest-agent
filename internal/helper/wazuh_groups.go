// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// Ready-made agent groups on a Wazuh server (servernest.io#266). A customer picks one in the
// install command; the manager then sends that group's settings to the machine. The settings are
// fixed here and never come from the customer. They add to the agent's own defaults (file checks
// on system folders, the CIS settings check, the system inventory), they don't replace them.

type wazuhGroup struct {
	Name string
	Conf string
}

// Every Linux group starts from the same base (servernest.io#440), so they can't drift apart:
//   - login logs: the journal (every current distro), auth.log (Debian, Ubuntu), secure (RHEL family);
//   - package installs and removals: dpkg.log, dnf.rpm.log, yum.log (older RHEL-family systems);
//   - the audit log (on by default on the RHEL family);
//   - live file checks on SSH, sudo, cron, services, firewall settings and the user and group files.
//     report_changes="no": an alert says a file changed, never what it holds (shadow has password hashes).
//
// A log a system doesn't have is skipped by Wazuh. The CIS settings check follows each machine's own
// distro and version by itself: the agent package ships only its system's policy (lab: Ubuntu 24.04
// ran cis_ubuntu24-04 only).
const wazuhLinuxDirs = "/etc/ssh,/etc/sudoers,/etc/sudoers.d,/etc/cron.d,/etc/systemd/system," +
	"/etc/ufw,/etc/firewalld,/etc/nftables.conf,/etc/iptables,/etc/passwd,/etc/shadow,/etc/group,/etc/gshadow"

// wazuhLinuxGroup builds one Linux group: the base plus the role's own folders and logs.
func wazuhLinuxGroup(extraDirs string, extra string) string {
	dirs := wazuhLinuxDirs
	if extraDirs != "" {
		dirs += "," + extraDirs
	}
	return `<agent_config os="Linux">
  <syscheck>
    <directories realtime="yes" report_changes="no">` + dirs + `</directories>
    <directories realtime="yes">/root/.ssh</directories>
` + extra + `  </syscheck>
` + wazuhLog("journald", "journald") +
		wazuhLog("syslog", "/var/log/auth.log") +
		wazuhLog("syslog", "/var/log/secure") +
		wazuhLog("syslog", "/var/log/dpkg.log") +
		wazuhLog("syslog", "/var/log/dnf.rpm.log") +
		wazuhLog("syslog", "/var/log/yum.log") +
		wazuhLog("audit", "/var/log/audit/audit.log") +
		wazuhLinuxLogs[extraDirs] + `  <sca>
    <enabled>yes</enabled>
  </sca>
</agent_config>
`
}

func wazuhLog(format, location string) string {
	return "  <localfile>\n    <log_format>" + format + "</log_format>\n    <location>" + location + "</location>\n  </localfile>\n"
}

const (
	wazuhWebDirs    = "/etc/nginx,/etc/apache2,/etc/httpd"
	wazuhDBDirs     = "/etc/mysql,/etc/my.cnf,/etc/my.cnf.d,/etc/postgresql"
	wazuhDockerDirs = "/etc/docker"
)

// wazuhLinuxLogs are each role's own logs. Docker's logs reach Wazuh through the journal already;
// Wazuh's Docker listener needs extra Python packages on every machine, so it is not used.
var wazuhLinuxLogs = map[string]string{
	wazuhWebDirs: wazuhLog("apache", "/var/log/nginx/*access.log") +
		wazuhLog("syslog", "/var/log/nginx/*error.log") +
		wazuhLog("apache", "/var/log/apache2/*access.log") +
		wazuhLog("apache", "/var/log/apache2/*error.log") +
		wazuhLog("apache", "/var/log/httpd/*access_log"),
	wazuhDBDirs: wazuhLog("mysql_log", "/var/log/mysql/error.log") +
		wazuhLog("mysql_log", "/var/log/mariadb/mariadb.log") +
		wazuhLog("postgresql_log", "/var/log/postgresql/*.log"),
}

var wazuhGroups = []wazuhGroup{
	{"linux-server", wazuhLinuxGroup("", "")},
	{"linux-web", wazuhLinuxGroup(wazuhWebDirs, `    <directories realtime="yes" report_changes="no">/var/www</directories>
    <ignore type="sregex">/cache/|/sessions?/|\.log$</ignore>
`)},
	{"linux-db", wazuhLinuxGroup(wazuhDBDirs, "")},
	{"linux-docker", wazuhLinuxGroup(wazuhDockerDirs, "")},
	{"windows-server", `<agent_config os="Windows">
  <localfile>
    <location>Security</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>System</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Application</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-Windows Defender/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-PowerShell/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <syscheck>
    <directories realtime="yes">%WINDIR%\System32\drivers\etc</directories>
    <directories realtime="yes">%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup</directories>
    <windows_registry arch="both">HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run</windows_registry>
    <windows_registry arch="both">HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce</windows_registry>
    <windows_registry arch="both">HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services</windows_registry>
  </syscheck>
  <sca>
    <enabled>yes</enabled>
  </sca>
</agent_config>
`},
	{"windows-desktop", `<agent_config os="Windows">
  <localfile>
    <location>Security</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>System</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-Windows Defender/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <syscheck>
    <directories realtime="yes">%WINDIR%\System32\drivers\etc</directories>
    <directories realtime="yes">%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup</directories>
    <windows_registry arch="both">HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run</windows_registry>
    <windows_registry arch="both">HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce</windows_registry>
  </syscheck>
  <sca>
    <enabled>yes</enabled>
  </sca>
</agent_config>
`},
	{"macos", `<agent_config os="Darwin">
  <syscheck>
    <directories realtime="yes">/etc,/Library/LaunchDaemons,/Library/LaunchAgents</directories>
    <directories realtime="yes">/Library/StartupItems</directories>
  </syscheck>
  <sca>
    <enabled>yes</enabled>
  </sca>
</agent_config>
`},
}

// WazuhGroupNames are the groups a customer can choose, in a fixed order.
func WazuhGroupNames() []string {
	n := make([]string, 0, len(wazuhGroups))
	for _, g := range wazuhGroups {
		n = append(n, g.Name)
	}
	return n
}

// wazuhGroupsSync creates the groups and writes their settings. Wazuh checks each file first; a
// file it refuses is put back as it was.
func (e *AppEnv) wazuhGroupsSync(ctx context.Context) error {
	extras := e.wazuhExtrasLoad() // servernest.io#437: the customer's checked additions
	for _, g := range wazuhGroups {
		conf := e.wazuhGroupConf(g, extras)
		dir := filepath.Join(wazuhSharedDir, g.Name)
		if _, err := os.Stat(e.path(dir)); err != nil {
			if out, err := e.Run(ctx, wazuhAgentGroups, "-a", "-g", g.Name, "-q"); err != nil {
				return fmt.Errorf("could not add the Wazuh group %s: %s", g.Name, lastLine(out, err))
			}
		}
		f := filepath.Join(dir, "agent.conf")
		old, oldErr := os.ReadFile(e.path(f))
		if oldErr == nil && string(old) == conf {
			continue
		}
		if err := writeAtomic(e.path(f), conf, 0o660); err != nil {
			return err
		}
		_ = e.wazuhOwnBoth(f)
		if out, err := e.Run(ctx, wazuhVerifyAgentConf, "-f", e.path(f)); err != nil {
			if oldErr == nil {
				_ = writeAtomic(e.path(f), string(old), 0o660)
			}
			return fmt.Errorf("Wazuh did not accept the settings for group %s: %s", g.Name, lastLine(out, err))
		}
	}
	return nil
}

// wazuhOwnBoth gives a file to the wazuh user and group, as the manager's shared files are.
func (e *AppEnv) wazuhOwnBoth(file string) error { return e.wazuhChown(file, "wazuh") }

// wazuhGroupsPresent lists which of our groups exist on the server.
func (e *AppEnv) wazuhGroupsPresent() []string {
	var out []string
	for _, g := range wazuhGroups {
		if _, err := os.Stat(e.path(filepath.Join(wazuhSharedDir, g.Name, "agent.conf"))); err == nil {
			out = append(out, g.Name)
		}
	}
	sort.Strings(out)
	return out
}
