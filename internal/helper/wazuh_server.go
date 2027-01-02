// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
	"servernest.io/agent/internal/ops"
)

// A full Wazuh server on one of the customer's machines (servernest.io#266): the manager, the
// search database (indexer), Filebeat between them, and the Wazuh dashboard. Customers install
// Wazuh agents on their machines themselves and connect them to it.
//
// Everything comes from Wazuh's signed package repository (key pinned in keys/wazuh.asc). All
// settings files are written from fixed templates in this file; the only customer input is a
// list of checked IP ranges (wazuh_access.go). Certificates and passwords are made here and stay
// here; the two passwords a person needs (dashboard admin, enrolment) go back sealed to a one-time
// key and are shown once.

const (
	// wazuhServerVersion is the Wazuh release this agent installs. The four packages must match.
	wazuhServerVersion   = "4.14.11"
	wazuhFilebeatVersion = "7.10.2"

	wazuhServerMinDiskGB   = 50
	wazuhServerMinMemMB    = 7400 // an 8 GB machine reports a little less
	wazuhServerMinCPUs     = 2
	wazuhKeepDir           = "/etc/servernest/wazuh"
	wazuhAPILoginFile      = wazuhKeepDir + "/api.pass"
	wazuhAnalysisd         = wazuhDir + "/bin/wazuh-analysisd"
	wazuhAPIConf           = wazuhDir + "/api/configuration/api.yaml"
	wazuhAPICert           = wazuhDir + "/api/configuration/ssl/server.crt"
	wazuhAPIKey            = wazuhDir + "/api/configuration/ssl/server.key"
	wazuhAPICA             = wazuhKeepDir + "/api-ca.pem"
	wazuhKeystore          = wazuhDir + "/bin/wazuh-keystore"
	wazuhAgentGroups       = wazuhDir + "/bin/agent_groups"
	wazuhVerifyAgentConf   = wazuhDir + "/bin/verify-agent-conf"
	wazuhSharedDir         = wazuhDir + "/etc/shared"
	wazuhIndexerEtc        = "/etc/wazuh-indexer"
	wazuhIndexerCerts      = wazuhIndexerEtc + "/certs"
	wazuhIndexerYML        = wazuhIndexerEtc + "/opensearch.yml"
	wazuhIndexerUsers      = wazuhIndexerEtc + "/opensearch-security/internal_users.yml"
	wazuhIndexerHeap       = wazuhIndexerEtc + "/jvm.options.d/servernest-heap.options"
	wazuhIndexerInit       = "/usr/share/wazuh-indexer/bin/indexer-security-init.sh"
	wazuhFilebeatEtc       = "/etc/filebeat"
	wazuhFilebeatYML       = wazuhFilebeatEtc + "/filebeat.yml"
	wazuhFilebeatTemplate  = wazuhFilebeatEtc + "/wazuh-template.json"
	wazuhFilebeatModuleDir = "/usr/share/filebeat/module"
	wazuhDashEtc           = "/etc/wazuh-dashboard"
	wazuhDashYML           = wazuhDashEtc + "/opensearch_dashboards.yml"
	wazuhDashCerts         = wazuhDashEtc + "/certs"
	wazuhDashKeystore      = "/usr/share/wazuh-dashboard/bin/opensearch-dashboards-keystore"
	wazuhDashAPIConf       = "/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml"
)

// wazuhServerPackages, in install order. The versions are pinned so the four always match.
var wazuhServerPackages = []string{"wazuh-indexer", "wazuh-manager", "filebeat", "wazuh-dashboard"}

func wazuhPinned(pkg string) string {
	v := wazuhServerVersion
	if pkg == "filebeat" {
		v = wazuhFilebeatVersion
		if rhelLayout {
			return "filebeat-" + v
		}
		return "filebeat=" + v + "-2"
	}
	if rhelLayout {
		return pkg + "-" + v + "-1"
	}
	return pkg + "=" + v + "-1"
}

// Files Wazuh's install guide downloads next to the packages. They are not signed, so each one is
// pinned by its SHA-256 here; a changed file is refused.
type wazuhDownload struct {
	URL    string
	SHA256 string
	Max    int64
}

var (
	wazuhTemplateDL = wazuhDownload{"https://raw.githubusercontent.com/wazuh/wazuh/v" + wazuhServerVersion + "/extensions/elasticsearch/7.x/wazuh-template.json",
		"b2d182f49cc68957849e77fd2d79528fd2273ebaec1106c9661c9e320577a089", 1 << 20}
	wazuhModuleDL = wazuhDownload{"https://packages.wazuh.com/4.x/filebeat/wazuh-filebeat-0.5.tar.gz",
		"7a8c67c47b22f89ab271b7e35f108f18b2215b7aa411cdd23c9994393070d38d", 1 << 20}
)

func (e *AppEnv) wazuhGet(ctx context.Context, d wazuhDownload) ([]byte, error) {
	var buf bytes.Buffer
	if err := e.fetch(ctx, d.URL, &buf, d.Max); err != nil {
		return nil, fmt.Errorf("could not download a Wazuh file: %v", err)
	}
	sum := sha256.Sum256(buf.Bytes())
	if hex.EncodeToString(sum[:]) != d.SHA256 {
		return nil, errors.New("a downloaded Wazuh file did not match the expected checksum, so it was not used")
	}
	return buf.Bytes(), nil
}

func (e *AppEnv) wazuhIsServer() bool {
	_, err := os.Stat(e.path(wazuhAnalysisd))
	return err == nil
}

// wazuhHasIndexer is false on a Wazuh server set up before servernest.io#266 (manager only).
func (e *AppEnv) wazuhHasIndexer() bool {
	_, err := os.Stat(e.path(wazuhIndexerYML))
	return err == nil
}

func (e *AppEnv) wazuhHasDashboard() bool {
	_, err := os.Stat(e.path(wazuhDashYML))
	return err == nil
}

// --- room check --------------------------------------------------------------------------

func (e *AppEnv) memTotalMB() int {
	b, err := os.ReadFile(e.path("/proc/meminfo"))
	if err != nil {
		return 0
	}
	mb := 0
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "MemTotal:" {
			kb, _ := strconv.Atoi(f[1])
			mb = kb / 1024
		}
	}
	// In a container the limit can be lower than the machine's memory.
	if c, err := os.ReadFile(e.path("/sys/fs/cgroup/memory.max")); err == nil {
		if n, err := strconv.ParseInt(strings.TrimSpace(string(c)), 10, 64); err == nil && n > 0 && int(n>>20) < mb {
			mb = int(n >> 20)
		}
	}
	return mb
}

func (e *AppEnv) varFreeGB() (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(e.path("/var"), &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize) >> 30, nil // #nosec G115 -- disk sizes, never negative
}

// wazuhServerRoomCheck runs before anything is installed. Wazuh's own guide asks for 8 GB of
// memory and 2 CPUs for a small all-in-one server, and room for 90 days of events.
func (e *AppEnv) wazuhServerRoomCheck() error {
	var missing []string
	gb, err := e.varFreeGB()
	if err != nil {
		return err
	}
	if gb < wazuhServerMinDiskGB {
		missing = append(missing, fmt.Sprintf("%d GB of free disk space (this server has %d GB)", wazuhServerMinDiskGB, gb))
	}
	if mb := e.memTotalMB(); mb < wazuhServerMinMemMB {
		missing = append(missing, fmt.Sprintf("8 GB of memory (this server has %d MB)", mb))
	}
	if n := runtime.NumCPU(); n < wazuhServerMinCPUs {
		missing = append(missing, fmt.Sprintf("%d CPUs (this server has %d)", wazuhServerMinCPUs, n))
	}
	if len(missing) > 0 {
		return errors.New("A Wazuh server needs at least " + strings.Join(missing, ", ") + ". Nothing was installed")
	}
	return nil
}

// --- passwords ---------------------------------------------------------------------------

const (
	pwLower  = "abcdefghijkmnopqrstuvwxyz"
	pwUpper  = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	pwDigits = "23456789"
	pwSymbol = ".-+*?" // the Wazuh API wants one; these are safe in YAML, XML and keystores
)

// wazuhPassword makes a random password with at least one of each kind of character.
func wazuhPassword(n int) (string, error) {
	pick := func(set string) (byte, error) {
		i, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return 0, err
		}
		return set[i.Int64()], nil
	}
	all := pwLower + pwUpper + pwDigits
	b := make([]byte, n)
	for i := range b {
		c, err := pick(all)
		if err != nil {
			return "", err
		}
		b[i] = c
	}
	for i, set := range []string{pwLower, pwUpper, pwDigits, pwSymbol} {
		// Fixed slots spread over the password; the rest stays random.
		c, err := pick(set)
		if err != nil {
			return "", err
		}
		b[(i*n)/4+1] = c
	}
	return string(b), nil
}

// wazuhSecrets are made at install time. Only Admin and Enrolment are ever shown to a person.
type wazuhSecrets struct {
	Admin     string // the indexer's admin user: Wazuh dashboard login, Filebeat, the manager
	Dashboard string // the indexer's kibanaserver user, used by the dashboard itself
	API       string // the manager API's "wazuh" user, used by this helper
	APIWui    string // the manager API's "wazuh-wui" user, used by the dashboard
	Enrolment string // what agents need to join
}

func wazuhNewSecrets() (wazuhSecrets, error) {
	var s wazuhSecrets
	for _, f := range []*string{&s.Admin, &s.Dashboard, &s.API, &s.APIWui, &s.Enrolment} {
		p, err := wazuhPassword(32)
		if err != nil {
			return s, err
		}
		*f = p
	}
	return s, nil
}

// --- fixed settings files ----------------------------------------------------------------

// TLS for the Wazuh server's three web ports (servernest.io#438): TLS 1.2 and 1.3 with forward
// secrecy and AEAD ciphers only (Mozilla "intermediate" without DHE). The lab found CBC/SHA-1
// ciphers accepted on all three before. The same set, in each program's own naming.
const (
	wazuhCiphersOpenSSL = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
	wazuhCiphersJSSE    = `["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"]`
)

const wazuhIndexerYMLText = `# Managed by ServerNest (Wazuh server, servernest.io#266). Changes here are overwritten.
network.host: "127.0.0.1"
node.name: "node-1"
cluster.initial_master_nodes:
- "node-1"
cluster.name: "wazuh-cluster"
node.max_local_storage_nodes: "3"
path.data: /var/lib/wazuh-indexer
path.logs: /var/log/wazuh-indexer

plugins.security.ssl.http.pemcert_filepath: /etc/wazuh-indexer/certs/indexer.pem
plugins.security.ssl.http.pemkey_filepath: /etc/wazuh-indexer/certs/indexer-key.pem
plugins.security.ssl.http.pemtrustedcas_filepath: /etc/wazuh-indexer/certs/root-ca.pem
plugins.security.ssl.transport.pemcert_filepath: /etc/wazuh-indexer/certs/indexer.pem
plugins.security.ssl.transport.pemkey_filepath: /etc/wazuh-indexer/certs/indexer-key.pem
plugins.security.ssl.transport.pemtrustedcas_filepath: /etc/wazuh-indexer/certs/root-ca.pem
plugins.security.ssl.http.enabled: true
plugins.security.ssl.http.enabled_protocols: ["TLSv1.3", "TLSv1.2"]
plugins.security.ssl.http.enabled_ciphers: ` + wazuhCiphersJSSE + `
plugins.security.ssl.transport.enforce_hostname_verification: false
plugins.security.ssl.transport.resolve_hostname: false

plugins.security.authcz.admin_dn:
- "` + wazuhAdminDN + `"
plugins.security.check_snapshot_restore_write_privileges: true
plugins.security.enable_snapshot_restore_privilege: true
plugins.security.nodes_dn:
- "` + wazuhNodeDN + `"
plugins.security.restapi.roles_enabled:
- "all_access"
- "security_rest_api_access"

plugins.security.system_indices.enabled: true
plugins.security.system_indices.indices: [".plugins-ml-model", ".plugins-ml-task", ".opendistro-alerting-config", ".opendistro-alerting-alert*", ".opendistro-anomaly-results*", ".opendistro-anomaly-detector*", ".opendistro-anomaly-checkpoints", ".opendistro-anomaly-detection-state", ".opendistro-reports-*", ".opensearch-notifications-*", ".opensearch-notebooks", ".opensearch-observability", ".opendistro-asynchronous-search-response*", ".replication-metadata-store"]

compatibility.override_main_response_version: true
`

// wazuhIndexerUsersYML has only the two users the server needs; the package's other demo users
// (with well-known passwords) are left out.
func wazuhIndexerUsersYML(adminHash, dashHash string) string {
	return `# Managed by ServerNest (Wazuh server). Changes here are overwritten.
_meta:
  type: "internalusers"
  config_version: 2

admin:
  hash: "` + adminHash + `"
  reserved: true
  backend_roles:
  - "admin"
  description: "Wazuh dashboard login"

kibanaserver:
  hash: "` + dashHash + `"
  reserved: true
  description: "Used by the Wazuh dashboard"
`
}

const wazuhFilebeatYMLText = `# Managed by ServerNest (Wazuh server). Changes here are overwritten.
output.elasticsearch:
  hosts: ["127.0.0.1:9200"]
  protocol: https
  username: ${username}
  password: ${password}
  ssl.certificate_authorities:
    - /etc/filebeat/certs/root-ca.pem
  ssl.certificate: "/etc/filebeat/certs/filebeat.pem"
  ssl.key: "/etc/filebeat/certs/filebeat-key.pem"
setup.template.json.enabled: true
setup.template.json.path: '/etc/filebeat/wazuh-template.json'
setup.template.json.name: 'wazuh'
setup.ilm.overwrite: true
setup.ilm.enabled: false

filebeat.modules:
  - module: wazuh
    alerts:
      enabled: true
    archives:
      enabled: false

logging.level: info
logging.to_files: true
logging.files:
  path: /var/log/filebeat
  name: filebeat
  keepfiles: 7
  permissions: 0644

logging.metrics.enabled: false

seccomp:
  default_action: allow
  syscalls:
  - action: allow
    names:
    - rseq
`

// wazuhDashYMLText: host is 127.0.0.1 (SSH tunnel only) unless the customer listed addresses.
func wazuhDashYMLText(public bool) string {
	host := "127.0.0.1"
	if public {
		host = "0.0.0.0" // the Wazuh guard table lets only the listed addresses in
	}
	return `# Managed by ServerNest (Wazuh server). Changes here are overwritten.
server.host: ` + host + `
server.port: ` + strconv.Itoa(wazuhDashPort) + `
opensearch.hosts: https://127.0.0.1:9200
opensearch.ssl.verificationMode: certificate
opensearch.requestHeadersAllowlist: ["securitytenant","Authorization"]
opensearch_security.multitenancy.enabled: false
opensearch_security.readonly_mode.roles: ["kibana_read_only"]
server.ssl.enabled: true
server.ssl.key: "/etc/wazuh-dashboard/certs/dashboard-key.pem"
server.ssl.certificate: "/etc/wazuh-dashboard/certs/dashboard.pem"
server.ssl.supportedProtocols: ["TLSv1.2", "TLSv1.3"]
server.ssl.cipherSuites: ["` + strings.ReplaceAll(wazuhCiphersOpenSSL, ":", `", "`) + `"]
opensearch.ssl.certificateAuthorities: ["/etc/wazuh-dashboard/certs/root-ca.pem"]
uiSettings.overrides.defaultRoute: /app/wz-home
opensearch_security.cookie.ttl: 900000
opensearch_security.session.ttl: 900000
opensearch_security.session.keepalive: true
`
}

func wazuhDashAPIYML(password string) string {
	return `# Managed by ServerNest (Wazuh server). Changes here are overwritten.
hosts:
  - default:
      url: https://127.0.0.1
      port: 55000
      username: wazuh-wui
      password: "` + password + `"
      run_as: false
`
}

// The manager API listens on this machine only; the dashboard and this helper are its only users.
// Hardened (servernest.io#438): fewer login tries than Wazuh's 50, and the server's own settings
// uploaded through the API may not add commands (group settings are covered on each machine:
// wazuhNoRemoteCommands). "auto" is TLS 1.2 or newer (checked in the lab).
// The block is per address and only this machine reaches the API, so a block also stops the helper
// and the dashboard: 20 tries and 5 minutes keep a mistake from becoming a long outage.
const wazuhAPIYMLText = `# Managed by ServerNest (Wazuh server). Changes here are overwritten.
host: ['127.0.0.1']
port: 55000
https:
  enabled: yes
  ssl_protocol: auto
  ssl_ciphers: "` + wazuhCiphersOpenSSL + `"
access:
  max_login_attempts: 20
  block_time: 300
  max_request_per_minute: 300
upload_configuration:
  remote_commands:
    localfile:
      allow: no
    wodle_command:
      allow: no
`

// wazuhManagerConfig turns on the enrolment password and points the manager at the local indexer.
// It changes only these known parts of the package's own file and fails if one is missing.
func wazuhManagerConfig(b []byte) ([]byte, error) {
	edits := []struct{ re, to, what string }{
		{`<use_password>no</use_password>`, `<use_password>yes</use_password>`, "the enrolment password setting"},
		{`<host>https://0.0.0.0:9200</host>`, `<host>https://127.0.0.1:9200</host>`, "the search database address"},
	}
	for _, ed := range edits {
		if !bytes.Contains(b, []byte(ed.re)) && !bytes.Contains(b, []byte(ed.to)) {
			return nil, fmt.Errorf("the Wazuh settings file has no %s", ed.what)
		}
		b = bytes.ReplaceAll(b, []byte(ed.re), []byte(ed.to))
	}
	return b, nil
}

// --- install -----------------------------------------------------------------------------

// wazuhNewServerAccess is who may connect to a new Wazuh server. Joining by password starts off
// unless asked for (servernest.io#438): servers in ServerNest join without it (#434), and the
// customer turns it on for the install command when needed.
func wazuhNewServerAccess(allow []string, openAll bool, dash []string, enrol *bool) (wazuhAccess, error) {
	a, err := wazuhAccess{Allow: allow, OpenAll: openAll, Dashboard: dash, Enrol: enrol}.normalized()
	if err != nil {
		return wazuhAccess{}, err
	}
	if a.Enrol == nil {
		a.Enrol = new(bool)
	}
	return a, nil
}

func (e *AppEnv) wazuhServerInstall(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Allow     []string `json:"allow"`
		OpenAll   bool     `json:"open_all"`
		Dashboard []string `json:"dashboard_allow"`
		Enrol     *bool    `json:"enrol_open"`
		RevealKey string   `json:"reveal_key"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	access, err := wazuhNewServerAccess(p.Allow, p.OpenAll, p.Dashboard, p.Enrol)
	if err != nil {
		return nil, err
	}
	revealKey, err := parseRevealKey(p.RevealKey)
	if err != nil {
		return nil, err
	}
	if e.wazuhIsServer() {
		return nil, errors.New("this server is already a Wazuh server")
	}
	if e.wazuhInstalled() {
		return nil, errors.New("the Wazuh agent is installed here. Remove it first: one machine can't be both")
	}
	if err := e.wazuhServerRoomCheck(); err != nil {
		return nil, err
	}
	secrets, err := wazuhNewSecrets()
	if err != nil {
		return nil, err
	}
	// The connection rules go in first, so the ports are never open to all, not even for a moment.
	if err := e.wazuhGuardApply(ctx, access); err != nil {
		return nil, err
	}
	if err := e.wazuhServerSetup(ctx, secrets, len(access.Dashboard) > 0); err != nil {
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Minute)
		defer cancel()
		e.wazuhServerPurge(uctx)
		return nil, fmt.Errorf("%w. Wazuh was removed again", err)
	}
	// New Wazuh servers keep alerts 90 days (servernest.io#426); the owner can change it on the card.
	if err := e.wazuhRetentionApply(ctx, wazuhDefaultRetention); err != nil {
		// Wazuh works without it; the card shows this on the "Keep alerts" line.
		_ = e.wazuhRetentionSave(wazuhRetentionState{Days: e.wazuhRetentionDaysSet(), Error: "The daily clean-up could not be set up: " + err.Error()})
	}
	res := e.wazuhStatus(ctx)
	if err := e.wazuhOpenPorts(ctx); err != nil {
		res["ports_error"] = "Your machines can't reach this Wazuh server yet: " + err.Error()
	}
	if err := WazuhRulesSync(ctx, e); err != nil {
		res["websites_error"] = err.Error()
	}
	shown, _ := json.Marshal(map[string]string{"admin": secrets.Admin, "enrolment": secrets.Enrolment})
	sealed, err := sealPassword(string(shown), revealKey)
	if err != nil {
		return nil, err
	}
	res["sealed_password"] = sealed
	return res, nil
}

func (e *AppEnv) wazuhServerSetup(ctx context.Context, s wazuhSecrets, dashPublic bool) error {
	pinned := make([]string, 0, len(wazuhServerPackages))
	for _, p := range wazuhServerPackages {
		pinned = append(pinned, wazuhPinned(p))
	}
	if err := e.wazuhInstallPackages(ctx, wazuhServerPackages, pinned); err != nil {
		return err
	}
	certs, err := wazuhNewCerts(time.Now())
	if err != nil {
		return err
	}
	if err := e.wazuhIndexerSetup(ctx, certs, s); err != nil {
		return err
	}
	if err := e.wazuhManagerSetup(ctx, certs, s); err != nil {
		return err
	}
	if err := e.wazuhFilebeatSetup(ctx, s); err != nil {
		return err
	}
	if err := e.wazuhDashboardSetup(ctx, certs, s, dashPublic); err != nil {
		return err
	}
	return nil
}

// wazuhInstallPackages adds Wazuh's repository with the pinned key and installs the pinned versions.
func (e *AppEnv) wazuhInstallPackages(ctx context.Context, names, pinned []string) error {
	if rhelLayout {
		if err := writeAtomic(e.path(wazuhRpmKey), string(wazuhKey), 0o644); err != nil {
			return err
		}
		if suseLayout {
			if out, err := e.Run(ctx, "rpm", "--import", wazuhRpmKey); err != nil {
				return fmt.Errorf("could not add the Wazuh signing key: %s", lastLine(out, err))
			}
		}
		if err := writeAtomic(e.path(wazuhRpmRepo), wazuhRepo("1"), 0o644); err != nil {
			return err
		}
		if err := dnfInstall(ctx, e.Run, pinned...); err != nil {
			return err
		}
		// Left off afterwards, so a system update can't move one part ahead of the others.
		return writeAtomic(e.path(wazuhRpmRepo), wazuhRepo("0"), 0o644)
	}
	if err := writeAtomic(e.path(wazuhAptKey), string(wazuhKey), 0o644); err != nil {
		return err
	}
	src := "# Managed by ServerNest: Wazuh. The signing key is pinned in the agent.\n" +
		"Types: deb\nURIs: https://packages.wazuh.com/4.x/apt/\nSuites: stable\nComponents: main\nSigned-By: " + wazuhAptKey + "\n"
	if err := writeAtomic(e.path(wazuhAptSource), src, 0o644); err != nil {
		return err
	}
	if out, err := e.Run(ctx, "apt-get", "update"); err != nil {
		return fmt.Errorf("package lists could not be updated: %s", lastLine(out, err))
	}
	if err := aptInstall(ctx, e.Run, append([]string{"debconf", "adduser", "procps"}, pinned...)...); err != nil {
		return err
	}
	args := append([]string{"hold"}, names...)
	if out, err := e.Run(ctx, "apt-mark", args...); err != nil {
		return fmt.Errorf("could not hold the Wazuh versions: %s", lastLine(out, err))
	}
	return nil
}

// wazuhWriteOwned writes a file and gives it to a user and group (the service that reads it). The
// owner is set on the open descriptor, not by a path a symlink could hijack (servernest.io#501).
func (e *AppEnv) wazuhWriteOwned(path string, content []byte, mode os.FileMode, owner string) error {
	uid, gid, err := e.wazuhLookup(owner)
	if err != nil {
		return fmt.Errorf("the %s user is missing", owner)
	}
	return writeAtomicOwned(e.path(path), string(content), mode, uid, gid)
}

// wazuhChown gives an existing path (usually a directory) to a user and group. It uses Lchown, so a
// symlink planted at that path is chowned itself rather than being followed to a root file
// (servernest.io#501).
func (e *AppEnv) wazuhChown(path, owner string) error {
	uid, gid, err := e.wazuhLookup(owner)
	if err != nil {
		return fmt.Errorf("the %s user is missing", owner)
	}
	return os.Lchown(e.path(path), uid, gid)
}

// wazuhWriteCerts puts a certificate set in a folder: <name>.pem, <name>-key.pem and root-ca.pem.
func (e *AppEnv) wazuhWriteCerts(dir, owner string, files map[string]wazuhCert, ca []byte) error {
	if err := os.MkdirAll(e.path(dir), 0o500); err != nil {
		return err
	}
	if err := os.Chmod(e.path(dir), 0o700); err != nil { // writable while we fill it
		return err
	}
	if err := e.wazuhWriteOwned(filepath.Join(dir, "root-ca.pem"), ca, 0o400, owner); err != nil {
		return err
	}
	for name, c := range files {
		if err := e.wazuhWriteOwned(filepath.Join(dir, name+".pem"), c.Cert, 0o400, owner); err != nil {
			return err
		}
		if err := e.wazuhWriteOwned(filepath.Join(dir, name+"-key.pem"), c.Key, 0o400, owner); err != nil {
			return err
		}
	}
	if err := e.wazuhChown(dir, owner); err != nil {
		return err
	}
	return os.Chmod(e.path(dir), 0o500)
}

func (e *AppEnv) wazuhStart(ctx context.Context, unit string) error {
	_, _ = e.Run(ctx, "systemctl", "daemon-reload")
	if out, err := e.Run(ctx, "systemctl", "enable", unit); err != nil {
		return fmt.Errorf("could not turn on %s: %s", unit, lastLine(out, err))
	}
	if out, err := e.Run(ctx, "systemctl", "restart", unit); err != nil {
		return fmt.Errorf("%s did not start: %s", unit, lastLine(out, err))
	}
	return nil
}

// wazuhWaitPort waits until a local TCP port accepts connections. It connects itself instead
// of asking `ss`, which minimal systems may not have.
func (e *AppEnv) wazuhWaitPort(ctx context.Context, port int, d time.Duration, what string) error {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		dl := net.Dialer{Timeout: 2 * time.Second}
		if c, err := dl.DialContext(ctx, "tcp", addr); err == nil {
			_ = c.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return fmt.Errorf("%s started but is not answering", what)
}

func (e *AppEnv) wazuhIndexerSetup(ctx context.Context, c *wazuhCertSet, s wazuhSecrets) error {
	if err := e.wazuhWriteCerts(wazuhIndexerCerts, "wazuh-indexer",
		map[string]wazuhCert{"indexer": c.Indexer, "admin": c.Admin}, c.CA); err != nil {
		return err
	}
	if err := e.wazuhWriteOwned(wazuhIndexerYML, []byte(wazuhIndexerYMLText), 0o660, "wazuh-indexer"); err != nil {
		return err
	}
	// A quarter of the memory for the search database, between 1 and 16 GB; the manager and the
	// dashboard need the rest.
	heap := min(max(e.memTotalMB()/4, 1024), 16384)
	if err := e.wazuhWriteOwned(wazuhIndexerHeap, fmt.Appendf(nil, "# Managed by ServerNest.\n-Xms%dm\n-Xmx%dm\n", heap, heap), 0o660, "wazuh-indexer"); err != nil {
		return err
	}
	adminHash, err := bcrypt.GenerateFromPassword([]byte(s.Admin), 12)
	if err != nil {
		return err
	}
	dashHash, err := bcrypt.GenerateFromPassword([]byte(s.Dashboard), 12)
	if err != nil {
		return err
	}
	if err := e.wazuhWriteOwned(wazuhIndexerUsers, []byte(wazuhIndexerUsersYML(string(adminHash), string(dashHash))), 0o640, "wazuh-indexer"); err != nil {
		return err
	}
	if err := e.wazuhStart(ctx, "wazuh-indexer"); err != nil {
		return err
	}
	if err := e.wazuhWaitPort(ctx, 9200, 5*time.Minute, "The Wazuh search database"); err != nil {
		return err
	}
	// Loads the users above and the security settings into the search database.
	if out, err := e.Run(ctx, wazuhIndexerInit); err != nil {
		return fmt.Errorf("the Wazuh search database could not be secured: %s", lastLine(out, err))
	}
	return nil
}

func (e *AppEnv) wazuhManagerSetup(ctx context.Context, c *wazuhCertSet, s wazuhSecrets) error {
	if err := e.wazuhWriteCerts(wazuhFilebeatEtc+"/certs", "root",
		map[string]wazuhCert{"filebeat": c.Server}, c.CA); err != nil {
		return err
	}
	b, err := os.ReadFile(e.path(wazuhConf))
	if err != nil {
		return errors.New("the Wazuh settings file is missing")
	}
	out, err := wazuhManagerConfig(b)
	if err != nil {
		return err
	}
	out = []byte(wazuhSelfWatch(string(out))) // servernest.io#438: alerts when this server's own settings change
	if err := e.wazuhWriteOwned(wazuhConf, out, 0o660, "root"); err != nil {
		return err
	}
	if err := e.wazuhOwn(wazuhConf); err != nil {
		return err
	}
	if err := e.wazuhSetEnrolment(s.Enrolment); err != nil {
		return err
	}
	if err := e.wazuhWriteOwned(wazuhAPIConf, []byte(wazuhAPIYMLText), 0o660, "root"); err != nil {
		return err
	}
	// The API gets a certificate from our own CA (valid for 127.0.0.1) instead of making a
	// self-signed one, so the helper can check it the normal way. The CA copy stays root-only.
	if err := e.wazuhWriteOwned(wazuhAPIKey, c.API.Key, 0o400, "wazuh"); err != nil {
		return err
	}
	if err := e.wazuhWriteOwned(wazuhAPICert, c.API.Cert, 0o400, "wazuh"); err != nil {
		return err
	}
	if err := os.MkdirAll(e.path(wazuhKeepDir), 0o700); err != nil {
		return err
	}
	if err := writeAtomic(e.path(wazuhAPICA), string(c.CA), 0o600); err != nil {
		return err
	}
	if err := e.wazuhOwn(wazuhAPIConf); err != nil {
		return err
	}
	// The manager reads the search database login from its keystore; values go in on stdin.
	for k, v := range map[string]string{"username": "admin", "password": s.Admin} {
		if out, err := e.RunInput(ctx, v, wazuhKeystore, "-f", "indexer", "-k", k); err != nil {
			return fmt.Errorf("could not store the search database login for Wazuh: %s", lastLine(out, err))
		}
	}
	if err := e.wazuhStart(ctx, "wazuh-manager"); err != nil {
		return err
	}
	if err := e.wazuhWaitPort(ctx, 1515, 3*time.Minute, "The Wazuh server"); err != nil {
		return err
	}
	if err := e.wazuhWaitPort(ctx, 55000, 3*time.Minute, "The Wazuh server's API"); err != nil {
		return err
	}
	if err := e.wazuhAPISetPasswords(ctx, s); err != nil {
		return err
	}
	return e.wazuhGroupsSync(ctx)
}

// wazuhSetEnrolment writes the password agents need to join.
// It never follows a symlink at the path: /var/ossec/etc is writable by the wazuh group, so a link
// planted there must not make root overwrite (or chown) another file (servernest.io#517).
func (e *AppEnv) wazuhSetEnrolment(pw string) error {
	return e.wazuhWriteRootWazuh(wazuhPassFile, pw+"\n", 0o640)
}

// wazuhConfMax caps how much of a Wazuh settings file the helper reads (servernest.io#517).
const wazuhConfMax = 4 << 20

func (e *AppEnv) wazuhFilebeatSetup(ctx context.Context, s wazuhSecrets) error {
	tmpl, err := e.wazuhGet(ctx, wazuhTemplateDL)
	if err != nil {
		return err
	}
	mod, err := e.wazuhGet(ctx, wazuhModuleDL)
	if err != nil {
		return err
	}
	if err := e.wazuhWriteOwned(wazuhFilebeatTemplate, tmpl, 0o644, "root"); err != nil {
		return err
	}
	if err := e.wazuhWriteOwned(wazuhFilebeatYML, []byte(wazuhFilebeatYMLText), 0o600, "root"); err != nil {
		return err
	}
	tgz := filepath.Join(e.path(wazuhKeepDir), "wazuh-filebeat.tar.gz")
	if err := os.MkdirAll(filepath.Dir(tgz), 0o700); err != nil {
		return err
	}
	if err := writeAtomic(tgz, string(mod), 0o600); err != nil {
		return err
	}
	defer os.Remove(tgz)
	if out, err := e.Run(ctx, "tar", "-xzf", tgz, "--no-same-owner", "-C", e.path(wazuhFilebeatModuleDir)); err != nil {
		return fmt.Errorf("could not unpack the Wazuh Filebeat module: %s", lastLine(out, err))
	}
	if out, err := e.Run(ctx, "filebeat", "keystore", "create", "--force"); err != nil {
		return fmt.Errorf("could not set up Filebeat: %s", lastLine(out, err))
	}
	for k, v := range map[string]string{"username": "admin", "password": s.Admin} {
		if out, err := e.RunInput(ctx, v, "filebeat", "keystore", "add", k, "--stdin", "--force"); err != nil {
			return fmt.Errorf("could not set up Filebeat: %s", lastLine(out, err))
		}
	}
	return e.wazuhStart(ctx, "filebeat")
}

func (e *AppEnv) wazuhDashboardSetup(ctx context.Context, c *wazuhCertSet, s wazuhSecrets, public bool) error {
	if err := e.wazuhWriteCerts(wazuhDashCerts, "wazuh-dashboard",
		map[string]wazuhCert{"dashboard": c.Dashboard}, c.CA); err != nil {
		return err
	}
	if err := e.wazuhWriteOwned(wazuhDashYML, []byte(wazuhDashYMLText(public)), 0o640, "wazuh-dashboard"); err != nil {
		return err
	}
	for k, v := range map[string]string{"opensearch.username": "kibanaserver", "opensearch.password": s.Dashboard} {
		if out, err := e.RunInput(ctx, v, wazuhDashKeystore, "--allow-root", "add", "-f", "--stdin", k); err != nil {
			return fmt.Errorf("could not set up the Wazuh dashboard: %s", lastLine(out, err))
		}
	}
	if err := os.MkdirAll(e.path(filepath.Dir(wazuhDashAPIConf)), 0o750); err != nil {
		return err
	}
	for _, d := range []string{"/usr/share/wazuh-dashboard/data/wazuh", filepath.Dir(wazuhDashAPIConf)} {
		if err := e.wazuhChown(d, "wazuh-dashboard"); err != nil {
			return err
		}
	}
	if err := e.wazuhWriteOwned(wazuhDashAPIConf, []byte(wazuhDashAPIYML(s.APIWui)), 0o600, "wazuh-dashboard"); err != nil {
		return err
	}
	if err := e.wazuhStart(ctx, "wazuh-dashboard"); err != nil {
		return err
	}
	return e.wazuhWaitPort(ctx, wazuhDashPort, 5*time.Minute, "The Wazuh dashboard")
}

// wazuhDashboardListen moves the dashboard between 127.0.0.1 and all addresses (guarded).
func (e *AppEnv) wazuhDashboardListen(ctx context.Context, public bool) error {
	if err := e.wazuhWriteOwned(wazuhDashYML, []byte(wazuhDashYMLText(public)), 0o640, "wazuh-dashboard"); err != nil {
		return err
	}
	if out, err := e.Run(ctx, "systemctl", "restart", "wazuh-dashboard"); err != nil {
		return fmt.Errorf("the Wazuh dashboard did not restart: %s", lastLine(out, err))
	}
	return nil
}

// wazuhServerPurge removes every part of a Wazuh server, its data and its rules.
func (e *AppEnv) wazuhServerPurge(ctx context.Context) {
	for _, u := range []string{"wazuh-dashboard", "filebeat", "wazuh-manager", "wazuh-indexer"} {
		_, _ = e.Run(ctx, "systemctl", "disable", "--now", u)
	}
	if rhelLayout {
		remove := append([]string{"--wait", "--collect", "--quiet", "--", "dnf", "remove", "-y"}, wazuhServerPackages...)
		if suseLayout {
			remove = append([]string{"--wait", "--collect", "--quiet", "--", "zypper", "--non-interactive", "remove"}, wazuhServerPackages...)
		}
		_, _ = e.Run(ctx, "systemd-run", remove...)
		_ = os.Remove(e.path(wazuhRpmRepo))
		_ = os.Remove(e.path(wazuhRpmKey))
	} else {
		_, _ = e.Run(ctx, "apt-mark", append([]string{"unhold"}, wazuhServerPackages...)...)
		_, _ = e.Run(ctx, "apt-get", append([]string{"purge", "-y"}, wazuhServerPackages...)...)
		_ = os.Remove(e.path(wazuhAptSource))
		_ = os.Remove(e.path(wazuhAptKey))
	}
	for _, d := range []string{wazuhDir, wazuhIndexerEtc, "/var/lib/wazuh-indexer", "/usr/share/wazuh-indexer", wazuhFilebeatEtc,
		"/var/lib/filebeat", "/usr/share/filebeat", wazuhDashEtc, "/usr/share/wazuh-dashboard", wazuhKeepDir} {
		_ = os.RemoveAll(e.path(d))
	}
	e.wazuhGuardRemove(ctx)
	e.wazuhClosePorts(ctx)
}

// --- enrolment password ------------------------------------------------------------------

func (e *AppEnv) wazuhEnrolRotate(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		RevealKey string `json:"reveal_key"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	key, err := parseRevealKey(p.RevealKey)
	if err != nil {
		return nil, err
	}
	if !e.wazuhIsServer() {
		return nil, errors.New("this server is not a Wazuh server")
	}
	pw, err := wazuhPassword(32)
	if err != nil {
		return nil, err
	}
	// Read without following a link, so a planted link can't get another file's contents copied
	// into authd.pass (servernest.io#517).
	old, oldErr := readRegularNoFollow(e.path(wazuhPassFile), wazuhConfMax)
	if err := e.wazuhSetEnrolment(pw); err != nil {
		return nil, err
	}
	// The joining service reads the password when it starts. Machines already joined keep working.
	if out, err := e.Run(ctx, "systemctl", "restart", "wazuh-manager"); err != nil {
		if oldErr == nil {
			_ = e.wazuhWriteRootWazuh(wazuhPassFile, string(old), 0o640)
		}
		return nil, fmt.Errorf("the Wazuh server did not restart, so the old enrolment password still works: %s", lastLine(out, err))
	}
	shown, _ := json.Marshal(map[string]string{"enrolment": pw})
	sealed, err := sealPassword(string(shown), key)
	if err != nil {
		return nil, err
	}
	res := e.wazuhStatus(ctx)
	res["sealed_password"] = sealed
	return res, nil
}
