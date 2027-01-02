// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// "App on a port" (servernest.io#588): a domain with HTTPS in front of a program
// that already listens on a port of this machine, such as a Docker container
// published on 127.0.0.1:5678. ServerNest never starts, stops or changes that
// program; it only writes the web server rule that sends the domain to it.
//
// The target is always 127.0.0.1 and only the port comes from the request, so
// the web server can never be turned into a proxy to other hosts (SSRF, open
// proxy). Config is rendered from fixed templates with checked numbers only.

const (
	runtimeProxy = "proxy"

	proxyMinPort       = 1024
	proxyMaxPort       = 65535
	proxyDefaultBodyMB = 64
	proxyMaxBodyMB     = 2048
	proxyTimeoutSecs   = 300  // an ordinary request
	proxyWSTimeoutSecs = 3600 // an idle WebSocket stays open this long
)

// proxyReservedPorts belong to ServerNest itself or to services that must stay
// on this machine. Putting them on a public domain would open them to anyone.
var proxyReservedPorts = map[int]string{
	1514: "the Wazuh server",
	1515: "the Wazuh server",
	// Docker's own API: anyone who reaches it is root on this machine.
	2375:  "Docker's API",
	2376:  "Docker's API",
	3306:  "MySQL and MariaDB",
	5432:  "PostgreSQL",
	6379:  "Redis",
	8088:  "ServerNest's page cache",
	8089:  "ServerNest's Apache back end",
	8443:  "the Wazuh dashboard",
	9200:  "the Wazuh search database",
	11211: "Memcached",
	55000: "the Wazuh server's API",
}

// appProxy is where an "App on a port" sends its visitors.
type appProxy struct {
	Port       int  `json:"port"`
	WebSockets bool `json:"websockets,omitempty"`
	BodyMB     int  `json:"body_mb,omitempty"` // 0: the default
}

// validate checks the settings; every value ends up in a web server config.
func (p *appProxy) validate() error {
	if p == nil {
		return errors.New("choose the port the program listens on")
	}
	if p.Port < proxyMinPort || p.Port > proxyMaxPort {
		return fmt.Errorf("the port must be a number from %d to %d", proxyMinPort, proxyMaxPort)
	}
	if what, ok := proxyReservedPorts[p.Port]; ok {
		return fmt.Errorf("port %d belongs to %s and can't get a public domain", p.Port, what)
	}
	if p.BodyMB < 0 || p.BodyMB > proxyMaxBodyMB {
		return fmt.Errorf("the upload limit must be from 1 to %d MB", proxyMaxBodyMB)
	}
	return nil
}

func (p *appProxy) bodyMB() int {
	if p == nil || p.BodyMB == 0 {
		return proxyDefaultBodyMB
	}
	return p.BodyMB
}

func (p *appProxy) timeout() int {
	if p != nil && p.WebSockets {
		return proxyWSTimeoutSecs
	}
	return proxyTimeoutSecs
}

// proxyTarget is the only address the web server ever forwards to.
func proxyTarget(p *appProxy) string {
	return "http://127.0.0.1:" + strconv.Itoa(p.Port)
}

// proxyPortFree refuses a port another app on this server already gets its visitors from.
func (e *AppEnv) proxyPortFree(port int) error {
	for _, a := range e.allApps() {
		if a.Runtime == runtimeProxy && a.Proxy != nil && a.Proxy.Port == port {
			return fmt.Errorf("the app %s already uses port %d", a.Name, port)
		}
	}
	return nil
}

// proxyCheckPort makes sure something answers on the port before the domain goes
// live, so visitors never get a "bad gateway" page from a typo (servernest.io#588).
func (e *AppEnv) proxyCheckPort(ctx context.Context, port int) error {
	if e.Dial == nil { // tests without a network
		return nil
	}
	if !e.portInUse(ctx, strconv.Itoa(port)) {
		return fmt.Errorf("nothing answers on 127.0.0.1:%d. Start the program or container first, then add the domain again", port)
	}
	return nil
}

// proxyExposed says whether the port is also open on a public address of this
// machine (0.0.0.0, ::, or a real address), so anyone can reach the program
// without HTTPS; Docker's published ports can also get around the firewall.
// It reads the kernel's socket lists; an unreadable list counts as not exposed.
func (e *AppEnv) proxyExposed(port int) bool {
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		file, err := os.Open(e.path(f))
		if err != nil {
			continue
		}
		exposed := procListensPublic(bufio.NewScanner(file), port)
		_ = file.Close()
		if exposed {
			return true
		}
	}
	return false
}

// procListensPublic reads a /proc/net/tcp or tcp6 list: true when a listening
// socket on port has an address other than loopback.
func procListensPublic(sc *bufio.Scanner, port int) bool {
	sc.Buffer(make([]byte, 0, 4096), 4096)
	for lines := 0; sc.Scan() && lines < 100000; lines++ {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[3] != "0A" { // 0A: LISTEN
			continue
		}
		hexAddr, hexPort, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		p, err := strconv.ParseUint(hexPort, 16, 16)
		if err != nil || int(p) != port {
			continue
		}
		addr, ok := procAddr(hexAddr)
		if !ok || !addr.IsLoopback() {
			return true // unknown counts as public: warning too often beats missing it
		}
	}
	return false
}

// procAddr decodes an address from /proc/net/tcp{,6}: 32-bit words in host
// (little-endian on the systems we support) order.
func procAddr(s string) (netip.Addr, bool) {
	b, err := hex.DecodeString(s)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return netip.Addr{}, false
	}
	for i := 0; i+4 <= len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	a, ok := netip.AddrFromSlice(b)
	return a.Unmap(), ok
}

// proxyUpgradeVar is the app's own Nginx variable for the WebSocket Connection header.
func proxyUpgradeVar(r appRecord) string {
	return "sn_upgrade_" + strings.ReplaceAll(r.Name, "-", "_")
}

// proxyNginxTop goes outside the server blocks: WebSocket requests get
// "Connection: upgrade", all others "close", as in Nginx's own documentation.
func proxyNginxTop(r appRecord) string {
	if r.Runtime != runtimeProxy || r.Proxy == nil || !r.Proxy.WebSockets {
		return ""
	}
	return "map $http_upgrade $" + proxyUpgradeVar(r) + " {\n    default upgrade;\n    '' close;\n}\n"
}

// proxySiteConfig is the Nginx site of an "App on a port", on every stack that
// has Nginx in front: it sends visitors straight to the port. Client address
// headers are always set by Nginx, so a value sent by a visitor never gets through.
func proxySiteConfig(r appRecord, ipv6 bool) string {
	acme, common := nginxACME(), nginxCommon(r)
	secs := strconv.Itoa(r.Proxy.timeout())
	ws := ""
	if r.Proxy.WebSockets {
		ws = "        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection $" + proxyUpgradeVar(r) + ";\n"
	}
	body := common + acme + `
    location / {
        proxy_pass ` + proxyTarget(r.Proxy) + `;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header Proxy "";
` + ws + `        proxy_read_timeout ` + secs + `s;
        proxy_send_timeout ` + secs + `s;
        proxy_hide_header X-Content-Type-Options;
        proxy_hide_header Referrer-Policy;
    }
` + nginxCustom(r)
	return nginxServers(r, ipv6, common, acme, body)
}

// proxyApacheSite is the inside of an "App on a port" vhost on Apache. Certificate
// checks stay with Apache's own folder; everything else goes to the port.
// WebSockets are Apache's job only when Apache answers visitors itself: with
// Nginx in front, Nginx sends the app straight to its port, and an
// upgrade=websocket here would only break the config test of an Apache older
// than 2.4.47 (servernest.io#588).
func proxyApacheSite(stack string, r appRecord) string {
	upgrade := ""
	if r.Proxy.WebSockets && stack == stackApache {
		upgrade = " upgrade=websocket" // mod_proxy_http, Apache 2.4.47 and later
	}
	t := proxyTarget(r.Proxy) + "/"
	return `    ProxyPreserveHost On
    ProxyAddHeaders Off
    ProxyTimeout ` + strconv.Itoa(r.Proxy.timeout()) + `
    RequestHeader set X-Real-IP "expr=%{REMOTE_ADDR}"
    RequestHeader set X-Forwarded-For "expr=%{REMOTE_ADDR}"
    RequestHeader set X-Forwarded-Proto "expr=%{REQUEST_SCHEME}"
    RequestHeader set X-Forwarded-Host "expr=%{HTTP_HOST}"
    RequestHeader unset Proxy early
    Header unset X-Content-Type-Options
    Header unset Referrer-Policy
    ProxyPass /.well-known/acme-challenge/ !
    ProxyPass / ` + t + upgrade + `
    ProxyPassReverse / ` + t + `
`
}

// proxyRecordOK checks a stored "App on a port" record before its config is rendered.
func proxyRecordOK(r appRecord) bool {
	if r.Runtime != runtimeProxy {
		return r.Proxy == nil
	}
	return r.Proxy.validate() == nil
}

// Apache's ProxyPass learned upgrade=websocket in 2.4.47. Older ones (Ubuntu
// 20.04 ships 2.4.41) refuse the whole config, so WebSockets on such an Apache
// are refused before any file is written (servernest.io#588).
const apacheWebSocketsMin = "2.4.47"

// errApacheWebSockets starts every refusal; the dashboard recognises it to show
// the reason in the user's language (apps/web/lib/appFailure.ts). Keep them in step.
const errApacheWebSockets = "WebSockets need Apache " + apacheWebSocketsMin + " or later"

// apacheVersionRe reads the first line of "apache2 -v":
// "Server version: Apache/2.4.41 (Ubuntu)".
var apacheVersionRe = regexp.MustCompile(`(?m)\AServer version: Apache/([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,4})(?:[ \t(].*)?\r?$`)

// apacheVersion is a parsed Apache release.
type apacheVersion struct{ major, minor, patch int }

func (v apacheVersion) String() string {
	return fmt.Sprintf("%d.%d.%d", v.major, v.minor, v.patch)
}

func (v apacheVersion) atLeast(o apacheVersion) bool {
	if v.major != o.major {
		return v.major > o.major
	}
	if v.minor != o.minor {
		return v.minor > o.minor
	}
	return v.patch >= o.patch
}

// parseApacheVersion reads the output of "apache2 -v". Anything else is not a version.
func parseApacheVersion(out string) (apacheVersion, bool) {
	if len(out) > 4096 {
		out = out[:4096]
	}
	m := apacheVersionRe.FindStringSubmatch(out)
	if m == nil {
		return apacheVersion{}, false
	}
	var n [3]int
	for i := range n {
		v, err := strconv.Atoi(m[i+1])
		if err != nil {
			return apacheVersion{}, false
		}
		n[i] = v
	}
	return apacheVersion{n[0], n[1], n[2]}, true
}

// apacheVerCache keeps the last version read, keyed to the Apache program
// file: an upgrade replaces the file, so the next check reads it again.
type apacheVerCache struct {
	mu   sync.Mutex
	size int64
	mod  time.Time
	ver  apacheVersion
	ok   bool
}

// errApacheUnreadable: Apache gave no clear version. Never cached, never guessed.
var errApacheUnreadable = errors.New("ServerNest could not read the Apache version on this server")

// apacheVersion asks the installed Apache for its version, without a shell.
// Only a clean answer is cached.
func (e *AppEnv) apacheVersion(ctx context.Context) (apacheVersion, error) {
	fi, err := os.Stat(e.path(apacheBin))
	if err != nil {
		return apacheVersion{}, errors.New("Apache is missing on this server. Choose the web server again on the server page")
	}
	c := &e.apacheVer
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ok && c.size == fi.Size() && c.mod.Equal(fi.ModTime()) {
		return c.ver, nil
	}
	vctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := e.Run(vctx, apacheBin, "-v")
	if err != nil {
		return apacheVersion{}, errApacheUnreadable
	}
	v, ok := parseApacheVersion(out)
	if !ok {
		return apacheVersion{}, errApacheUnreadable
	}
	c.size, c.mod, c.ver, c.ok = fi.Size(), fi.ModTime(), v, true
	return v, nil
}

// apacheWebSocketsOK refuses WebSockets when Apache answers visitors and is too
// old for them. An unreadable version is refused too (fail closed).
func (e *AppEnv) apacheWebSocketsOK(ctx context.Context) error {
	v, err := e.apacheVersion(ctx)
	if errors.Is(err, errApacheUnreadable) {
		return errors.New(errApacheWebSockets + ", and ServerNest could not read the Apache version on this server. Turn WebSockets off, or use Nginx or Nginx in front of Apache on this server")
	}
	if err != nil {
		return err
	}
	minV, _ := parseApacheVersion("Server version: Apache/" + apacheWebSocketsMin)
	if !v.atLeast(minV) {
		return fmt.Errorf("%s, and this server has Apache %s. Turn WebSockets off, or use Nginx or Nginx in front of Apache on this server", errApacheWebSockets, v)
	}
	return nil
}

// proxyNeedsApacheWebSockets says whether Apache itself would have to pass
// WebSockets on for one of these apps on this stack.
func proxyNeedsApacheWebSockets(stack string, apps ...appRecord) bool {
	if stack != stackApache {
		return false
	}
	for _, a := range apps {
		if a.Runtime == runtimeProxy && a.Proxy != nil && a.Proxy.WebSockets {
			return true
		}
	}
	return false
}
