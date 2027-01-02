// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5" // #nosec G501 -- permanent: dpkg's conffile format records MD5; only compared, never for security
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The managed default site (servernest.io#280). A request for a name no app on
// the server has (the bare IP, a stale DNS record, someone else's domain pointed
// here, an unknown TLS SNI) gets a neutral answer, never the app whose file
// happens to load first, and never an app's certificate.
//
//	Nginx   a default_server: plain HTTP closes with 444; HTTPS refuses the TLS
//	        handshake (ssl_reject_handshake, Nginx 1.19.4+), or on older Nginx
//	        shows a self-signed certificate without names, then 444.
//	Apache  000-servernest-default.conf loads before every app file (and before the
//	        zz- wildcard files of #224) and denies everything, with the same
//	        self-signed certificate on 443.
//
// Safety rules, because a mistake here can take every site down:
//   - Nginx: the default site only listens on a port and address family Nginx
//     already listens on (in the running config, or in the app config being
//     written). It never opens a new socket, so it can't fight another program
//     for a port at the next restart.
//   - A port another file already holds as default_server is left to it. That
//     includes Debian's own Nginx site on port 80, which may serve the
//     customer's /var/www/html, so there ServerNest only takes 443.
//   - Inside app operations it is best effort: if the config test fails with
//     the default site, only the default site is put back and the app change
//     goes on.
//
// It is written when the stack is set up, repaired on every app config write,
// and repaired when the helper starts, so older servers get it with the agent update.

const (
	nginxDefaultSite = "000-servernest-default.conf"
	defaultTLSDir    = "/etc/servernest/default-tls"
	defaultTLSCert   = defaultTLSDir + "/cert.pem"
	defaultTLSKey    = defaultTLSDir + "/key.pem"
	defaultTLSName   = "default.invalid" // no real name, so the certificate tells a scanner nothing
	dpkgStatusFile   = "/var/lib/dpkg/status"
	nginxDumpMax     = 512 << 10 // SystemExecLarge's cap: a dump this long may be cut off
)

// defaultSite is the default site for one stack, worked out without changing anything.
type defaultSite struct {
	files    []webFile // written and linked
	drop     []string  // our own files that must go (no port is free for them)
	unlink   []string  // the OS's own default sites to turn off (links in sites-enabled)
	cert     bool      // needs the self-signed certificate
	listens  []string  // Nginx sockets the default site uses ("4:80", "6:443"), checked after a reload
	warnings []string
}

// nginxFacts is what the default site plan needs from the running Nginx. Read
// before anything is written, so the plan itself never runs a command.
type nginxFacts struct {
	version string
	dump    string // nginx -T
	ok      bool   // the dump is complete; false means: leave the Nginx default site as it is
}

func (e *AppEnv) readNginxFacts(ctx context.Context, stack string) nginxFacts {
	if !stackUsesNginx(stack) {
		return nginxFacts{}
	}
	ver, _ := e.Run(ctx, "nginx", "-v")
	dump, err := e.runLarge(ctx, "nginx", "-T")
	// A config that doesn't load, or a dump at the output cap, can't be read safely.
	return nginxFacts{version: ver, dump: dump, ok: err == nil && len(dump) < nginxDumpMax}
}

// nginxDefault is the Nginx catch-all for the given sockets ("4:80", "6:443", ...).
// reject uses ssl_reject_handshake; otherwise the self-signed certificate answers.
func nginxDefault(listens []string, reject bool) string {
	c := "# Managed by ServerNest. Changes here are overwritten.\n" +
		"# Answers names no app on this server has, so they never reach an app (servernest.io#280).\n" +
		"server {\n"
	tls := false
	for _, l := range []struct{ key, line string }{
		{"4:80", "listen 80 default_server;"}, {"6:80", "listen [::]:80 default_server;"},
		{"4:443", "listen 443 ssl default_server;"}, {"6:443", "listen [::]:443 ssl default_server;"},
	} {
		if slices.Contains(listens, l.key) {
			c += "    " + l.line + "\n"
			tls = tls || strings.HasSuffix(l.key, ":443")
		}
	}
	if tls {
		if reject {
			c += "    ssl_reject_handshake on;\n"
		} else {
			c += "    ssl_certificate " + defaultTLSCert + ";\n    ssl_certificate_key " + defaultTLSKey + ";\n"
		}
	}
	return c + "    server_name _;\n    server_tokens off;\n    return 444;\n}\n"
}

// nginxRejectHandshake is true for Nginx 1.19.4 and later.
func nginxRejectHandshake(out string) bool {
	m := nginxVerRe.FindStringSubmatch(out)
	if m == nil {
		return false
	}
	return fmt.Sprintf("%03s.%03s.%03s", m[1], m[2], m[3]) >= "001.019.004"
}

var nginxConfFileRe = regexp.MustCompile(`^# configuration file (.+):$`)

// nginxConf is what the default site needs to know about an Nginx config.
type nginxConf struct {
	have map[string]bool     // wildcard sockets Nginx listens on: "4:80", "6:443"
	held map[string][]string // port -> files with a default_server there (any address)
}

// parseNginxDump reads `nginx -T` output as statements, file by file. Files in
// skip are left out; files in extra are read from there instead of the dump
// (the app config about to be written).
func parseNginxDump(dump string, skip map[string]bool, extra map[string]string) nginxConf {
	c := nginxConf{have: map[string]bool{}, held: map[string][]string{}}
	sections := map[string]*strings.Builder{}
	var order []string
	file := ""
	for _, line := range strings.Split(dump, "\n") {
		if m := nginxConfFileRe.FindStringSubmatch(line); m != nil {
			file = m[1]
			if sections[file] == nil {
				sections[file] = &strings.Builder{}
				order = append(order, file)
			}
			continue
		}
		if file != "" {
			sections[file].WriteString(line + "\n")
		}
	}
	read := func(name, text string) {
		for _, st := range nginxStatements(text) {
			if len(st) < 2 || st[0] != "listen" {
				continue
			}
			fam, port, wildcard, ok := nginxListenAddr(st[1])
			if !ok {
				continue
			}
			if wildcard {
				c.have[fam+":"+port] = true
			}
			for _, o := range st[2:] {
				if (o == "default_server" || o == "default") && !slices.Contains(c.held[port], name) {
					c.held[port] = append(c.held[port], name)
				}
			}
		}
	}
	for _, f := range order {
		if !skip[f] && extra[f] == "" {
			read(f, sections[f].String())
		}
	}
	names := make([]string, 0, len(extra))
	for f := range extra {
		names = append(names, f)
	}
	sort.Strings(names)
	for _, f := range names {
		if !skip[f] {
			read(f, extra[f])
		}
	}
	return c
}

// nginxStatements splits Nginx config text into statements of words, the way
// Nginx's own reader does (ngx_conf_read_token): a statement ends at ; { or },
// so one-line blocks and directives spread over several lines read the same.
// A # or a quote only counts at the start of a word: in `return 301 https://x/#a;`
// the # is part of the URL, not a comment that hides what follows (servernest.io#292).
// A backslash keeps the next character as it is. Quotes are taken off the word.
func nginxStatements(text string) [][]string {
	var (
		out     [][]string
		st      []string
		word    strings.Builder
		inWord  bool // a word has started (an empty "" is a word too)
		quote   rune
		comment bool
		escape  bool
	)
	endWord := func() {
		if inWord {
			st = append(st, word.String())
			word.Reset()
			inWord = false
		}
	}
	endStatement := func() {
		endWord()
		if len(st) > 0 {
			out = append(out, st)
		}
		st = nil
	}
	for _, r := range text {
		switch {
		case comment:
			comment = r != '\n'
		case escape:
			word.WriteRune(r)
			escape = false
		case r == '\\':
			inWord, escape = true, true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				word.WriteRune(r)
			}
		case r == ' ' || r == '\t' || r == '\r' || r == '\n':
			endWord()
		case r == ';' || r == '{' || r == '}':
			endStatement()
		case !inWord && r == '#':
			comment = true
		case !inWord && (r == '"' || r == '\''):
			inWord, quote = true, r
		default:
			inWord = true
			word.WriteRune(r)
		}
	}
	endStatement()
	return out
}

// nginxListenAddr reads a listen address: its family ("4" or "6"), its port,
// and whether it covers every address of that family. "80", "*:80",
// "0.0.0.0:80" and "[::]:80" are wildcards; "10.0.0.1" means port 80 on that
// address only; unix sockets are not ports.
func nginxListenAddr(addr string) (fam, port string, wildcard, ok bool) {
	if strings.HasPrefix(addr, "unix:") {
		return "", "", false, false
	}
	if strings.HasPrefix(addr, "[") {
		i := strings.Index(addr, "]")
		if i < 0 {
			return "", "", false, false
		}
		host, rest := addr[1:i], addr[i+1:]
		port = "80"
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", "", false, false
			}
			port = rest[1:]
		}
		return "6", port, host == "::", validPort(port)
	}
	if validPort(addr) {
		return "4", addr, true, true
	}
	host, port := addr, "80"
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		host, port = addr[:i], addr[i+1:]
	}
	return "4", port, host == "*" || host == "0.0.0.0", validPort(port)
}

func validPort(p string) bool {
	return p != "" && len(p) <= 5 && strings.Trim(p, "0123456789") == ""
}

// dpkgUnchanged reports whether a package's config file is exactly as the
// package shipped it. Anything unclear (no dpkg, not a package file) is false.
func (e *AppEnv) dpkgUnchanged(path string) bool {
	f, err := os.Open(e.path(dpkgStatusFile))
	if err != nil {
		return false
	}
	defer f.Close()
	want := ""
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		// Conffiles lines: " /etc/apache2/sites-available/000-default.conf 5b9f0b9a0d9f7c8b0a6d4a1e2c3f4a5b"
		if fl := strings.Fields(sc.Text()); len(fl) >= 2 && fl[0] == path && strings.HasPrefix(sc.Text(), " ") {
			want = fl[1]
		}
	}
	if want == "" || sc.Err() != nil {
		return false
	}
	b, err := os.ReadFile(e.path(path))
	if err != nil {
		return false
	}
	// nosemgrep: go.lang.security.audit.crypto.use_of_weak_crypto.use-of-md5 -- permanent: dpkg conffile format
	sum := md5.Sum(b) // #nosec G401 -- permanent: dpkg conffile format; only tells "changed" from "as shipped"
	return hex.EncodeToString(sum[:]) == want
}

// distroSiteOff decides about the OS's own default site: true when it is enabled
// and may be turned off. A changed file, or a copy instead of a link, stays.
func (e *AppEnv) distroSiteOff(enable, avail string) (off bool, warn string) {
	p := e.path(enable)
	fi, err := os.Lstat(p)
	if err != nil {
		return false, "" // not enabled
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		if l, err := os.Readlink(p); err == nil && (l == avail || filepath.Join(filepath.Dir(enable), l) == avail) && e.dpkgUnchanged(avail) {
			return true, ""
		}
	}
	return false, enable + " answers names no app uses. It was changed by hand, so it was left as it is."
}

// apacheCached says whether Apache alone also listens on 127.0.0.1 for Varnish.
func (e *AppEnv) apacheCached(stack string) bool {
	if stack != stackApache {
		return false
	}
	b, err := os.ReadFile(e.path(apachePortsFile))
	return err == nil && strings.Contains(string(b), "Listen "+apacheBackend+"\n")
}

// nginxSiteContents are the Nginx app configs about to be written, by their
// sites-enabled path (the name nginx -T shows), for the plan.
func (e *AppEnv) nginxSiteContents(stack string, apps ...appRecord) map[string]string {
	out := map[string]string{}
	if !stackUsesNginx(stack) {
		return out
	}
	for _, a := range apps {
		for _, f := range e.siteFiles(stack, a, false) {
			if strings.HasPrefix(f.enable, nginxEnable+"/") {
				out[f.enable] = f.content
			}
		}
	}
	return out
}

// planDefaultSite works out the default site for a stack. It runs nothing.
// apps are the app configs about to be written (they may add a port).
func (e *AppEnv) planDefaultSite(stack string, nf nginxFacts, apps map[string]string, cached bool) defaultSite {
	var d defaultSite
	if stackUsesNginx(stack) && nf.ok {
		e.planNginxDefault(nf, apps, &d)
	}
	if stackUsesApache(stack) {
		d.files = append(d.files, webFile{filepath.Join(apacheAvail, apacheDefaultSite), filepath.Join(apacheEnable, apacheDefaultSite), apacheDefault(stack, cached)})
		d.cert = d.cert || stack == stackApache
		distro := filepath.Join(apacheEnable, apacheDistroSite)
		if off, warn := e.distroSiteOff(distro, filepath.Join(apacheAvail, apacheDistroSite)); off {
			d.unlink = append(d.unlink, distro)
		} else if warn != "" {
			d.warnings = append(d.warnings, warn)
		}
	}
	return d
}

func (e *AppEnv) planNginxDefault(nf nginxFacts, apps map[string]string, d *defaultSite) {
	avail, enable := filepath.Join(nginxAvail, nginxDefaultSite), filepath.Join(nginxEnable, nginxDefaultSite)
	conf := parseNginxDump(nf.dump, map[string]bool{avail: true, enable: true}, apps)
	for _, port := range []string{"80", "443"} {
		if len(conf.held[port]) > 0 {
			d.warnings = append(d.warnings, "Port "+port+": "+clip(strings.Join(conf.held[port], ", "), 120)+" answers names no app uses. It was set up outside ServerNest, so it was left as it is.")
			continue
		}
		for _, fam := range []string{"4", "6"} {
			if conf.have[fam+":"+port] {
				d.listens = append(d.listens, fam+":"+port)
			}
		}
	}
	if len(d.listens) == 0 {
		d.drop = append(d.drop, enable, avail)
		return
	}
	reject := nginxRejectHandshake(nf.version)
	d.cert = d.cert || (!reject && (slices.Contains(d.listens, "4:443") || slices.Contains(d.listens, "6:443")))
	d.files = append(d.files, webFile{avail, enable, nginxDefault(d.listens, reject)})
}

// defaultSitePaths are all files a default site change can touch, so it can be put back.
func defaultSitePaths() []string {
	return append(nginxDefaultPaths(),
		filepath.Join(apacheAvail, apacheDefaultSite), filepath.Join(apacheEnable, apacheDefaultSite), filepath.Join(apacheEnable, apacheDistroSite))
}

// nginxDefaultPaths are our Nginx default site's files.
func nginxDefaultPaths() []string {
	return []string{filepath.Join(nginxAvail, nginxDefaultSite), filepath.Join(nginxEnable, nginxDefaultSite)}
}

func (e *AppEnv) snapDefaultSite() ([]fileSnap, error) {
	return e.snapPaths(defaultSitePaths())
}

func (e *AppEnv) snapPaths(paths []string) ([]fileSnap, error) {
	var snaps []fileSnap
	for _, p := range paths {
		s, err := snapFile(e.path(p))
		if err != nil {
			return nil, err
		}
		snaps = append(snaps, s)
	}
	return snaps, nil
}

// applyDefaultSite writes the plan. changed is false when everything already was so.
func (e *AppEnv) applyDefaultSite(d defaultSite) (changed bool, err error) {
	if d.cert {
		made, err := e.ensureDefaultCert()
		if err != nil {
			return false, err
		}
		changed = made
	}
	for _, f := range d.files {
		if b, err := os.ReadFile(e.path(f.avail)); err != nil || string(b) != f.content {
			if err := writeAtomic(e.path(f.avail), f.content, 0o644); err != nil {
				return changed, err
			}
			changed = true
		}
		if l, err := os.Readlink(e.path(f.enable)); err != nil || l != f.avail {
			if err := e.linkSite(f.enable, f.avail); err != nil {
				return changed, err
			}
			changed = true
		}
	}
	for _, p := range append(append([]string{}, d.unlink...), d.drop...) {
		err := os.Remove(e.path(p))
		if err == nil {
			changed = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return changed, err
		}
	}
	return changed, nil
}

// defaultCertOK is true when the certificate and key on disk belong together
// and the certificate is good for at least another 30 days.
func (e *AppEnv) defaultCertOK() bool {
	pair, err := tls.LoadX509KeyPair(e.path(defaultTLSCert), e.path(defaultTLSKey))
	if err != nil || pair.Leaf == nil {
		return false
	}
	return time.Now().Before(pair.Leaf.NotAfter.Add(-30 * 24 * time.Hour))
}

// ensureDefaultCert makes the self-signed certificate for names no app has, once.
// It carries no real name and is never trusted by anyone; it only lets the
// server finish a handshake without showing an app's certificate.
func (e *AppEnv) ensureDefaultCert() (bool, error) {
	if e.defaultCertOK() {
		return false, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return false, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return false, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: defaultTLSName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return false, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return false, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return false, fmt.Errorf("the default certificate does not match its key: %w", err)
	}
	if err := os.MkdirAll(e.path(defaultTLSDir), 0o700); err != nil {
		return false, err
	}
	if err := os.Chmod(e.path(defaultTLSDir), 0o700); err != nil {
		return false, err
	}
	// Both under new names first, then renamed: a half-written pair never has the real names,
	// and a pair cut between the two renames fails defaultCertOK and is made again.
	newCert, newKey := e.path(defaultTLSCert)+".new", e.path(defaultTLSKey)+".new"
	if err := writeAtomic(newKey, string(keyPEM), 0o600); err != nil {
		return false, err
	}
	if err := writeAtomic(newCert, string(certPEM), 0o644); err != nil {
		_ = os.Remove(newKey)
		return false, err
	}
	if err := os.Rename(newKey, e.path(defaultTLSKey)); err != nil {
		_ = os.Remove(newKey)
		_ = os.Remove(newCert)
		return false, err
	}
	if err := os.Rename(newCert, e.path(defaultTLSCert)); err != nil {
		_ = os.Remove(newCert)
		return false, err
	}
	return true, nil
}

// nginxListening checks that Nginx really listens on every socket the default
// site uses ("4:80", "6:443"). It reads /proc first, because minimal systems
// (Rocky 9/10 images) have no ss; ss is the fallback when /proc can't tell.
func (e *AppEnv) nginxListening(ctx context.Context, want []string) error {
	var err error
	// systemctl reload returns once the signal is sent, so give the master a moment.
	for i := 0; i < listenTries; i++ {
		if err = e.nginxListeningOnce(ctx, want); err == nil {
			return nil
		}
		if i+1 < listenTries {
			time.Sleep(listenSettle)
		}
	}
	return err
}

// listenTries and listenSettle bound the wait for a reloaded Nginx (about 3 s).
var (
	listenTries  = 6
	listenSettle = 500 * time.Millisecond
)

func (e *AppEnv) nginxListeningOnce(ctx context.Context, want []string) error {
	if len(want) == 0 {
		return nil
	}
	have, perr := e.nginxSocketsProc()
	if perr != nil {
		out, err := e.runLarge(ctx, "ss", "-H", "-ltnp")
		if err != nil {
			return fmt.Errorf("could not check Nginx's ports: %v; ss: %s", perr, lastLine(out, err))
		}
		have = nginxSocketsSS(out)
	}
	for _, w := range want {
		if !have[w] {
			return fmt.Errorf("Nginx is not listening on %s after the reload", w)
		}
	}
	return nil
}

// nginxSocketsSS reads `ss -H -ltnp`: the sockets a process named nginx listens on.
func nginxSocketsSS(out string) map[string]bool {
	have := map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || !strings.Contains(l, "\"nginx\"") {
			continue
		}
		i := strings.LastIndex(f[3], ":")
		if i < 0 {
			continue
		}
		fam := "4"
		if strings.HasPrefix(f[3], "[") {
			fam = "6"
		}
		have[fam+":"+f[3][i+1:]] = true
	}
	return have
}

// nginxPidFiles are where Debian, Ubuntu and Red Hat-family packages keep the
// Nginx master's pid.
var nginxPidFiles = []string{"/run/nginx.pid", "/var/run/nginx.pid"}

// nginxSocketsProc finds the sockets the Nginx master holds open (its fds point
// at socket:[inode]) among the listening TCP sockets in /proc/net/tcp{,6}.
func (e *AppEnv) nginxSocketsProc() (map[string]bool, error) {
	pid := ""
	for _, f := range nginxPidFiles {
		if b, err := os.ReadFile(e.path(f)); err == nil {
			pid = strings.TrimSpace(string(b))
			break
		}
	}
	if !allDigits(pid, 10) {
		return nil, errors.New("no Nginx pid file")
	}
	fdDir := e.path(filepath.Join("/proc", pid, "fd"))
	fds, err := os.ReadDir(fdDir)
	if err != nil {
		return nil, fmt.Errorf("could not read Nginx's open files: %w", err)
	}
	inodes := map[string]bool{}
	for _, fd := range fds {
		l, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
		if err == nil && strings.HasPrefix(l, "socket:[") && strings.HasSuffix(l, "]") {
			inodes[l[len("socket:["):len(l)-1]] = true
		}
	}
	have := map[string]bool{}
	read := 0
	for fam, file := range map[string]string{"4": "/proc/net/tcp", "6": "/proc/net/tcp6"} {
		b, err := os.ReadFile(e.path(file))
		if err != nil {
			continue // no IPv6 on this kernel
		}
		read++
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			// sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode
			if len(f) < 10 || f[3] != "0A" || !inodes[f[9]] { // 0A: LISTEN
				continue
			}
			i := strings.LastIndex(f[1], ":")
			if i < 0 {
				continue
			}
			port, err := strconv.ParseUint(f[1][i+1:], 16, 16)
			if err != nil {
				continue
			}
			have[fam+":"+strconv.FormatUint(port, 10)] = true
		}
	}
	if read == 0 {
		return nil, errors.New("no /proc/net/tcp")
	}
	return have, nil
}

// allDigits reports whether s is 1 to max decimal digits.
func allDigits(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// DefaultSiteWarnings says which of the server's own sites still answer names no
// app uses, for the server page (#280). It only reads.
func (e *AppEnv) DefaultSiteWarnings(ctx context.Context, stack string) []string {
	if len(e.allApps()) == 0 {
		return []string{}
	}
	d := e.planDefaultSite(stack, e.readNginxFacts(ctx, stack), nil, e.apacheCached(stack))
	w := d.warnings
	// A default site an app change had to leave out stays on the list until it is
	// back, so the notice doesn't go away while the gap is still there (servernest.io#292).
	if !e.defaultSiteInPlace(d) {
		w = append(w, defaultMissingWarning)
	}
	return nonNil(w)
}

const defaultMissingWarning = "The default site for unknown names is not in place. ServerNest tries again at the next app change."

// defaultSiteInPlace is true when every file of the plan is on disk as planned and enabled.
func (e *AppEnv) defaultSiteInPlace(d defaultSite) bool {
	for _, f := range d.files {
		if b, err := os.ReadFile(e.path(f.avail)); err != nil || string(b) != f.content {
			return false
		}
		if l, err := os.Readlink(e.path(f.enable)); err != nil || l != f.avail {
			return false
		}
	}
	return true
}

// siteNotes collects the default-site warnings of one operation, so the helper
// logs them and the result carries them to the server page (servernest.io#292).
type siteNotes struct {
	mu   sync.Mutex
	set  bool // the default site was planned: an empty list then means "nothing to say"
	list []string
}

type siteNotesKey struct{}

// siteNotesMax caps the list; the server page shows ten.
const siteNotesMax = 20

// withSiteNotes gives an operation's context a list for default-site warnings.
func withSiteNotes(ctx context.Context) (context.Context, *siteNotes) {
	n := &siteNotes{}
	return context.WithValue(ctx, siteNotesKey{}, n), n
}

// siteNotesFrom is the operation's list, or nil outside an operation (helper start, tests).
func siteNotesFrom(ctx context.Context) *siteNotes {
	n, _ := ctx.Value(siteNotesKey{}).(*siteNotes)
	return n
}

// add records warnings, once each. With none it still marks the list as set.
func (n *siteNotes) add(msgs ...string) {
	if n == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.set = true
	for _, m := range msgs {
		if m != "" && !slices.Contains(n.list, m) && len(n.list) < siteNotesMax {
			n.list = append(n.list, m)
		}
	}
}

// result is the list, and whether the operation planned the default site at all.
func (n *siteNotes) result() ([]string, bool) {
	if n == nil {
		return nil, false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string{}, n.list...), n.set
}

// withDefaultSite adds the warnings to an operation's result under "default_site",
// the key web.stack.status uses, so the server page's notice is updated by every
// operation that touched the default site. A result that isn't a map, or already
// has the key, stays as it is.
func withDefaultSite(out any, list []string) any {
	m, ok := out.(map[string]any)
	if !ok || m == nil {
		return out
	}
	if _, taken := m["default_site"]; !taken {
		m["default_site"] = nonNil(list)
	}
	return out
}

// RepairDefaultSite puts the default site in place on a server that already has
// ServerNest apps, for example after an agent update, and after an app is deleted.
// When no app is left, our Nginx default site goes, so Nginx keeps no port open
// for it alone (servernest.io#292); Apache's opens no port of its own and stays.
// A server that never had ServerNest apps is left alone. On a failed config test,
// reload or port check everything is put back. It returns warnings about sites
// ServerNest left alone.
func (e *AppEnv) RepairDefaultSite(ctx context.Context) ([]string, error) {
	var d defaultSite
	noApps := len(e.allApps()) == 0
	if noApps {
		ours := nginxDefaultPaths()
		found := false
		for _, p := range ours {
			if _, err := os.Lstat(e.path(p)); err == nil {
				found = true
			}
		}
		if !found {
			siteNotesFrom(ctx).add()
			return nil, nil
		}
		d.drop = ours
	}
	stack, err := e.webStack()
	if err != nil {
		return nil, err
	}
	snaps, err := e.snapDefaultSite()
	if err != nil {
		return nil, err
	}
	if !noApps {
		d = e.planDefaultSite(stack, e.readNginxFacts(ctx, stack), nil, e.apacheCached(stack))
	}
	siteNotesFrom(ctx).add(d.warnings...)
	putBack := func() {
		for _, s := range snaps {
			_ = s.restore()
		}
	}
	changed, err := e.applyDefaultSite(d)
	if err != nil {
		putBack()
		return d.warnings, err
	}
	if !changed {
		return d.warnings, nil
	}
	if err := e.configTest(ctx, stack, "the default site"); err != nil {
		putBack()
		return d.warnings, err
	}
	if err := e.webReload(ctx, stack, "reload"); err != nil {
		putBack()
		_ = e.webReload(ctx, stack, "reload")
		return d.warnings, err
	}
	if stackUsesNginx(stack) {
		if err := e.nginxListening(ctx, d.listens); err != nil {
			putBack()
			_ = e.webReload(ctx, stack, "reload")
			return d.warnings, err
		}
	}
	return d.warnings, nil
}
