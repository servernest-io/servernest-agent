// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Hand changes to an app's PHP (servernest.io#337). Someone may switch a site to
// another PHP version on the server itself: a hand-made pool for the new version,
// and the site's web config pointed at its socket. ServerNest's next rewrite of
// that config (PHP settings, maintenance, domains, own rules...) would point the
// site back at ServerNest's pool and silently undo the change. So the helper
// compares each PHP app's live setup with its record once a minute and reports a
// difference; the dashboard then asks the owner to keep it or put ServerNest's
// setting back, and holds back config rewrites until they choose.
//
// What is compared, read only:
//   - the PHP-FPM sockets in ServerNest's own site files for the app;
//   - ServerNest's pool file servernest-<app>.conf for the recorded version: there,
//     and with the values ServerNest writes;
//   - for a socket that isn't ServerNest's: which installed PHP version has a pool
//     listening on it ("which version answers").
//
// The site's own rules (/etc/servernest/custom/<app>) are not compared:
// ServerNest never rewrites them, so nothing there can be undone silently.

// Reasons for a hand change. The API accepts only these.
const (
	driftSiteSocket  = "site_socket"  // the site config sends PHP to a socket that isn't ServerNest's
	driftPoolMissing = "pool_missing" // ServerNest's pool file for the recorded version is gone
	driftPoolEdited  = "pool_edited"  // ServerNest's pool file has other values than ServerNest wrote
)

// PHPDrift is how a PHP app's live setup compares with ServerNest's record.
type PHPDrift struct {
	State   string   `json:"state"`             // "same" or "changed"
	Version string   `json:"version,omitempty"` // the PHP version the site really uses, when known
	Reasons []string `json:"reasons,omitempty"` // driftSiteSocket, driftPoolMissing, driftPoolEdited
}

// key identifies one finding, so the same finding twice in a row can be told apart from a new one.
func (d PHPDrift) key() string {
	return d.State + "|" + d.Version + "|" + strings.Join(d.Reasons, ",")
}

const (
	driftFileMax  = 1 << 20 // per config file read
	driftPoolsMax = 200     // pool files looked at per PHP version
)

var (
	// Socket paths: absolute, plain characters only. Anything else is not read as a socket.
	nginxSockRe  = regexp.MustCompile(`^\s*fastcgi_pass\s+unix:(/[A-Za-z0-9._@/-]{1,200})\s*;`)
	apacheSockRe = regexp.MustCompile(`proxy:unix:(/[A-Za-z0-9._@/-]{1,200})\|`)
	listenRe     = regexp.MustCompile(`^\s*listen\s*=\s*(\S+)\s*$`)
	// A version in a socket name, such as shop.php8.3-fpm.sock or php8.3-fpm.sock.
	sockVerRe = regexp.MustCompile(`php-?([0-9]\.[0-9]{1,2})[^0-9]`)
)

// phpDrift compares one PHP app's live setup with its record. Apps that don't use
// PHP, or whose record has no valid version, get an empty result (nothing is sent).
func (e *AppEnv) phpDrift(stack string, a appRecord) *PHPDrift {
	if a.Runtime != "php" || !phpVerRe.MatchString(a.PHPVersion) {
		return nil
	}
	want := socketPath(a.Name, a.PHPVersion)
	var reasons []string
	live := a.PHPVersion
	for _, s := range e.siteSockets(stack, a) {
		if s != want {
			reasons = append(reasons, driftSiteSocket)
			live = e.socketVersion(s)
			break
		}
	}
	switch b, err := readBounded(e.path(poolFile(a.PHPVersion, a.Name))); {
	case errors.Is(err, fs.ErrNotExist):
		reasons = append(reasons, driftPoolMissing)
	case err != nil:
		// Unreadable is not proof of a hand change; say nothing rather than raise a false alarm.
	case poolEdited(b, poolConfig(a)):
		reasons = append(reasons, driftPoolEdited)
	}
	if len(reasons) == 0 {
		return &PHPDrift{State: "same"}
	}
	return &PHPDrift{State: "changed", Version: live, Reasons: reasons}
}

// siteSockets lists the PHP-FPM sockets in ServerNest's site files for the app, in file order.
func (e *AppEnv) siteSockets(stack string, a appRecord) []string {
	var files []string
	if stackUsesNginx(stack) {
		files = append(files, filepath.Join(nginxAvail, siteFile(a.Name)))
	}
	if stackUsesApache(stack) {
		for _, n := range apacheSiteNames(a.Name) {
			files = append(files, filepath.Join(apacheAvail, n))
		}
	}
	var out []string
	for _, f := range files {
		b, err := readBounded(e.path(f))
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "#") {
				continue
			}
			if m := nginxSockRe.FindStringSubmatch(l); m != nil {
				out = append(out, m[1])
			} else if m := apacheSockRe.FindStringSubmatch(l); m != nil {
				out = append(out, m[1])
			}
		}
	}
	return out
}

// socketVersion finds the installed PHP version with a pool listening on sock.
// Without one, a version in the socket's name counts if that version is
// installed. Empty when unknown: the site may point at a socket nothing serves.
func (e *AppEnv) socketVersion(sock string) string {
	installed := e.installedPHP()
	for _, v := range installed {
		dir := filepath.Dir(poolFile(v, "x"))
		files, _ := filepath.Glob(e.path(filepath.Join(dir, "*.conf")))
		if len(files) > driftPoolsMax {
			files = files[:driftPoolsMax]
		}
		for _, f := range files {
			if fi, err := os.Lstat(f); err != nil || !fi.Mode().IsRegular() {
				continue
			}
			b, err := readBounded(f)
			if err != nil {
				continue
			}
			for _, l := range strings.Split(string(b), "\n") {
				if m := listenRe.FindStringSubmatch(l); m != nil && m[1] == sock {
					return v
				}
			}
		}
	}
	if m := sockVerRe.FindStringSubmatch(filepath.Base(sock) + "/"); m != nil && slices.Contains(installed, m[1]) {
		return m[1]
	}
	return ""
}

// poolEdited reports whether a pool file has values ServerNest didn't write: a
// setting with another value, or a setting ServerNest doesn't write at all.
// Settings ServerNest writes but the file lacks are not counted, so a newer
// agent that adds a setting doesn't see every older pool as edited.
func poolEdited(have []byte, want string) bool {
	w := poolValues([]byte(want))
	for k, v := range poolValues(have) {
		if wv, ok := w[k]; !ok || wv != v {
			return true
		}
	}
	return false
}

// poolValues reads a pool file's section and key = value lines; comments and blank lines are skipped.
func poolValues(b []byte) map[string]string {
	m := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	sc.Buffer(make([]byte, 0, 64<<10), driftFileMax)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || l[0] == ';' || l[0] == '#' {
			continue
		}
		if strings.HasPrefix(l, "[") {
			m["[section]"] = l
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			m[l] = ""
			continue
		}
		m[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return m
}

// readBounded reads at most driftFileMax bytes of a regular file; symlinks are not followed.
func readBounded(p string) ([]byte, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, driftFileMax))
}
