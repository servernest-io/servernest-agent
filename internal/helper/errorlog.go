// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

// PHP errors per app, read once a minute from the app's own PHP error log
// (/srv/apps/<app>/logs/php-error.log) together with the usage numbers.
//
// Raw log lines never leave the server. Each error becomes an "error type":
// the message with numbers, quoted values, ids and the app's own folder taken
// out, so the same mistake on another line or with another value counts as the
// same type. With it goes a count and at most one short sample, and both have
// anything that looks like a secret or an email address hidden first.
//
// The log is in a folder the app can write to, so it is opened the same careful
// way as for the logs page (no links, same owner), and everything read from it
// is treated as untrusted text.

const (
	phpLogReadMax    = 1 << 20 // per app and minute; beyond that, skip ahead to the newest part
	phpLineMax       = 4 << 10 // only the start of a very long line is looked at
	errPatternMax    = 200     // characters
	errSampleMax     = 200
	errTypesTracked  = 200 // different types per app and minute; more are only counted
	errTypesPerApp   = 10  // sent per app and minute, the most frequent first
	errTypesPerBatch = 40  // sent per minute for all apps together (the whole message is at most 64 KB)
)

// ErrorType is one kind of PHP error seen in the last period.
type ErrorType struct {
	ID      string `json:"id"`   // first 16 hex digits of SHA-256 over kind and pattern
	Kind    string `json:"kind"` // fatal, parse or warning
	Pattern string `json:"pattern"`
	Count   int    `json:"count"`
	Sample  string `json:"sample,omitempty"` // one example, cleaned
}

// "[15-Nov-2026 10:00:00 UTC] PHP Fatal error:  Uncaught Error: ..." (the date is left out when PHP logs to stderr).
var phpErrRe = regexp.MustCompile(`^(?:\[[^\]\n]{1,64}\] )?PHP (Fatal error|Parse error|Warning|Recoverable fatal error|Catchable fatal error|Compile error|Core error|Compile warning|Core warning):\s+(.+)$`)

// parsePHPError returns the kind and the message of a PHP error line; ok is false for any other line
// (notices, deprecations, stack trace lines, the app's own messages).
func parsePHPError(line string) (kind, msg string, ok bool) {
	m := phpErrRe.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
	if m == nil {
		return "", "", false
	}
	switch m[1] {
	case "Parse error":
		kind = "parse"
	case "Warning", "Compile warning", "Core warning":
		kind = "warning"
	default:
		kind = "fatal"
	}
	msg = m[2]
	// An uncaught exception may carry its stack trace on the same line.
	if i := strings.Index(msg, " Stack trace:"); i >= 0 {
		msg = msg[:i]
	}
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return "", "", false
	}
	return kind, msg, true
}

var (
	// Web addresses with a user name and password: https://user:pass@host
	urlLoginRe = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]{1,15}://)[^/\s:@'"]+:[^/\s@'"]*@`)
	// password=..., "api_key": "...", 'token' => '...', Authorization: Bearer ...
	keyValueRe = regexp.MustCompile(`(?i)([\w.-]*(?:pass|pwd|token|secret|api_?key|apikey|auth|session|signature|cookie|credential|private_?key|otp)[\w.-]*["'\]]{0,3}\s*(?:=>|=|:)\s*)(?:"[^"]*"?|'[^']*'?|(?:bearer|basic)\s+\S+|[^\s&;,)"']+)`)
	bearerRe   = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	jwtRe      = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*`)
	// Keys with a well-known shape: Stripe, GitHub, Slack, AWS, Google.
	knownKeyRe = regexp.MustCompile(`\b(?:(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,})`)
	emailRe    = regexp.MustCompile(`[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+`)
	// Long runs of letters and digits mixed, as random keys and session ids look.
	longTokenRe = regexp.MustCompile(`[A-Za-z0-9_+/=-]{24,}`)
)

// scrubSecrets hides what looks like a password, key, token or email address, and removes control characters.
func scrubSecrets(s string) string {
	s = cleanText(s)
	s = urlLoginRe.ReplaceAllString(s, "${1}[hidden]@")
	s = jwtRe.ReplaceAllString(s, "[hidden]")
	s = knownKeyRe.ReplaceAllString(s, "[hidden]")
	s = bearerRe.ReplaceAllString(s, "${1} [hidden]")
	s = keyValueRe.ReplaceAllString(s, "${1}[hidden]")
	s = logSecretRe.ReplaceAllString(s, "${1}[hidden]")
	s = emailRe.ReplaceAllString(s, "[email]")
	s = longTokenRe.ReplaceAllStringFunc(s, func(t string) string {
		if looksRandom(t) {
			return "[hidden]"
		}
		return t
	})
	return s
}

// looksRandom is true for a mix of upper case, lower case and digits, unlike words and paths.
func looksRandom(t string) bool {
	var up, low, dig bool
	for _, r := range t {
		switch {
		case r >= 'A' && r <= 'Z':
			up = true
		case r >= 'a' && r <= 'z':
			low = true
		case r >= '0' && r <= '9':
			dig = true
		}
	}
	return dig && (up || low) && !strings.ContainsAny(t, "/")
}

// cleanText makes untrusted text valid UTF-8 on one line, without control characters.
func cleanText(s string) string {
	s = strings.ToValidUTF8(s, "?")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
}

var (
	dquoteRe = regexp.MustCompile(`"[^"]*"`)
	squoteRe = regexp.MustCompile(`'[^']*'`)
	urlRe    = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]{1,15}://\S+`)
	uuidRe   = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	hexRe    = regexp.MustCompile(`(?i)\b(?:0x)?[0-9a-f]*[0-9][0-9a-f]*[a-f][0-9a-f]*\b|\b(?:0x)?[0-9a-f]*[a-f][0-9a-f]*[0-9][0-9a-f]*\b`)
	numRe    = regexp.MustCompile(`\d+(?:\.\d+)*`)
	spaceRe  = regexp.MustCompile(`\s+`)
)

// errorPattern turns an error message into its type: the same mistake with other values,
// line numbers or ids gives the same pattern. appDir ("/srv/apps/shop") is taken out of paths.
func errorPattern(msg, appDir string) string {
	s := shortenAppDir(scrubSecrets(msg), appDir)
	s = urlRe.ReplaceAllString(s, "<url>")
	s = dquoteRe.ReplaceAllString(s, `"…"`)
	s = squoteRe.ReplaceAllString(s, `'…'`)
	s = uuidRe.ReplaceAllString(s, "<id>")
	s = hexRe.ReplaceAllStringFunc(s, func(h string) string {
		if len(h) >= 6 { // short ones are often words: "face", "bad", "dead"
			return "<id>"
		}
		return h
	})
	s = numRe.ReplaceAllString(s, "N")
	s = strings.TrimSpace(spaceRe.ReplaceAllString(s, " "))
	return truncRunes(s, errPatternMax)
}

// errorSample is one cleaned example of the error: secrets hidden, app folder shortened, short.
func errorSample(msg, appDir string) string {
	s := shortenAppDir(scrubSecrets(msg), appDir)
	return truncRunes(strings.TrimSpace(spaceRe.ReplaceAllString(s, " ")), errSampleMax)
}

func shortenAppDir(s, appDir string) string {
	if appDir == "" {
		return s
	}
	return strings.ReplaceAll(s, strings.TrimSuffix(appDir, "/")+"/", "")
}

func errorTypeID(kind, pattern string) string {
	h := sha256.Sum256([]byte(kind + "\x00" + pattern))
	return hex.EncodeToString(h[:8])
}

func truncRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

// errorCounter groups error lines of one app into types.
type errorCounter struct {
	appDir string
	errors int // fatal and parse errors
	warns  int
	types  map[string]*ErrorType
}

func (c *errorCounter) add(line string) {
	kind, msg, ok := parsePHPError(line)
	if !ok {
		return
	}
	if kind == "warning" {
		c.warns++
	} else {
		c.errors++
	}
	pattern := errorPattern(msg, c.appDir)
	id := errorTypeID(kind, pattern)
	if t, ok := c.types[id]; ok {
		t.Count++
		return
	}
	if c.types == nil {
		c.types = map[string]*ErrorType{}
	}
	if len(c.types) >= errTypesTracked {
		return
	}
	c.types[id] = &ErrorType{ID: id, Kind: kind, Pattern: pattern, Count: 1, Sample: errorSample(msg, c.appDir)}
}

// top returns at most n types, the most frequent first.
func (c *errorCounter) top(n int) []ErrorType {
	out := make([]ErrorType, 0, len(c.types))
	for _, t := range c.types {
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// phpErrors reads the new part of an app's PHP error log. The first call only notes where the log ends.
func (s *Stats) phpErrors(name string) *errorCounter {
	c := &errorCounter{appDir: appsDir + "/" + name}
	key := "php:" + name
	p := s.pos[key]
	if p == nil {
		p = &logPos{}
		s.pos[key] = p
	}
	f, err := s.Env.openPHPLog(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			*p = logPos{seen: true} // a log made later is read from its start
		}
		return c
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return c
	}
	readNew(f, fi, p, phpLogReadMax, func(line []byte) { c.add(string(line)) })
	return c
}

// readNew calls fn for each complete line added to f since the position p, and moves p on.
// A new file (another inode) or a shorter one (truncated) is read from its start; when more
// than max bytes are new, only the newest part is read, from the first full line in it.
func readNew(f *os.File, fi os.FileInfo, p *logPos, max int64, fn func([]byte)) {
	var ino uint64
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		ino = st.Ino
	}
	size := fi.Size()
	if !p.seen {
		*p = logPos{ino: ino, off: size, seen: true}
		return
	}
	if ino != p.ino || size < p.off {
		p.ino, p.off = ino, 0
	}
	skipFirst := false
	if size-p.off > max {
		p.off, skipFirst = size-max, true
	}
	if _, err := f.Seek(p.off, io.SeekStart); err != nil {
		return
	}
	r := bufio.NewReaderSize(io.LimitReader(f, size-p.off), 64<<10)
	var read int64
	for {
		line, err := r.ReadSlice('\n')
		n := int64(len(line))
		if errors.Is(err, bufio.ErrBufferFull) { // a very long line: keep its start, skip the rest
			line = append([]byte(nil), line[:min(len(line), phpLineMax)]...)
			for errors.Is(err, bufio.ErrBufferFull) {
				var more []byte
				more, err = r.ReadSlice('\n')
				n += int64(len(more))
			}
		}
		if err != nil { // a half-written last line is read next time
			break
		}
		read += n
		if skipFirst { // probably cut in half by skipping ahead
			skipFirst = false
			continue
		}
		fn(line[:min(len(line), phpLineMax)])
	}
	p.off += read
}
