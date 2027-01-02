// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"servernest.io/agent/internal/ops"
)

// An app's own logs, read on request. The log is one of a fixed list; a path never comes from outside.

const (
	logMaxLines   = 500
	logMaxLineLen = 1000
	logReadBytes  = 256 << 10
	// Results travel in one 64 KB message, so keep room for the rest of it.
	logMaxResultBytes = 56000
	logOpenFlags      = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
)

// Hides values of settings that look secret, in web addresses and in error text.
var logSecretRe = regexp.MustCompile(`(?i)((?:^|[?&;\s,(])[^=&\s"'?,(]*(?:pass|pwd|token|secret|api_?key|auth|session|signature|sig|otp)[^=&\s"',(]*=)[^&\s"',)]*`)

// AppLogActions returns the log handlers.
func AppLogActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{"app.logs.read": e.logsRead}
}

func (e *AppEnv) logsRead(_ context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
		Log  string `json:"log"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	var f *os.File
	switch {
	case p.Log == "access" || p.Log == "error":
		f, err = e.openWebLog(rec.Name, p.Log)
	case p.Log == "php" && rec.Runtime == "php":
		f, err = e.openPHPLog(rec.Name)
	default:
		return nil, errors.New("unknown log")
	}
	out := map[string]any{"name": rec.Name, "log": p.Log, "found": false, "lines": []string{}, "truncated": false}
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, errors.New("this log could not be read safely")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, errors.New("this log could not be read safely")
	}
	lines, truncated, err := tailLog(f, st.Size())
	if err != nil {
		return nil, errors.New("this log could not be read safely")
	}
	out["found"], out["lines"], out["truncated"] = true, lines, truncated
	out["size"], out["modified"] = st.Size(), st.ModTime().UTC().Format(time.RFC3339)
	return out, nil
}

// openWebLog opens the app's log from whichever web server wrote to it last.
func (e *AppEnv) openWebLog(name, kind string) (*os.File, error) {
	var best *os.File
	var bestTime time.Time
	for _, dir := range []string{nginxLogDir, apacheLogDir} {
		f, err := os.OpenFile(e.path(filepath.Join(dir, "servernest-"+name+"."+kind+".log")), logOpenFlags, 0)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return closeFile(best, err)
		}
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			f.Close()
			return closeFile(best, errors.New("not a plain file"))
		}
		if best == nil || st.ModTime().After(bestTime) {
			if best != nil {
				best.Close()
			}
			best, bestTime = f, st.ModTime()
		} else {
			f.Close()
		}
	}
	if best == nil {
		return nil, fs.ErrNotExist
	}
	return best, nil
}

func closeFile(f *os.File, err error) (*os.File, error) {
	if f != nil {
		f.Close()
	}
	return nil, err
}

// openPHPLog opens a file in a folder the app itself can write to. It must not
// follow links or leave the folder, and must have the same owner as the folder,
// so the app can't use root's access to read something else.
func (e *AppEnv) openPHPLog(name string) (*os.File, error) {
	root, err := os.OpenRoot(e.path(filepath.Join(appsDir, name)))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dir, err := root.Lstat("logs")
	if err != nil {
		return nil, err
	}
	if !dir.IsDir() {
		return nil, errors.New("not a folder")
	}
	f, err := root.OpenFile("logs/php-error.log", logOpenFlags, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Uid != dir.Sys().(*syscall.Stat_t).Uid {
		f.Close()
		return nil, errors.New("not the app's own file")
	}
	return f, nil
}

// tailLog returns the newest lines that fit in one result, oldest first, with secrets hidden.
func tailLog(r io.ReaderAt, size int64) ([]string, bool, error) {
	offset := max(size-logReadBytes, 0)
	b, err := io.ReadAll(io.NewSectionReader(r, offset, size-offset))
	if err != nil {
		return nil, false, err
	}
	text := string(b)
	truncated := offset > 0
	if truncated { // the first line is probably cut in half
		if _, rest, ok := strings.Cut(text, "\n"); ok {
			text = rest
		}
	}
	raw := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if text == "" {
		raw = nil
	}
	lines := make([]string, 0, min(len(raw), logMaxLines))
	used := 0
	for i := len(raw) - 1; i >= 0; i-- {
		l := logSecretRe.ReplaceAllString(strings.ToValidUTF8(strings.TrimRight(raw[i], "\r"), "?"), "${1}[hidden]")
		if len(l) > logMaxLineLen {
			l = strings.ToValidUTF8(l[:logMaxLineLen], "")
		}
		j, _ := json.Marshal(l)
		if len(lines) == logMaxLines || used+len(j)+1 > logMaxResultBytes {
			truncated = true
			break
		}
		used += len(j) + 1
		lines = append(lines, l)
	}
	for i, j := 0, len(lines)-1; i < j; i, j = i+1, j-1 {
		lines[i], lines[j] = lines[j], lines[i]
	}
	return lines, truncated, nil
}
