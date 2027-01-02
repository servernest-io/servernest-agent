// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
)

// Global settings in an uploaded MySQL/MariaDB dump (servernest.io#265, #367).
//
// mysqldump writes statements that the app's own login may not run: SET @@GLOBAL.GTID_PURGED
// and SET @@SESSION.SQL_LOG_BIN. They would stop the import half way, so they are taken out
// before the dump reaches the client. The engine's privileges stay the real boundary (the
// login has rights on its own database only); this is the courtesy layer, and it must not
// be a way around itself.
//
// The first version matched each line with a regexp. It missed SET and GLOBAL on different
// lines, \v between them, comments, a second statement on the same line, and a DEFINER
// clause between SET and GLOBAL that the filter itself took out afterwards (the fuzz find
// in #367). So the dump is now read the way the mysql client and the server split it:
// strings, quoted names, comments, versioned comments (/*!40101 ... */, /*M!100100 ... */),
// DELIMITER and \d, and any whitespace. Each statement that starts with SET and names
// GLOBAL, PERSIST, PERSIST_ONLY or SQL_LOG_BIN (also as @@global.x, @@persist.x,
// @@session.sql_log_bin) is a global setting. Such a statement is taken out when it has
// its lines to itself; anywhere else the import is refused before anything changes.
//
// Not covered, the engine's privileges refuse these: SQL built at run time (PREPARE,
// EXECUTE), routine, trigger and event bodies, and dumps that change how text is read
// (sql_mode NO_BACKSLASH_ESCAPES or a client character set such as GBK). Strings are read
// with backslash escapes, as mysqldump writes them and as the server reads them by default.

// mysqlMaxDrops caps the statements the filter takes out: a real dump has a handful.
const mysqlMaxDrops = 10000

// lineRange is a run of lines, both ends included, counted from 1.
type lineRange struct{ from, to int }

// mysqlDropPlan lists the lines of global settings, in order, for mysqlImportFilter.
type mysqlDropPlan []lineRange

// mysqlLines reads a dump in chunks of at most 1 MiB and hands each chunk, with its line
// number, to fn after taking out DEFINER clauses. The plan and the filter both read
// through it, so their line numbers and the text they judge are the same.
func mysqlLines(r io.Reader, fn func(line int, chunk []byte) error) error {
	br := bufio.NewReaderSize(r, 1<<20)
	n, cont := 1, false
	for {
		chunk, err := br.ReadSlice('\n')
		complete := err == nil
		if len(chunk) > 0 {
			first := !cont
			cont = !complete && errors.Is(err, bufio.ErrBufferFull)
			if ferr := fn(n, mysqlWithoutDefiner(chunk, first, complete)); ferr != nil {
				return ferr
			}
			if complete {
				n++
			}
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// mysqlWithoutDefiner takes DEFINER clauses out of a whole line that is not table data.
// The line break stays, so lines keep their numbers.
func mysqlWithoutDefiner(chunk []byte, first, complete bool) []byte {
	if !first || !complete || migrateInsertRe.Match(chunk) || !bytes.Contains(bytes.ToUpper(chunk), []byte("DEFINER=")) {
		return chunk
	}
	out := migrateDefiner.ReplaceAll(bytes.TrimSuffix(chunk, []byte("\n")), nil)
	return append(out, '\n')
}

// mysqlImportPlan reads the whole dump (as mysqlImportFilter will see it) and returns the
// lines to take out. It refuses a global setting it can't take out cleanly.
func mysqlImportPlan(r io.Reader) (mysqlDropPlan, error) {
	l := newMySQLLexer()
	if err := mysqlLines(r, func(_ int, chunk []byte) error { return l.Write(chunk) }); err != nil {
		return nil, err
	}
	return l.Close()
}

// mysqlImportFilter copies a dump without DEFINER clauses and without the lines in drop.
// Table data passes through untouched.
func mysqlImportFilter(r io.Reader, w *io.PipeWriter, drop mysqlDropPlan) {
	err := mysqlLines(r, func(n int, chunk []byte) error {
		for len(drop) > 0 && drop[0].to < n {
			drop = drop[1:]
		}
		if len(drop) > 0 && drop[0].from <= n {
			return nil
		}
		_, werr := w.Write(chunk)
		return werr
	})
	if err != nil {
		_ = w.CloseWithError(err)
		return
	}
	_ = w.Close()
}

// ---- the lexer ----

type mysqlLexState uint8

const (
	lexCode          mysqlLexState = iota
	lexSingle                      // '...'
	lexDouble                      // "..." (a string, or a name with ANSI_QUOTES)
	lexBacktick                    // `...`
	lexBlockComment                // /* ... */ and /*+ hints */
	lexLineComment                 // # ... and -- ...
	lexVersionDigits               // the version number after /*! or /*M!
	lexDelimiter                   // the rest of a DELIMITER or \d line
)

// mysqlLookahead is how far ahead a token may look: the longest is a 16-byte delimiter.
const (
	mysqlLookahead = 16
	mysqlMaxDelim  = 16
	mysqlWordCap   = 16 // long enough for PERSIST_ONLY and SQL_LOG_BIN
)

// mysqlLexer splits a dump into statements and finds the global settings. Feed it with
// Write, then call Close.
type mysqlLexer struct {
	carry []byte
	st    mysqlLexState
	line  int
	err   error
	plan  mysqlDropPlan

	versioned bool   // inside /*! ... */, whose text the server runs
	delim     []byte // a DELIMITER other than ";" (";" always ends a statement too)
	delimBuf  []byte
	lastNL    bool

	// The current line.
	lineClean  bool // it started outside any string, comment or statement
	lineOnlyWS bool // so far only whitespace and /*! openers

	// The current statement.
	inStmt    bool
	firstTok  bool
	isSet     bool
	global    bool
	stmtLine  int
	stmtClean bool

	// The current word or quoted name.
	word     [mysqlWordCap]byte
	wlen     int
	wlong    bool
	inWord   bool
	userVar  bool // the next word is a @user_variable's name
	quoteVal bool // collect the quoted text into word

	// A global setting that ended with ";" on this line: the rest of the line must be blank.
	pending    bool
	pFrom, pTo int
}

func newMySQLLexer() *mysqlLexer {
	return &mysqlLexer{line: 1, lineClean: true, lineOnlyWS: true, firstTok: true}
}

// Write lexes p. Bytes too close to the end wait for the next call, so tokens can look ahead.
func (l *mysqlLexer) Write(p []byte) error {
	if l.err != nil {
		return l.err
	}
	data := p
	if len(l.carry) > 0 {
		data = append(l.carry, p...)
	}
	n := l.lex(data, false)
	l.carry = append(l.carry[:0:0], data[n:]...)
	return l.err
}

// Close lexes what is left and returns the plan.
func (l *mysqlLexer) Close() (mysqlDropPlan, error) {
	if l.err == nil {
		l.lex(l.carry, true)
		l.carry = nil
	}
	if l.err == nil {
		l.finish()
	}
	if l.err != nil {
		return nil, l.err
	}
	return l.plan, nil
}

func mysqlIsSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f'
}

func mysqlIsWord(b byte) bool {
	return b >= 0x80 || b == '_' || b == '$' || (b >= '0' && b <= '9') || (b|0x20 >= 'a' && b|0x20 <= 'z')
}

func (l *mysqlLexer) fail(format string, args ...any) {
	if l.err == nil {
		l.err = fmt.Errorf(format+". Nothing was changed", args...)
	}
}

// lex works through data and returns how much it used. Unless eof, it stops
// mysqlLookahead bytes before the end.
func (l *mysqlLexer) lex(data []byte, eof bool) int {
	end := len(data)
	if !eof {
		end -= mysqlLookahead
	}
	at := func(i int) byte {
		if i < len(data) {
			return data[i]
		}
		return 0
	}
	i := 0
	for i < end && l.err == nil {
		b := data[i]
		if b == '\n' && l.st != lexCode {
			// Strings and comments may hold line breaks; the line ends a # or -- comment and
			// a DELIMITER line.
			switch l.st {
			case lexLineComment:
				l.st = lexCode
			case lexDelimiter:
				l.setDelimiter()
				l.st = lexCode
			case lexVersionDigits:
				l.st = lexCode
			}
			l.newline()
			i++
			continue
		}
		switch l.st {
		case lexSingle, lexDouble:
			q := byte('\'')
			if l.st == lexDouble {
				q = '"'
			}
			switch {
			case b == '\\':
				if at(i+1) == '\n' {
					l.newline()
				}
				l.collect(at(i + 1))
				i += 2
			case b == q && at(i+1) == q:
				l.collect(q)
				i += 2
			case b == q:
				l.closeQuote()
				i++
			default:
				l.collect(b)
				i++
			}
			continue
		case lexBacktick:
			switch {
			case b == '`' && at(i+1) == '`':
				l.collect('`')
				i += 2
			case b == '`':
				l.closeQuote()
				i++
			default:
				l.collect(b)
				i++
			}
			continue
		case lexBlockComment:
			if b == '*' && at(i+1) == '/' {
				l.st = lexCode
				i += 2
			} else {
				i++
			}
			continue
		case lexLineComment:
			i++
			continue
		case lexVersionDigits:
			if b >= '0' && b <= '9' {
				i++
			} else {
				l.st = lexCode
			}
			continue
		case lexDelimiter:
			if len(l.delimBuf) <= 4*mysqlMaxDelim {
				l.delimBuf = append(l.delimBuf, b)
			}
			i++
			continue
		}

		// Code. A statement ended earlier on this line: only blanks may follow.
		if l.pending && !mysqlIsSpace(b) {
			l.fail("the dump changes a global setting on line %d and has more on the same line, which ServerNest can't take out safely", l.pFrom)
			break
		}
		if l.delim != nil && bytes.HasPrefix(data[i:], l.delim) {
			l.endWord()
			if l.st != lexCode {
				continue
			}
			l.terminate(true)
			i += len(l.delim)
			continue
		}
		if mysqlIsWord(b) {
			if !l.inWord {
				l.significant()
				l.inWord, l.wlen, l.wlong, l.quoteVal = true, 0, false, false
			}
			l.collect(b)
			i++
			continue
		}
		l.endWord()
		if l.st != lexCode { // the word was DELIMITER: the rest of the line is the new one
			continue
		}
		switch {
		case b == '\n':
			l.newline()
			i++
		case mysqlIsSpace(b):
			i++
		case b == ';':
			l.terminate(true)
			i++
		case b == '\'' || b == '"' || b == '`':
			l.significant()
			switch b {
			case '\'':
				l.st = lexSingle
			case '"':
				l.st = lexDouble
			default:
				l.st = lexBacktick
			}
			l.wlen, l.wlong, l.quoteVal = 0, false, b != '\''
			i++
		case b == '#':
			l.lineOnlyWS = false
			l.st = lexLineComment
			i++
		case b == '-' && at(i+1) == '-' && (mysqlIsSpace(at(i+2)) || (eof && i+2 >= len(data))):
			l.lineOnlyWS = false
			l.st = lexLineComment
			i += 2
		case b == '/' && at(i+1) == '*' && at(i+2) == '!':
			l.versioned, l.st = true, lexVersionDigits
			i += 3
		case b == '/' && at(i+1) == '*' && at(i+2) == 'M' && at(i+3) == '!':
			l.versioned, l.st = true, lexVersionDigits
			i += 4
		case b == '/' && at(i+1) == '*':
			l.lineOnlyWS = false
			l.st = lexBlockComment
			i += 2
		case b == '*' && at(i+1) == '/' && l.versioned:
			l.versioned, l.lineOnlyWS = false, false
			i += 2
		case b == '\\':
			// A client command. \g and \G end a statement, \d sets the delimiter; the others
			// are refused by mysqlImportScan or turned off by --binary-mode.
			l.terminate(false)
			switch at(i + 1) {
			case '\n', 0:
				i++ // the line break is handled as one
			case 'd':
				l.st, l.delimBuf = lexDelimiter, l.delimBuf[:0]
				i += 2
			default:
				i += 2
			}
		case b == '@' && at(i+1) == '@':
			l.significant()
			i += 2
		case b == '@':
			l.significant()
			l.userVar = mysqlIsWord(at(i + 1))
			i++
		default:
			l.significant()
			i++
		}
	}
	if i > len(data) {
		i = len(data)
	}
	if i > 0 {
		l.lastNL = data[i-1] == '\n'
	}
	return i
}

func (l *mysqlLexer) collect(b byte) {
	if l.wlen < mysqlWordCap {
		if b >= 'a' && b <= 'z' {
			b -= 'a' - 'A'
		}
		l.word[l.wlen] = b
		l.wlen++
	} else {
		l.wlong = true
	}
}

// significant notes a token that is not whitespace or a comment. The statement's first
// word (or quoted name) decides what it is.
func (l *mysqlLexer) significant() {
	if !l.inStmt {
		l.inStmt, l.firstTok = true, true
		l.isSet, l.global = false, false
		l.stmtLine = l.line
		// Only blanks and /*! openers before it on a line that began outside everything.
		l.stmtClean = l.lineClean && l.lineOnlyWS
	}
	l.lineOnlyWS = false
}

func (l *mysqlLexer) endWord() {
	if !l.inWord {
		return
	}
	l.inWord = false
	l.judge(false)
}

// closeQuote ends a string or quoted name. Quoted names count like words, in case
// a server reads `global` or "global" (ANSI_QUOTES) as the keyword.
func (l *mysqlLexer) closeQuote() {
	l.st = lexCode
	if l.quoteVal {
		l.judge(true)
	} else {
		l.userVar = false
	}
}

func (l *mysqlLexer) judge(quoted bool) {
	w := string(l.word[:l.wlen])
	if l.wlong {
		w = ""
	}
	if l.userVar {
		l.userVar = false
		l.firstTok = false
		return
	}
	if l.firstTok {
		// significant() already ran for this token; a statement's first word decides its kind.
		l.firstTok = false
		if quoted {
			return
		}
		l.isSet = w == "SET"
		if w == "DELIMITER" && !l.versioned {
			l.st, l.delimBuf = lexDelimiter, l.delimBuf[:0]
		}
		return
	}
	if l.isSet {
		switch w {
		case "GLOBAL", "PERSIST", "PERSIST_ONLY", "SQL_LOG_BIN":
			l.global = true
		}
	}
}

// setDelimiter reads the argument of DELIMITER or \d, the way the mysql client does.
func (l *mysqlLexer) setDelimiter() {
	l.endStmt()
	f := bytes.Fields(bytes.TrimRight(l.delimBuf, "\r"))
	if len(f) == 0 {
		return
	}
	d := f[0]
	if len(d) >= 2 && (d[0] == '\'' || d[0] == '"' || d[0] == '`') && d[len(d)-1] == d[0] {
		d = d[1 : len(d)-1]
	}
	switch {
	case len(d) == 0 || bytes.IndexByte(d, '\\') >= 0:
		return // the client refuses these
	case len(d) > mysqlMaxDelim:
		l.fail("the dump sets a DELIMITER over %d characters on line %d", mysqlMaxDelim, l.line)
	case string(d) == ";":
		l.delim = nil
	default:
		l.delim = append([]byte(nil), d...)
	}
}

// terminate ends a statement. byDelimiter is false for \g and the like, which the
// filter can't take out by whole lines.
func (l *mysqlLexer) terminate(byDelimiter bool) {
	l.lineOnlyWS = false
	if l.inStmt && l.isSet && l.global {
		if byDelimiter && l.stmtClean && !l.versioned {
			l.pending, l.pFrom, l.pTo = true, l.stmtLine, l.line
		} else {
			l.fail("the dump changes a global setting on line %d next to other statements, which ServerNest can't take out safely", l.stmtLine)
		}
	}
	l.endStmt()
}

func (l *mysqlLexer) endStmt() {
	l.inStmt, l.firstTok, l.isSet, l.global, l.userVar = false, true, false, false, false
}

func (l *mysqlLexer) newline() {
	if l.pending {
		l.drop(l.pFrom, l.pTo)
		l.pending = false
	}
	l.line++
	l.lineOnlyWS = true
	l.lineClean = l.st == lexCode && !l.inStmt && !l.versioned
}

func (l *mysqlLexer) drop(from, to int) {
	if len(l.plan) >= mysqlMaxDrops {
		l.fail("the dump has more than %d global settings", mysqlMaxDrops)
		return
	}
	l.plan = append(l.plan, lineRange{from, to})
}

// finish handles the end of the dump: the client sends a last statement without ";" too.
func (l *mysqlLexer) finish() {
	l.endWord()
	if l.st == lexDelimiter {
		l.setDelimiter()
		l.st = lexCode
	}
	if l.pending {
		l.drop(l.pFrom, l.pTo)
		l.pending = false
	}
	if l.inStmt && l.isSet && l.global {
		last := l.line
		if l.lastNL {
			last--
		}
		if l.st == lexCode && l.stmtClean && !l.versioned {
			l.drop(l.stmtLine, last)
		} else {
			l.fail("the dump changes a global setting on line %d next to other statements, which ServerNest can't take out safely", l.stmtLine)
		}
	}
}
