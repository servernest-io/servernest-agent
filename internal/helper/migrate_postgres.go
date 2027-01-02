// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// Moving a PostgreSQL database. The source makes a plain dump the same way the
// nightly backup does. The destination loads it with the app's own login, as
// the app's own system user, in one transaction: it either fully works or
// changes nothing. The dump must start with PostgreSQL's \restrict guard line.

// pgClearOwn empties the database of everything the app's login owns, inside the
// same transaction as the load, so an overwrite that fails leaves the old data.
const pgClearOwn = "DROP OWNED BY CURRENT_USER;\n"

// migratePGDump writes the source's dump and checks it has the guard line.
func (e *AppEnv) migratePGDump(ctx context.Context, db, file string) error {
	if out, err := e.pgDump(ctx, db, file); err != nil {
		return fmt.Errorf("could not dump the database: %s", scrubPG(lastLine(out, err)))
	}
	if err := pgDumpSafe(file); err != nil {
		return errors.New("this server's PostgreSQL is too old to make a safe copy. Install its updates first, then try again")
	}
	return nil
}

// migratePGVersionOK refuses a destination with an older PostgreSQL than the source.
// Without PostgreSQL the move installs the source's version first, like a new database does.
func (e *AppEnv) migratePGVersionOK(src string) error {
	have := e.pgVersion()
	if have == "" {
		return nil
	}
	h, _ := strconv.Atoi(have)
	s, _ := strconv.Atoi(src)
	if h < s {
		return fmt.Errorf("the destination has PostgreSQL %s, which is older than the source's PostgreSQL %s, so this database can't be moved there", have, src)
	}
	return nil
}

// migratePGLoad loads the received dump. f was opened without following links.
func (e *AppEnv) migratePGLoad(ctx context.Context, f *os.File, uid, gid int, db, user, password string, replace bool) error {
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return errors.New("the database copy did not arrive")
	}
	if err := pgDumpHeaderSafe(io.NewSectionReader(f, 0, 1<<20)); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var in io.Reader = f
	if replace {
		in = io.MultiReader(strings.NewReader(pgClearOwn), f)
	}
	if err := e.pgAsApp(ctx, uid, gid, db, user, password, in); err != nil {
		return fmt.Errorf("the database import failed, so the destination database was not changed: %v", err)
	}
	return nil
}
