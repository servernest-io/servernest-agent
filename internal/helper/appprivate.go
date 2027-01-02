// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// appPrivateDir is the folder in an app's home that holds the files ServerNest writes for the app
// (database, Redis, Memcached and external database details).
const appPrivateDir = ".servernest"

var errAppPrivateDir = errors.New("the app's private folder is not a normal folder")

// appPrivateName checks that rel is a file directly in the app's private folder (the paths
// credFile, redisCredFile, memcachedInfoFile and extDBFile build) and returns its name.
func appPrivateName(app, rel string) (string, error) {
	name := filepath.Base(rel)
	if !appNameRe.MatchString(app) || filepath.Clean(rel) != rel ||
		filepath.Dir(rel) != filepath.Join(appsDir, app, appPrivateDir) ||
		name == "." || name == ".." || strings.HasPrefix(name, ".") {
		return "", errors.New("not a file in the app's private folder")
	}
	return name, nil
}

// openAppPrivate opens the app's private folder as an os.Root, so nothing done through it can
// leave that folder (servernest.io#516).
//
// The app's home (/srv/apps/<app>) belongs to the app's user, so a hacked website can replace
// .servernest with a symlink, to /etc for example. Root used to follow it: MkdirAll accepted the
// link and the path chown/chmod handed /etc to the app's user. Here the home is opened as a Root,
// .servernest is looked at without following it and refused unless it is a real directory, and the
// folder we then open must be that same directory (no swap in between). With create, a missing
// folder is made (0700) and the folder is given to uid/gid with mode 0700 on the open descriptor.
// Without create, a missing folder returns an error that wraps os.ErrNotExist.
func (e *AppEnv) openAppPrivate(app string, create bool, uid, gid int) (*os.Root, error) {
	if !appNameRe.MatchString(app) {
		return nil, errors.New("unknown app")
	}
	home, err := os.OpenRoot(e.path(filepath.Join(appsDir, app)))
	if err != nil {
		return nil, err
	}
	defer home.Close()
	st, err := home.Lstat(appPrivateDir)
	if errors.Is(err, os.ErrNotExist) && create {
		if err := home.Mkdir(appPrivateDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		st, err = home.Lstat(appPrivateDir)
	}
	if err != nil {
		return nil, err
	}
	if !st.IsDir() { // a symlink, a file, a FIFO …
		return nil, errAppPrivateDir
	}
	dir, err := home.OpenRoot(appPrivateDir)
	if err != nil {
		return nil, errAppPrivateDir
	}
	if got, err := dir.Stat("."); err != nil || !os.SameFile(st, got) {
		_ = dir.Close()
		return nil, errAppPrivateDir
	}
	if create {
		if err := ownOpenDir(dir, uid, gid); err != nil {
			_ = dir.Close()
			return nil, err
		}
	}
	return dir, nil
}

// ownOpenDir sets owner and mode 0700 on a Root's own directory through a descriptor, never a path.
func ownOpenDir(dir *os.Root, uid, gid int) error {
	d, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Chown(uid, gid); err != nil {
		return err
	}
	return d.Chmod(0o700)
}

// writeAppPrivate writes a 0600 file that only the app's user can read into the app's private
// folder (rel as built by credFile & co). It goes through openAppPrivate: the temp file is created
// inside the folder with O_CREATE|O_EXCL|O_NOFOLLOW and a random name, mode and owner are set on the
// open file, it is synced and then renamed into place inside the folder. No path chown or chmod
// happens in the app's folder, so neither a planted symlink nor a swap after the rename can turn
// this into a chown of a root file (servernest.io#516, #520).
func (e *AppEnv) writeAppPrivate(rec appRecord, rel, content string) error {
	name, err := appPrivateName(rec.Name, rel)
	if err != nil {
		return err
	}
	uid, gid, err := e.Lookup(rec.SystemUser)
	if err != nil {
		return err
	}
	dir, err := e.openAppPrivate(rec.Name, true, uid, gid)
	if err != nil {
		return err
	}
	defer dir.Close()
	var rnd [12]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := "." + name + "." + hex.EncodeToString(rnd[:]) + ".tmp"
	f, err := dir.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	fail := func(orig error) error {
		_ = f.Close()
		_ = dir.Remove(tmp)
		return orig
	}
	if _, err := io.WriteString(f, content); err != nil {
		return fail(err)
	}
	if err := f.Chmod(0o600); err != nil {
		return fail(err)
	}
	if err := f.Chown(uid, gid); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = dir.Remove(tmp)
		return err
	}
	if err := dir.Rename(tmp, name); err != nil {
		_ = dir.Remove(tmp)
		return err
	}
	return nil
}

// removeAppPrivate deletes one file from the app's private folder (rel as built by credFile &
// co) through openAppPrivate, so a .servernest symlink can't point the delete at another folder.
// A missing folder or file is not an error; a folder that isn't a real directory is.
func (e *AppEnv) removeAppPrivate(app, rel string) error {
	name, err := appPrivateName(app, rel)
	if err != nil {
		return err
	}
	dir, err := e.openAppPrivate(app, false, -1, -1)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := dir.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("could not remove %s: %w", name, err)
	}
	return nil
}

// readRegularNoFollow reads a root-managed file without following a symlink at its path and refuses
// anything that isn't a regular file (a FIFO can't block us: O_NONBLOCK) or is larger than max, so a
// config file is never silently cut short (servernest.io#517).
func readRegularNoFollow(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- callers pass fixed config paths
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if fi.Size() > max {
		return nil, errors.New("the file is too large")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("the file is too large")
	}
	return b, nil
}
