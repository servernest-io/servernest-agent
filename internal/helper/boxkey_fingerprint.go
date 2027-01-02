// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
)

// ErrNoBoxKey means the helper has not made its sealing key yet (it does so the first time a
// feature needs it, for example when backups are set up).
var ErrNoBoxKey = errors.New("this server has no sealing key yet")

// BoxKeyFingerprint returns the short label of the helper's sealing key: the first 16 hex digits
// of SHA-256 over the 32-byte public key. The dashboard shows the same label for the key it
// pinned (servernest.io#275), so an owner can compare the two out of band. It only reads the
// key file (never makes one) and refuses anything but a regular file of the right size.
func (e *AppEnv) BoxKeyFingerprint() (string, error) {
	// One handle for the checks and the read: no symlinks, no blocking on a FIFO, and the file
	// that was checked is the file that is read.
	f, err := os.OpenFile(e.backupFile("box.key"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- fixed name in the helper's state dir
	if errors.Is(err, fs.ErrNotExist) {
		return "", ErrNoBoxKey
	}
	if err != nil {
		return "", fmt.Errorf("could not read the sealing key: %w", err)
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("could not read the sealing key: %w", err)
	}
	if !st.Mode().IsRegular() || st.Size() != 64 {
		return "", errors.New("the sealing key file is not a plain 64-byte file")
	}
	b := make([]byte, 64)
	if _, err := io.ReadFull(f, b); err != nil {
		return "", fmt.Errorf("could not read the sealing key: %w", err)
	}
	return BoxKeyFingerprintOf(b[:32]), nil
}

// BoxKeyFingerprintOf is the label for a 32-byte public key (see BoxKeyFingerprint).
func BoxKeyFingerprintOf(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])[:16]
}
