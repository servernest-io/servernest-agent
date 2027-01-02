// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bytes"
	"crypto/sha1" // #nosec G505 -- OpenPGP v4 fingerprints are defined as SHA-1 (RFC 4880 §12.2); this only identifies keys
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// Every package-source key built into the agent, pinned by its full fingerprint (#77 review).
// A swapped or extra key in keys/ fails here. The fingerprints were checked against each
// vendor's published value when the key was added (see the comment next to each go:embed).
func TestEmbeddedKeysArePinned(t *testing.T) {
	for _, c := range []struct {
		name, fpr string
		key       []byte
	}{
		{"remi-2018-el8.asc", "6B38FEA7231F87F52B9CA9D8555097595F11735A", remiKeyEL8},
		{"remi-2021-el9.asc", "B1ABF71E14C9D74897E198A8B19527F1478F8947", remiKeyEL9},
		{"remi-2024.asc", "CF1DF0057CE85DFF5B2F2A37C2FD3B2C2A0948E4", remiKey},
		{"postgresql-rpm.asc", "D4BF08AE67A0B4C7A1DBCCD240BCA2B408B40D20", pgRpmKey},
		{"postgresql-apt.asc", "B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8", pgAptKey},
		{"mariadb.asc", "177F4010FE56CA3336300305F1656F24C74CD1D8", mariadbKey},
		{"mysql.asc", "BCA43417C3B485DD128EC6D4B7B3B788A8D3785C", mysqlKey},
		{"wazuh.asc", "0DCFCA5547B19D2A6099506096B3EE5F29111145", wazuhKey},
		{"sury-php.gpg", "15058500A0235D97F5D10063B188E2B695BD4743", suryKey},
		{"ondrej-php.gpg", "B8DC7E53946656EFBCE4C1DD71DAEAAB4AD4CAB6", ondrejKey},
	} {
		fprs, err := primaryFingerprints(c.key)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if len(fprs) != 1 || fprs[0] != c.fpr {
			t.Errorf("%s: primary keys %v, want exactly %s", c.name, fprs, c.fpr)
		}
	}
}

func TestPrimaryFingerprintsRejectsBrokenInput(t *testing.T) {
	for _, bad := range [][]byte{nil, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n!!!\n-----END PGP PUBLIC KEY BLOCK-----\n"), {0x99, 0x00}} {
		if fprs, err := primaryFingerprints(bad); err == nil && len(fprs) > 0 {
			t.Errorf("%q gave %v", bad, fprs)
		}
	}
	// Two keys in one file must show up as two.
	two := append(append([]byte{}, mustDearmor(t, remiKeyEL8)...), mustDearmor(t, remiKeyEL9)...)
	if fprs, err := primaryFingerprints(two); err != nil || len(fprs) != 2 {
		t.Errorf("two keys: %v %v", fprs, err)
	}
}

func mustDearmor(t *testing.T, b []byte) []byte {
	t.Helper()
	raw, err := dearmor(b)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// primaryFingerprints returns the v4 fingerprint of every primary public key (packet tag 6)
// in an armored or binary OpenPGP key file.
func primaryFingerprints(b []byte) ([]string, error) {
	raw, err := dearmor(b)
	if err != nil {
		return nil, err
	}
	var out []string
	for len(raw) > 0 {
		tag, body, rest, err := nextPacket(raw)
		if err != nil {
			return nil, err
		}
		if tag == 6 {
			if len(body) == 0 || body[0] != 4 {
				return nil, fmt.Errorf("primary key is not version 4")
			}
			h := sha1.New() // #nosec G401 -- RFC 4880 fingerprint, not a security hash
			h.Write([]byte{0x99, byte(len(body) >> 8), byte(len(body))})
			h.Write(body)
			out = append(out, strings.ToUpper(hex.EncodeToString(h.Sum(nil))))
		}
		raw = rest
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no primary key")
	}
	return out, nil
}

// dearmor returns the binary packets of an ASCII-armored file, or b itself when it is binary.
func dearmor(b []byte) ([]byte, error) {
	if !bytes.HasPrefix(bytes.TrimSpace(b), []byte("-----BEGIN PGP")) {
		return b, nil
	}
	lines := strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n")
	var body strings.Builder
	inHeaders, inBody := false, false
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "-----BEGIN PGP"):
			inHeaders = true
		case strings.HasPrefix(l, "-----END PGP"):
			inBody = false
		case inHeaders:
			if strings.TrimSpace(l) == "" {
				inHeaders, inBody = false, true
			}
		case inBody && strings.HasPrefix(l, "="): // CRC-24 line
			inBody = false
		case inBody:
			body.WriteString(strings.TrimSpace(l))
		}
	}
	return base64.StdEncoding.DecodeString(body.String())
}

// nextPacket splits off one OpenPGP packet (old or new header format, RFC 4880 §4.2).
func nextPacket(b []byte) (tag byte, body, rest []byte, err error) {
	if len(b) < 2 || b[0]&0x80 == 0 {
		return 0, nil, nil, fmt.Errorf("not an OpenPGP packet")
	}
	var n, hdr int
	if b[0]&0x40 != 0 { // new format
		tag = b[0] & 0x3f
		switch l := int(b[1]); {
		case l < 192:
			n, hdr = l, 2
		case l < 224:
			if len(b) < 3 {
				return 0, nil, nil, fmt.Errorf("short header")
			}
			n, hdr = (l-192)<<8+int(b[2])+192, 3
		case l == 255:
			if len(b) < 6 {
				return 0, nil, nil, fmt.Errorf("short header")
			}
			n, hdr = int(b[2])<<24|int(b[3])<<16|int(b[4])<<8|int(b[5]), 6
		default:
			return 0, nil, nil, fmt.Errorf("partial lengths are not used in key files")
		}
	} else { // old format
		tag = (b[0] >> 2) & 0x0f
		switch b[0] & 3 {
		case 0:
			n, hdr = int(b[1]), 2
		case 1:
			if len(b) < 3 {
				return 0, nil, nil, fmt.Errorf("short header")
			}
			n, hdr = int(b[1])<<8|int(b[2]), 3
		case 2:
			if len(b) < 5 {
				return 0, nil, nil, fmt.Errorf("short header")
			}
			n, hdr = int(b[1])<<24|int(b[2])<<16|int(b[3])<<8|int(b[4]), 5
		default:
			return 0, nil, nil, fmt.Errorf("indeterminate length")
		}
	}
	if n < 0 || hdr+n > len(b) {
		return 0, nil, nil, fmt.Errorf("packet longer than the file")
	}
	return tag, b[hdr : hdr+n], b[hdr+n:], nil
}
