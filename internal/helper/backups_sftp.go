// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// SFTP backup storage (#172): restic's sftp backend over the system ssh client.
//
// Safety:
//   - The storage's host key is pinned. The API sends the fingerprint the customer confirmed;
//     the helper fetches the storage's keys, writes only the matching one to its own
//     known_hosts file and runs ssh with StrictHostKeyChecking=yes. With no match nothing is
//     written: the keys it saw go back so the customer can check and confirm one.
//   - Key login uses a key made on this server (backup/ssh_key, 0600). The private key never
//     leaves the server; only the public key goes back to be added on the storage.
//   - Password login runs ssh through `sshpass -e`, so the password is in the environment,
//     never in argv. It arrives sealed to this helper's key, like the S3 secret.
//   - Every value in the ssh command is checked against a strict pattern first. restic splits
//     sftp.command on spaces and commas (no shell), so none of them may contain either.

var (
	sftpUserRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	// A folder on the storage: relative to the login folder, or absolute. No "." or ".." parts.
	sftpPathRe     = regexp.MustCompile(`^/?[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}(/[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}){0,9}$`)
	hostLabelRe    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	fingerprintRe  = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	sshSafePathRe  = regexp.MustCompile(`^/[A-Za-z0-9_./-]+$`)
	errHostUnknown = errors.New("unknown storage host key")
	errDial        = errors.New("could not connect")
)

// Host key types we ask for, one handshake each, so every key the storage has can be shown and pinned.
var hostKeyAlgos = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512}

// validSFTPHost accepts a DNS name or an IP address (IPv6 without brackets or zone).
func validSFTPHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if strings.Contains(h, ":") {
		ip := net.ParseIP(h)
		return ip != nil && ip.To4() == nil && !strings.Contains(h, "%")
	}
	for _, l := range strings.Split(h, ".") {
		if !hostLabelRe.MatchString(l) {
			return false
		}
	}
	return true
}

func validSFTPPath(p string) bool {
	return len(p) <= 200 && sftpPathRe.MatchString(p)
}

type hostKey struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	line        string // known_hosts line
}

// sftpHostKeys connects to the storage and returns its host keys. It only reads the keys:
// every handshake stops at the host key check, so nothing is sent to log in.
func (e *AppEnv) sftpHostKeys(ctx context.Context, host string, port int, allowPrivate bool) ([]hostKey, error) {
	if e.Dial == nil {
		return nil, errors.New("this server can't connect to the storage")
	}
	// One lookup, every address checked, then only the checked address is dialled (egress.go).
	ip, err := e.egressResolve(ctx, host, allowPrivate)
	if err != nil {
		return nil, egressMessage(host, "storage", err)
	}
	addr := netip.AddrPortFrom(ip, uint16(port)).String() // #nosec G115 -- the payload check keeps port in 1..65535
	known := knownhosts.Normalize(net.JoinHostPort(host, strconv.Itoa(port)))
	var keys []hostKey
	seen := map[string]bool{}
	for _, algo := range hostKeyAlgos {
		k, err := e.fetchHostKey(ctx, addr, algo)
		if errors.Is(err, errDial) {
			return nil, fmt.Errorf("could not reach %s from this server; check the storage address, the port and the firewall", net.JoinHostPort(host, strconv.Itoa(port)))
		}
		if err != nil {
			continue // the storage has no key of this type
		}
		fp := ssh.FingerprintSHA256(k)
		if seen[fp] {
			continue
		}
		seen[fp] = true
		keys = append(keys, hostKey{Type: k.Type(), Fingerprint: fp, line: knownhosts.Line([]string{known}, k)})
	}
	if len(keys) == 0 {
		return nil, errors.New("the storage did not show a host key this server can check")
	}
	return keys, nil
}

// fetchHostKey does one SSH handshake up to the host key and returns the key.
func (e *AppEnv) fetchHostKey(ctx context.Context, addr, algo string) (ssh.PublicKey, error) {
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := e.Dial(dctx, "tcp", addr)
	if err != nil {
		return nil, errDial
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	var got ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:              "servernest-hostkey-check",
		HostKeyAlgorithms: []string{algo},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			got = k
			return errHostUnknown // stop here: we only want the key
		},
		Timeout: 15 * time.Second,
	}
	_, _, _, err = ssh.NewClientConn(c, addr, cfg)
	if got == nil {
		if err == nil {
			err = errors.New("no host key")
		}
		return nil, err
	}
	return got, nil
}

// ensureSSHKey makes this server's backup login key once and returns the public key line.
func (e *AppEnv) ensureSSHKey() (string, error) {
	path := e.backupFile("ssh_key")
	if b, err := os.ReadFile(path); err == nil {
		k, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return "", errors.New("the backup login key on this server is damaged")
		}
		return authorizedLine(k.PublicKey()), nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, "servernest-backup")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(e.backupDir(), 0o700); err != nil {
		return "", err
	}
	if err := writeAtomic(path, string(pem.EncodeToMemory(block)), 0o600); err != nil {
		return "", err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return "", err
	}
	return authorizedLine(signer.PublicKey()), nil
}

func authorizedLine(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " servernest-backup"
}

// sftpCommand is the ssh command restic runs (as sftp.command). Fixed options; every value was
// checked when the settings were saved, and checked again here.
//
// ssh connects to addr, the address egressResolve checked for this run, never to the name: ssh
// would look the name up again (with the C resolver, which also reads 127.1-style spellings),
// and the answer could have changed. HostKeyAlias keeps the pinned host key filed under the
// storage's name (and port, as known_hosts writes it), so the key check is the same as before.
func (e *AppEnv) sftpCommand(c backupConfig, addr netip.Addr) (string, error) {
	key, known := e.backupFile("ssh_key"), e.knownHostsFile(c.target)
	if !validSFTPHost(c.SFTPHost) || !sftpUserRe.MatchString(c.SFTPUser) || c.SFTPPort < 1 || c.SFTPPort > 65535 ||
		!sshSafePathRe.MatchString(key) || !sshSafePathRe.MatchString(known) || !addr.IsValid() || addr.Zone() != "" {
		return "", errors.New("the SFTP settings on the server are damaged")
	}
	alias := knownhosts.Normalize(net.JoinHostPort(c.SFTPHost, strconv.Itoa(c.SFTPPort)))
	args := []string{"ssh", "-F", "/dev/null", "-p", strconv.Itoa(c.SFTPPort), "-o", "HostKeyAlias=" + alias,
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + known, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "UpdateHostKeys=no", "-o", "CheckHostIP=no", "-o", "ConnectTimeout=30",
		"-o", "ServerAliveInterval=60", "-o", "ServerAliveCountMax=3", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes"}
	switch c.SFTPAuth {
	case "key":
		args = append(args, "-i", key, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
			"-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no")
	case "password":
		args = append([]string{"sshpass", "-e"}, append(args, "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1")...)
	default:
		return "", errors.New("the SFTP settings on the server are damaged")
	}
	args = append(args, "-s", "-l", c.SFTPUser, "--", addr.Unmap().String(), "sftp")
	for _, a := range args {
		if a == "" || strings.ContainsAny(a, " ,\t\r\n\"'\\") {
			return "", errors.New("the SFTP settings on the server are damaged")
		}
	}
	return strings.Join(args, " "), nil
}

// sftpHint turns ssh's messages (restic prints them as "subprocess ssh: ...") into advice.
func sftpHint(out string) string {
	switch {
	case strings.Contains(out, "Host key verification failed"), strings.Contains(out, "REMOTE HOST IDENTIFICATION HAS CHANGED"):
		return "the storage's host key is not the one you confirmed; if your provider changed it, confirm the new fingerprint"
	case strings.Contains(out, "Permission denied"):
		return "the storage refused the login; check the user name, and that this server's key (or the password) is set up on the storage"
	case strings.Contains(out, "Connection refused"), strings.Contains(out, "Connection timed out"), strings.Contains(out, "No route to host"):
		return "could not reach the storage from this server; check the address, the port and the firewall"
	case strings.Contains(out, "Could not resolve hostname"):
		return "could not find the storage address"
	}
	return ""
}
