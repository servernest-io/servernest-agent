// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

// Backups use restic: encrypted on this server before upload, deduplicated,
// stored in the customer's own S3-compatible bucket.
//
// Secrets:
//   - The bucket's secret key arrives sealed to this helper's own key pair,
//     so only this server can open it. It is kept root-only in the state dir.
//   - The repository password is made here and sent back only sealed to a
//     one-time key from the API (shown to the owner once).

var (
	bucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	prefixRe = regexp.MustCompile(`^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+){0,4}$`)
	regionRe = regexp.MustCompile(`^[a-z0-9-]{0,32}$`)
	keyIDRe  = regexp.MustCompile(`^[A-Za-z0-9+/=_-]{8,128}$`)
	// A storage host: a name or IPv4 address, or an IPv6 address in brackets, with an optional port.
	endpointHostRe = regexp.MustCompile(`^([A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(:[0-9]{1,5})?$`)
)

// ExecEnv runs a command with extra environment variables (secrets go here,
// never in argv). It returns stdout on success and the end of stderr on failure.
type ExecEnv func(ctx context.Context, env []string, name string, args ...string) (string, error)

// SystemExecEnv is the real ExecEnv.
func SystemExecEnv(ctx context.Context, env []string, name string, args ...string) (string, error) {
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- runs a program with an argument list and no shell; callers pass fixed program names
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- runs a program with an argument list and no shell; callers pass fixed program names
	cmd.Env = append([]string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"}, env...)
	contain(cmd) // servernest.io#520
	var out, errb bytes.Buffer
	cmd.Stdout = &capped{b: &out, max: 4 << 20}
	cmd.Stderr = &capped{b: &errb, max: 64 << 10}
	if err := runContained(ctx, cmd); err != nil {
		e := errb.String()
		if len(e) > 8<<10 {
			e = e[len(e)-8<<10:]
		}
		return e, err
	}
	return out.String(), nil
}

type capped struct {
	b   *bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.b.Len(); room > 0 {
		if len(p) > room {
			c.b.Write(p[:room])
		} else {
			c.b.Write(p)
		}
	}
	return len(p), nil
}

type backupConfig struct {
	Type        string `json:"type,omitempty"` // "" (S3, older settings) or "sftp"
	Endpoint    string `json:"endpoint,omitempty"`
	Bucket      string `json:"bucket,omitempty"`
	Prefix      string `json:"prefix,omitempty"`
	Region      string `json:"region,omitempty"`
	AccessKeyID string `json:"access_key_id,omitempty"`
	SecretKey   string `json:"secret_access_key,omitempty"`

	SFTPHost     string `json:"sftp_host,omitempty"`
	SFTPPort     int    `json:"sftp_port,omitempty"`
	SFTPUser     string `json:"sftp_user,omitempty"`
	SFTPPath     string `json:"sftp_path,omitempty"` // the repository folder: the customer's folder + this server's folder
	SFTPAuth     string `json:"sftp_auth,omitempty"` // key | password
	SFTPPassword string `json:"sftp_password,omitempty"`
	// SFTPPrivate: the customer said the SFTP storage is on a private network. nil in settings
	// saved before servernest.io#281; those keep private networks allowed (they were checked when
	// saved), and loopback, link-local and metadata addresses are refused for them too.
	SFTPPrivate *bool `json:"sftp_allow_private,omitempty"`
	// S3Private: the same choice for S3 storage (servernest.io#524). nil in settings saved before it,
	// or sent by an API that didn't know it yet: those keep private networks allowed, as S3 always was.
	S3Private *bool `json:"s3_allow_private,omitempty"`

	target string // "" (main place) or "copy"; not saved, it follows from the file
}

func (c backupConfig) sftp() bool { return c.Type == "sftp" }

// allowPrivate says whether the storage may be on a private network: only when the customer ticked
// it (servernest.io#281 for SFTP, #524 for S3). Loopback, link-local and metadata are never allowed.
func (c backupConfig) allowPrivate() bool {
	if !c.sftp() {
		return c.S3Private == nil || *c.S3Private
	}
	return c.SFTPPrivate == nil || *c.SFTPPrivate
}

// repository is the restic repository address. For SFTP the host part is a placeholder:
// restic connects only through sftp.command, which names the real host.
func (c backupConfig) repository() string {
	if c.sftp() {
		return "sftp:storage:" + c.SFTPPath
	}
	return "s3:" + c.Endpoint + "/" + c.Bucket + "/" + c.Prefix
}

// display is the repository address shown to people.
func (c backupConfig) display() string {
	if c.sftp() {
		return "sftp:" + c.SFTPUser + "@" + c.SFTPHost + ":" + strconv.Itoa(c.SFTPPort) + "/" + c.SFTPPath
	}
	return c.repository()
}

func (e *AppEnv) backupDir() string          { return filepath.Join(e.StateDir, "backup") }
func (e *AppEnv) backupFile(n string) string { return filepath.Join(e.backupDir(), n) }

// BackupActions returns the backup handlers.
func BackupActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"backup.prepare":      e.backupPrepare,
		"backup.configure":    e.backupConfigure,
		"backup.run":          e.backupRun,
		"backup.snapshots":    e.backupSnapshots,
		"backup.restore":      e.backupRestore,
		"backup.restore.test": e.backupRestoreTest,
		"backup.rekey":        e.backupRekey,
		"backup.keep":         e.backupKeep,
		"backup.copy.off":     e.backupCopyOff,
	}
}

// boxKey returns this helper's key pair, making it on first use.
// If box.key exists but is unreadable or corrupt, fail closed instead of silently
// regenerating and overwriting the sealing key (servernest.io#663 F7).
func (e *AppEnv) boxKey() (pub, priv *[32]byte, err error) {
	path := e.backupFile("box.key")
	b, err := os.ReadFile(path)
	if err == nil {
		if len(b) != 64 {
			return nil, nil, fmt.Errorf("backup sealing key is corrupt (got %d bytes)", len(b))
		}
		pub, priv = new([32]byte), new([32]byte)
		copy(pub[:], b[:32])
		copy(priv[:], b[32:])
		return pub, priv, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("could not read backup sealing key: %w", err)
	}
	pub, priv, err = box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(e.backupDir(), 0o700); err != nil {
		return nil, nil, err
	}
	if err := writeAtomic(path, string(append(pub[:], priv[:]...)), 0o600); err != nil {
		return nil, nil, err
	}
	slog.Info("created backup sealing key", "path", path)
	return pub, priv, nil
}

// backup.prepare installs restic and returns the key the API seals the storage secret to.
// With ssh_key it also makes this server's SFTP login key and returns its public half.
func (e *AppEnv) backupPrepare(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		SSHKey bool `json:"ssh_key"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if _, err := os.Stat(e.path("/usr/bin/restic")); err != nil {
		if err := aptInstall(ctx, e.Run, "restic"); err != nil {
			return nil, err
		}
	}
	pub, _, err := e.boxKey()
	if err != nil {
		return nil, err
	}
	res := map[string]any{"public_key": base64.StdEncoding.EncodeToString(pub[:])}
	if p.SSHKey {
		line, err := e.ensureSSHKey()
		if err != nil {
			return nil, err
		}
		res["ssh_public_key"] = line
	}
	return res, nil
}

// validEndpoint checks an S3 address. Plain http is only for an IP address on a private network,
// and only when private networks are allowed for this storage (allowPrivate).
func validEndpoint(raw string, allowPrivate bool) error {
	u, err := url.Parse(raw)
	// The address must be exactly scheme://host[:port]. An empty "?" or "#" parses as no query or
	// fragment, but would still end up inside the restic repository address, so compare the text too.
	base := ""
	if err == nil {
		base = u.Scheme + "://" + u.Host
	}
	if err != nil || u.Host == "" || u.User != nil || (raw != base && raw != base+"/") || !endpointHostRe.MatchString(u.Host) {
		return errors.New("the storage address must look like https://s3.example.com")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		// Only for storage on a private network (restic data is encrypted either way). Never this
		// server or a metadata address (servernest.io#281).
		if a, err := netip.ParseAddr(u.Hostname()); err == nil && a.Unmap().IsPrivate() && egressCheck(a, allowPrivate) == nil {
			return nil
		}
		return errors.New("use https for storage on the internet")
	}
	return errors.New("the storage address must start with https://")
}

type backupConfigurePayload struct {
	Type   string `json:"type"`   // "" or "s3", or "sftp"
	Target string `json:"target"` // "" (main place) or "copy" (the second place)

	Endpoint    string `json:"endpoint"`
	Bucket      string `json:"bucket"`
	Prefix      string `json:"prefix"` // this server's folder
	Region      string `json:"region"`
	AccessKeyID string `json:"access_key_id"`

	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	Path    string `json:"path"` // the customer's folder on the SFTP storage
	Auth    string `json:"auth"`
	HostKey string `json:"host_key_fingerprint"` // the fingerprint the customer confirmed
	// AllowPrivate: the customer's "on a private network" box. Required for SFTP (missing means no);
	// for S3 a missing value comes from an API before servernest.io#524 and keeps the old rule (allowed).
	AllowPrivate *bool `json:"allow_private"`

	SealedSecret   string `json:"sealed_secret"`   // S3 secret key or SFTP password, sealed to this helper
	SealedPassword string `json:"sealed_password"` // optional: the customer's own repository password, sealed to this helper
	RevealKey      string `json:"reveal_key"`
}

// validate checks the payload and returns the settings without secrets.
func (p *backupConfigurePayload) validate() (backupConfig, error) {
	if !prefixRe.MatchString(p.Prefix) {
		return backupConfig{}, errors.New("invalid folder in the storage")
	}
	switch p.Type {
	case "", "s3":
		if p.Host != "" || p.Port != 0 || p.User != "" || p.Path != "" || p.Auth != "" || p.HostKey != "" {
			return backupConfig{}, errors.New("invalid options for this action")
		}
		p.Endpoint = strings.TrimRight(p.Endpoint, "/")
		if err := validEndpoint(p.Endpoint, p.AllowPrivate == nil || *p.AllowPrivate); err != nil {
			return backupConfig{}, err
		}
		switch {
		case !bucketRe.MatchString(p.Bucket):
			return backupConfig{}, errors.New("invalid bucket name")
		case !regionRe.MatchString(p.Region):
			return backupConfig{}, errors.New("invalid region")
		case !keyIDRe.MatchString(p.AccessKeyID):
			return backupConfig{}, errors.New("invalid access key ID")
		}
		return backupConfig{Endpoint: p.Endpoint, Bucket: p.Bucket, Prefix: p.Prefix, Region: p.Region, AccessKeyID: p.AccessKeyID,
			S3Private: p.AllowPrivate}, nil
	case "sftp":
		if p.Endpoint != "" || p.Bucket != "" || p.Region != "" || p.AccessKeyID != "" {
			return backupConfig{}, errors.New("invalid options for this action")
		}
		switch {
		case !validSFTPHost(p.Host):
			return backupConfig{}, errors.New("invalid SFTP host")
		case p.Port < 1 || p.Port > 65535:
			return backupConfig{}, errors.New("invalid SFTP port")
		case !sftpUserRe.MatchString(p.User):
			return backupConfig{}, errors.New("invalid SFTP user name")
		case !validSFTPPath(p.Path) || !validSFTPPath(p.Path+"/"+p.Prefix):
			return backupConfig{}, errors.New("invalid folder on the SFTP storage")
		case p.Auth != "key" && p.Auth != "password":
			return backupConfig{}, errors.New("invalid SFTP login type")
		case p.HostKey != "" && !fingerprintRe.MatchString(p.HostKey):
			return backupConfig{}, errors.New("invalid host key fingerprint")
		case p.Auth == "key" && p.SealedSecret != "":
			return backupConfig{}, errors.New("key login takes no password")
		}
		private := p.AllowPrivate != nil && *p.AllowPrivate
		return backupConfig{Type: "sftp", Prefix: p.Prefix, SFTPHost: p.Host, SFTPPort: p.Port, SFTPUser: p.User,
			SFTPPath: p.Path + "/" + p.Prefix, SFTPAuth: p.Auth, SFTPPrivate: &private}, nil
	}
	return backupConfig{}, errors.New("invalid storage type")
}

// openSealed opens a value sealed to this helper's key.
func (e *AppEnv) openSealed(b64, what string) ([]byte, error) {
	sealed, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("invalid sealed %s", what)
	}
	pub, priv, err := e.boxKey()
	if err != nil {
		return nil, err
	}
	v, ok := box.OpenAnonymous(nil, sealed, pub, priv)
	if !ok {
		return nil, fmt.Errorf("the %s could not be opened on this server", what)
	}
	return v, nil
}

// validRepoPassword is the rule for a customer's own repository password (the API checks it too).
func validRepoPassword(pw []byte) error {
	s := string(pw)
	if !utf8.Valid(pw) || utf8.RuneCountInString(s) < 12 || len(pw) > 256 {
		return errors.New("the backup password must be 12 to 256 characters")
	}
	if strings.TrimSpace(s) != s {
		return errors.New("the backup password may not start or end with a space")
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return errors.New("the backup password may not contain control characters")
		}
	}
	return nil
}

func (e *AppEnv) backupConfigure(ctx context.Context, op *ops.Operation) (any, error) {
	var p backupConfigurePayload
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	cfg, err := p.validate()
	if err != nil {
		return nil, err
	}
	if !validTarget(p.Target) {
		return nil, errors.New("invalid storage place")
	}
	cfg.target = p.Target
	var revealKey *[32]byte
	if p.Target == copyTarget {
		// The second place uses the main place's password: nothing new to make, show or send.
		if p.RevealKey != "" || p.SealedPassword != "" {
			return nil, errors.New("invalid options for this action")
		}
		if _, err := e.loadBackupConfig(""); err != nil {
			return nil, errors.New("turn on backups to the main storage first")
		}
		if _, err := os.Stat(e.backupFile("restic.pass")); err != nil {
			return nil, errors.New("this server has no backup password yet; turn on backups to the main storage first")
		}
	} else if revealKey, err = parseRevealKey(p.RevealKey); err != nil {
		return nil, err
	}
	if cfg.sftp() && cfg.SFTPAuth == "key" {
		// No secret to open.
	} else {
		secret, err := e.openSealed(p.SealedSecret, "secret key")
		if err != nil || len(secret) < 1 || len(secret) > 256 || bytes.ContainsAny(secret, "\r\n\x00") || (!cfg.sftp() && len(secret) < 8) {
			return nil, errors.New("the secret key could not be opened on this server")
		}
		if cfg.sftp() {
			cfg.SFTPPassword = string(secret)
		} else {
			cfg.SecretKey = string(secret)
		}
	}
	var own []byte
	if p.SealedPassword != "" {
		if own, err = e.openSealed(p.SealedPassword, "backup password"); err != nil {
			return nil, err
		}
		if err := validRepoPassword(own); err != nil {
			return nil, err
		}
	}

	if cfg.sftp() {
		keys, err := e.sftpHostKeys(ctx, cfg.SFTPHost, cfg.SFTPPort, cfg.allowPrivate())
		if err != nil {
			return nil, err
		}
		match := ""
		for _, k := range keys {
			if p.HostKey != "" && k.Fingerprint == p.HostKey {
				match = k.line
			}
		}
		if match == "" {
			// Nothing is changed: the customer checks these and confirms one.
			return map[string]any{"host_key_unconfirmed": true, "host_keys": keys, "confirmed_before": p.HostKey != ""}, nil
		}
		if err := os.MkdirAll(e.backupDir(), 0o700); err != nil {
			return nil, err
		}
		if err := writeAtomic(e.knownHostsFile(p.Target), match+"\n", 0o600); err != nil {
			return nil, err
		}
		if cfg.SFTPAuth == "key" {
			if _, err := os.Stat(e.backupFile("ssh_key")); err != nil {
				return nil, errors.New("this server has no backup login key yet; turn backups on again")
			}
		} else if _, err := os.Stat(e.path("/usr/bin/sshpass")); err != nil {
			if err := aptInstall(ctx, e.Run, "sshpass"); err != nil {
				return nil, fmt.Errorf("password login needs the sshpass package: %w", err)
			}
		}
	} else if err := e.reachable(ctx, cfg.Endpoint, cfg.allowPrivate()); err != nil {
		return nil, err
	}

	res, password, err := e.openRepository(ctx, cfg, own)
	if err != nil {
		return nil, withPlace(p.Target, err)
	}
	if p.Target == copyTarget && res["created"] != true && e.sameRepository(ctx, cfg) {
		// Another address (alias, IP, port) for the main place is not a second copy.
		return nil, errors.New("the second storage place is the same backup repository as the main storage; choose a different provider or place for the second copy")
	}
	b, _ := json.Marshal(cfg)
	if err := writeAtomic(e.configFile(p.Target), string(b), 0o600); err != nil {
		return nil, err
	}
	res["repository"] = cfg.display()
	if password != "" && revealKey != nil {
		s, err := box.SealAnonymous(nil, []byte(password), revealKey, rand.Reader)
		if err != nil {
			return nil, err
		}
		res["sealed_password"] = base64.StdEncoding.EncodeToString(s)
	}
	return res, nil
}

// openRepository opens the repository, or makes it if the folder is empty.
//   - own == nil: use this server's password file, or make a random password (returned, to be
//     shown once).
//   - own != nil: the customer's password. It is tried on an existing repository (to connect to
//     earlier backups) or used for a new one, and only then replaces the password file.
func (e *AppEnv) openRepository(ctx context.Context, cfg backupConfig, own []byte) (map[string]any, string, error) {
	passFile := e.backupFile("restic.pass")
	short, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	tryFile, generated := passFile, ""
	if own != nil {
		tryFile = e.backupFile("restic.pass.new")
		if err := writeAtomic(tryFile, string(own), 0o600); err != nil {
			return nil, "", err
		}
		defer os.Remove(tryFile)
	} else if _, err := os.Stat(passFile); errors.Is(err, os.ErrNotExist) {
		if cfg.target == copyTarget {
			return nil, "", errors.New("this server has no backup password yet")
		}
		pw, err := newPasswordString()
		if err != nil {
			return nil, "", err
		}
		if err := writeAtomic(passFile, pw, 0o600); err != nil {
			return nil, "", err
		}
		generated = pw
	}
	created := false
	if out, err := e.resticWith(short, cfg, tryFile, "cat", "config", "--no-lock"); err != nil {
		if hint := sftpHint(out); cfg.sftp() && hint != "" {
			if generated != "" {
				_ = os.Remove(passFile)
			}
			return nil, "", errors.New(hint) // could not log in: don't try to make a repository
		}
		// No repository yet (or not readable with this password): create one.
		if out, err := e.resticWith(short, cfg, tryFile, "init"); err != nil {
			if generated != "" {
				_ = os.Remove(passFile)
			}
			msg := lastLine(out, err)
			if strings.Contains(msg, "already exists") || strings.Contains(msg, "already initialized") {
				if own != nil {
					return nil, "", errors.New("this folder already has a backup repository, and this password does not open it")
				}
				if cfg.target == copyTarget {
					// Usually a copy made before the main password changed (servernest.io#225). The folder is
					// fixed per server, so the way out is to empty it or to use another folder for the place.
					return nil, "", errors.New("this server's folder in the second storage place already has a backup repository that the current encryption password does not open (for example, a copy made before the password changed); delete that folder at your storage provider, or set another folder for the second storage place in Settings, then turn the second copy on again")
				}
				return nil, "", errors.New("this folder already has a backup repository that this server can't open; choose another folder, or enter that repository's password to connect to it")
			}
			if hint := sftpHint(out); cfg.sftp() && hint != "" {
				return nil, "", errors.New(hint)
			}
			return nil, "", fmt.Errorf("could not reach the storage: %s", scrubSecret(msg))
		}
		created = true
	}
	if own != nil {
		if err := os.Rename(tryFile, passFile); err != nil {
			return nil, "", err
		}
	}
	return map[string]any{"new_password": generated != "", "own_password": own != nil, "created": created,
		"connected_existing": own != nil && !created}, generated, nil
}

// reachable checks quickly that the storage address answers, for a clear error.
// reachable checks where the S3 endpoint points (egressResolve) and connects to that address once.
func (e *AppEnv) reachable(ctx context.Context, endpoint string, allowPrivate bool) error {
	u, err := url.Parse(endpoint)
	if err != nil {
		return errors.New("the storage address must look like https://s3.example.com")
	}
	port, ok := egressPort(u.Port(), map[string]int{"https": 443, "http": 80}[u.Scheme])
	if !ok {
		return errors.New("the storage address must look like https://s3.example.com")
	}
	addr, err := e.egressResolve(ctx, u.Hostname(), allowPrivate)
	if err != nil {
		return egressMessage(u.Hostname(), "storage", err)
	}
	if e.Dial == nil {
		return nil
	}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := e.Dial(dctx, "tcp", netip.AddrPortFrom(addr, uint16(port)).String()) // #nosec G115 -- validPort checked 1..65535
	if err != nil {
		return fmt.Errorf("could not reach %s from this server; check the storage address and the firewall", u.Host)
	}
	_ = c.Close()
	return nil
}

func newPasswordString() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func (e *AppEnv) resticEnvPass(c backupConfig, passFile string) []string {
	env := []string{
		"RESTIC_REPOSITORY=" + c.repository(),
		"RESTIC_PASSWORD_FILE=" + passFile,
		"RESTIC_CACHE_DIR=" + e.backupFile("cache"),
	}
	if c.sftp() {
		if c.SFTPAuth == "password" {
			env = append(env, "SSHPASS="+c.SFTPPassword) // read by sshpass -e
		}
		return env
	}
	env = append(env, "AWS_ACCESS_KEY_ID="+c.AccessKeyID, "AWS_SECRET_ACCESS_KEY="+c.SecretKey)
	if c.Region != "" {
		env = append(env, "AWS_DEFAULT_REGION="+c.Region)
	}
	return env
}

// restic runs restic on the configured repository. Secrets go in the environment only.
func (e *AppEnv) restic(ctx context.Context, c backupConfig, args ...string) (string, error) {
	return e.resticWith(ctx, c, e.backupFile("restic.pass"), args...)
}

// resticWith is restic with another password file (a new password being tried).
func (e *AppEnv) resticWith(ctx context.Context, c backupConfig, passFile string, args ...string) (string, error) {
	// Every run looks the storage up once, checks the address and connects only to it
	// (servernest.io#281), so a DNS answer that changes later can't send backups elsewhere.
	if c.sftp() {
		addr, err := e.egressResolve(ctx, c.SFTPHost, c.allowPrivate())
		if err != nil {
			return "", egressMessage(c.SFTPHost, "storage", err)
		}
		cmd, err := e.sftpCommand(c, addr)
		if err != nil {
			return "", err
		}
		args = append([]string{"-o", "sftp.command=" + cmd}, args...)
		out, err := e.RunEnv(ctx, e.resticEnvPass(c, passFile), "restic", args...)
		if hint := sftpHint(out); err != nil && hint != "" {
			out += "\n" + hint // restic only says "unable to start the sftp session"; ssh says why
		}
		return out, err
	}
	proxy, err := e.startEgressProxy(ctx, c)
	if err != nil {
		return "", err
	}
	defer proxy.Close()
	return e.RunEnv(ctx, append(e.resticEnvPass(c, passFile), proxy.Env()...), "restic", args...)
}

// loadBackupConfig reads the settings of one place: "" (main) or "copy".
func (e *AppEnv) loadBackupConfig(target string) (backupConfig, error) {
	var c backupConfig
	if !validTarget(target) {
		return c, errors.New("invalid storage place")
	}
	b, err := os.ReadFile(e.configFile(target))
	if err != nil {
		if target == copyTarget {
			return c, errors.New("the second storage place is not set up on this server")
		}
		return c, errors.New("backups are not set up on this server yet")
	}
	if json.Unmarshal(b, &c) != nil || (c.Bucket == "" && !(c.sftp() && c.SFTPHost != "")) {
		return c, errors.New("the backup settings on the server are damaged")
	}
	c.target = target
	return c, nil
}

func (e *AppEnv) backupRun(ctx context.Context, op *ops.Operation) (any, error) {
	keep := struct {
		Last    int    `json:"keep_last"` // the newest N, however often backups run (0: none extra)
		Daily   int    `json:"keep_daily"`
		Weekly  int    `json:"keep_weekly"`
		Monthly int    `json:"keep_monthly"`
		Target  string `json:"target"`
	}{0, 7, 4, 6, ""}
	if err := strictPayload(op, &keep); err != nil {
		return nil, err
	}
	for _, n := range []int{keep.Last, keep.Daily, keep.Weekly, keep.Monthly} {
		if n < 0 || n > 400 {
			return nil, errors.New("retention values must be between 0 and 400")
		}
	}
	if keep.Last+keep.Daily+keep.Weekly+keep.Monthly == 0 {
		return nil, errors.New("keep at least one backup")
	}
	if !validTarget(keep.Target) {
		return nil, errors.New("invalid storage place")
	}
	if !backupTask.TryLock() {
		return nil, errBackupBusy
	}
	defer backupTask.Unlock()
	e.pruneRestoreJobs("", false) // the daily backup keeps the safety copy's time limit honest
	cfg, err := e.loadBackupConfig(keep.Target)
	if err != nil {
		return nil, err
	}
	started := time.Now()

	// Database dumps go to a root-only folder, are backed up, then deleted.
	dumps := e.backupFile("dumps")
	_ = os.RemoveAll(dumps)
	if err := os.MkdirAll(dumps, 0o700); err != nil {
		return nil, err
	}
	defer os.RemoveAll(dumps)
	files, _ := filepath.Glob(filepath.Join(e.StateDir, "databases", "*.json"))
	var dbs []string
	for _, f := range files {
		var r dbRecord
		if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &r) == nil && validDBName(r.Name) {
			dump := func() (string, error) {
				return e.runDump(ctx, "--single-transaction", "--quick", "--routines", "--triggers", "--events",
					"--result-file="+filepath.Join(dumps, r.Name+".sql"), r.Name)
			}
			if r.postgres() {
				dump = func() (string, error) { return e.pgDump(ctx, r.Name, filepath.Join(dumps, r.Name+".sql")) }
			}
			if out, err := dump(); err != nil {
				return nil, fmt.Errorf("could not dump the database %s: %s", r.Name, lastLine(out, err))
			}
			dbs = append(dbs, r.Name)
		}
	}

	// A Wazuh server's settings, users and keys, not its alerts (servernest.io#438 step 8), so the
	// machines can reconnect after a rebuild. It is in the dumps folder: backed up, then deleted.
	wazuhSaved := false
	if e.wazuhIsServer() {
		if err := e.wazuhWriteArchive(filepath.Join(dumps, wazuhBackupName)); err != nil {
			return nil, fmt.Errorf("could not save the Wazuh settings: %v", err)
		}
		wazuhSaved = true
	}

	paths := []string{dumps}
	if _, err := os.Stat(e.path(appsDir)); err == nil {
		paths = append([]string{appsDir}, paths...)
	}
	args := append([]string{"backup", "--json", "--quiet", "--tag", "servernest", "--host", "servernest",
		"--exclude", appsDir + "/*/tmp", "--exclude", appsDir + "/*/sessions",
		"--exclude", appsDir + "/" + restoreDirName, "--exclude", appsDir + "/" + undoDirName}, paths...)
	out, err := e.restic(ctx, cfg, args...)
	if err != nil {
		return nil, withPlace(keep.Target, fmt.Errorf("the backup failed: %s", scrubSecret(lastLine(out, err))))
	}
	var sum struct {
		SnapshotID string  `json:"snapshot_id"`
		FilesNew   int     `json:"files_new"`
		FilesTotal int     `json:"total_files_processed"`
		BytesTotal int64   `json:"total_bytes_processed"`
		DataAdded  int64   `json:"data_added"`
		Duration   float64 `json:"total_duration"`
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.Contains(line, `"message_type":"summary"`) {
			_ = json.Unmarshal([]byte(line), &sum)
		}
	}

	pruned := true
	forget := []string{"forget", "--quiet", "--prune", "--tag", "servernest", "--host", "servernest",
		"--keep-tag", keepTag, // "keep forever" restore points are never removed
		"--keep-daily", fmt.Sprint(keep.Daily), "--keep-weekly", fmt.Sprint(keep.Weekly), "--keep-monthly", fmt.Sprint(keep.Monthly)}
	if keep.Last > 0 {
		forget = append(forget, "--keep-last", fmt.Sprint(keep.Last))
	}
	if out, err := e.restic(ctx, cfg, forget...); err != nil {
		pruned = false
		_ = out // a failed clean-up doesn't fail the backup; it is reported
	}
	return map[string]any{
		"snapshot_id": sum.SnapshotID, "files": sum.FilesTotal, "files_new": sum.FilesNew,
		"bytes": sum.BytesTotal, "bytes_added": sum.DataAdded, "databases": dbs, "wazuh_settings": wazuhSaved,
		"seconds": int(time.Since(started).Seconds()), "old_backups_removed": pruned,
	}, nil
}

func (e *AppEnv) backupSnapshots(ctx context.Context, op *ops.Operation) (any, error) {
	target, err := targetPayload(op)
	if err != nil {
		return nil, err
	}
	cfg, err := e.loadBackupConfig(target)
	if err != nil {
		return nil, err
	}
	snaps, err := e.listSnapshots(ctx, cfg)
	if err != nil {
		return nil, withPlace(target, err)
	}
	return map[string]any{"snapshots": snapshotRows(snaps)}, nil
}
