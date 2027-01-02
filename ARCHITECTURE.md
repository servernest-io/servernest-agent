# Security architecture: audit the ServerNest agent in 5 minutes

This document points straight to the files that enforce the security boundaries on your server, so you can
verify every claim yourself without reading the whole codebase first.

## 1. Two-process privilege split

One static Go binary (`bin/servernest-agent`) runs in two separate systemd units:

- **Unprivileged agent** (`servernest-agent.service` -> [`packaging/servernest-agent.service`](packaging/servernest-agent.service))
  - Runs as dedicated user `servernest-agent` with `CapabilityBoundingSet=`, `AmbientCapabilities=`,
    `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `UMask=0077`,
    `DevicePolicy=closed` (allowing only `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`, and NVIDIA
    devices for read-only GPU telemetry), and `SystemCallFilter=@system-service`.
  - Holds the single **outbound-only** TLS/WebSocket connection to ServerNest. Your server opens no listening
    ports for ServerNest.
  - Collects read-only server metrics and forwards signed operation requests to the root helper over a local
    Unix socket.
- **Root helper** (`servernest-helper.service` -> [`packaging/servernest-helper.service`](packaging/servernest-helper.service))
  - The only process that runs as `root`.
  - Listens only on a local Unix domain socket (never on TCP/UDP).
  - Hardened with `NoNewPrivileges=yes`, `ProtectHome=yes`, `PrivateTmp=yes`, `ProtectKernelModules=yes`,
    `ProtectKernelLogs=yes`, `ProtectControlGroups=yes`, `ProtectHostname=yes`, `RestrictNamespaces=yes`,
    `RestrictRealtime=yes`, `LockPersonality=yes`, and dropped dangerous capabilities (`~CAP_SYS_MODULE`,
    `CAP_SYS_RAWIO`, `CAP_BPF`, `CAP_PERFMON`, etc.).

## 2. Socket peer authentication (`SO_PEERCRED`)

Before reading a request, the helper asks the Linux kernel who owns the connecting socket using `SO_PEERCRED`
(`syscall.GetsockoptUcred`) in [`internal/helper/helper.go`](internal/helper/helper.go). Connections from any
UID other than the configured `servernest-agent` user (or `root`) are closed immediately.

At startup, the helper also refuses to start if `/etc/servernest/ops-signing.pub` or `/etc/servernest/server-id`
is not root-owned (`CheckRootOwned` in [`cmd/servernest-agent/main.go`](cmd/servernest-agent/main.go)).

## 3. End-to-end Ed25519 signature & replay verification

The helper **does not trust** the unprivileged agent process or the gateway. Every operation payload is
verified independently in [`internal/ops/verify.go`](internal/ops/verify.go) and
[`internal/ops/journal.go`](internal/ops/journal.go):

1. **Strict JSON decoding** (`strictDecode`): rejects unknown JSON fields, `null` payloads, and trailing data.
2. **Ed25519 signature check**: verifies the operation claim against the root-owned public key at
   `/etc/servernest/ops-signing.pub`.
3. **Server ID binding**: rejects any operation signed for a different `server_id`.
4. **Operation ID format & replay journal**: operation IDs must match `^op_[0-9a-hjkmnp-tv-z]{26}$` and are
   recorded in a root-only journal (`/var/lib/servernest-helper`) so the same operation can never run twice.
5. **Time & lifetime bounds**: rejects expired operations, timestamps skewed further than 5 minutes into the
   future, lifetimes exceeding `MaxLifetime` (1 hour), and timeouts exceeding `MaxTimeoutSeconds`.
6. **Known action check**: refuses any operation `type` not registered in the helper's static handler map.

## 4. Fixed action allowlist (no remote shell)

There is no shell endpoint and no arbitrary command runner. Every action the helper can execute is registered
explicitly in `helperCmd` in [`cmd/servernest-agent/main.go`](cmd/servernest-agent/main.go):

| Handler group | File(s) in `internal/helper/` | Scope |
|---|---|---|
| Core system | `actions.go`, `tools.go`, `history.go` | Systemd service checks, timezone/time sync, read-only history |
| Web stack & apps | `apps.go`, `webstack*.go`, `webdefault.go`, `wordpress.go`, `installer.go`, `git.go`, `composer.go`, `staging.go`, `migrate.go`, `custom.go`, `ssl.go`, `sftp.go`, `applogs.go`, `safeupdate.go` | Nginx/Apache vhosts, PHP-FPM pools, Let's Encrypt SSL, Git deploys, staging, custom rules, safe updates with rollback |
| Databases & cache | `databases.go`, `database_users.go`, `dbdata.go`, `dbedit.go`, `dbsettings.go`, `dbtransfer.go`, `dbupdate.go`, `externaldb.go`, `slowquery.go`, `redis.go`, `cache.go` | MariaDB/MySQL/PostgreSQL management, read/edit via scoped DB accounts, Redis/Memcached |
| Backups & jobs | `backups*.go`, `jobs.go` | Encrypted backups to customer-owned storage, cron & queue workers |
| Security & updates | `firewall.go`, `fail2ban.go`, `sshhardening.go`, `autoupdates*.go`, `securitypatch.go`, `clamav.go`, `filealerts.go`, `wazuh*.go` | Firewall with auto-undo, fail2ban, SSH hardening with 2-minute undo, package updates/holds, ClamAV, file-change alerts, Wazuh |
| Agent updates | `agentupdate.go` | Signed package repository updates only |

On non-APT distributions (RHEL/Rocky/Alma/Fedora and openSUSE), `LimitToPreview` and `LimitToSUSE` further
restrict the active handler map to the verified subset for that system.

File writes into app directories use symlink-safe atomic writes (`os.CreateTemp` + `O_EXCL` + `Lchown` /
`os.Root` in `internal/helper/`) so an unprivileged site user cannot trick the root helper into overwriting
an arbitrary system file.

## 5. What leaves your server (and what never does)

- **Leaves the server:** OS/hardware inventory, CPU/memory/disk/GPU metrics, container/service health status,
  and the structured status/output of operations you explicitly trigger.
- **Never leaves the server:** Your server's private identity key (`/var/lib/servernest-agent`), website files,
  database dumps (backups go straight from your server to your own storage, encrypted), or log files (read on
  demand only when you open them in the dashboard).

## 6. Supply chain & reproducible builds

- **Signed packages:** Distributed from `https://pkg.servernest.io/` and signed with the Ed25519 OpenPGP
  release key (`packaging/release-signing-key.asc`, fingerprint
  `79B2 7453 8FEB 4BB6 D26F E055 2BBC 0BED F25D 9DB7`).
- **Byte-for-byte reproducible binaries:** Every release is built with [`build.sh`](build.sh) using the exact
  Go toolchain in `go.mod`, `CGO_ENABLED=0`, `-trimpath`, and `-buildvcs=false`. See [`VERIFY.md`](VERIFY.md)
  to rebuild any tag locally and compare its SHA-256 with `/usr/bin/servernest-agent` and the signed
  `SHA256SUMS`, CycloneDX SBOM (`*.cdx.json`), and SLSA/in-toto provenance (`*.provenance.json`).
