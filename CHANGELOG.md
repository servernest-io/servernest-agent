# Changelog

Customer-facing changes to the ServerNest Linux agent, newest first.

## 0.58.0 (2026-12-29)
- Added time-limited debug logging (`servernest-agent debug`) and scrubbed support bundles (`servernest-agent support-bundle`) for troubleshooting without exposing secrets.
- Added managed runtime app service lifecycle (`runtime.*` for Node.js, Python, and Go apps with hardened systemd units and collision/symlink guards).
- Added ImunifyAV status and scan helper actions (`imunify.status`, `imunify.scan`).
- Hardened helper security: symlink-safe `.env` handling via `os.OpenRoot`, fail-closed defaults on external DB private networks and self-hosted GitLab DNS resolution, fail-closed `box.key` reads, and pinned `client_encoding=UTF8` on PostgreSQL data-browser sessions.

## 0.57.0 (2026-12-08)
- Scheduled "all updates" on Rocky Linux, AlmaLinux, and RHEL no longer upgrade Docker packages (`docker-ce`,
  CLI plugins, `containerd.io`), avoiding unexpected container restarts during routine patching. Security-only
  updates are unchanged.

## 0.56.0 (2026-12-06)
- Detects Laravel Forge and Ploi installations on the server and surfaces them in update, SSH, and firewall
  status so the dashboard warns before making conflicting changes.
- Preserves Ubuntu Pro security sources during automatic updates and leaves PHP out of routine scheduled
  updates when running alongside Forge or Ploi (urgent security fixes still cover PHP with site health checks).
- `install.sh --uninstall` now runs `servernest-agent restore-settings` first, restoring prior update timers,
  SSH configuration (verified with `sshd -t`), and any replaced `ufw` or `firewalld` service.

## 0.55.0 (2026-12-04)
- Urgent security fixes and PHP security updates now verify websites configured outside ServerNest (up to 20
  Nginx or Apache virtual hosts) and roll back automatically if a previously healthy site breaks.
- Added Apache-2.0 `LICENSE`, `NOTICE`, and SPDX headers across the agent module.

## 0.54.0 (2026-12-01)
- Tightened helper Unix socket framing and JSON decoding: one request per connection; trailing non-whitespace
  bytes or trailing JSON tokens are rejected with `BAD_REQUEST`.

## 0.53.0 (2026-11-29)
- Hardened file writes under app `.servernest` folders using `os.Root` and symlink-safe writers for Wazuh
  configuration files (`ossec.conf` ownership preserved as `root:wazuh 0660`).
- Enforced allow-listed Wazuh extra log paths, disabled active response on joins, and disabled remote config
  push (`agent.remote_conf=0`) for unmanaged Wazuh servers.
- Isolated helper child commands in their own process groups with capped output and tightened systemd unit
  hardening on `servernest-agent.service`.

## 0.52.0 (2026-11-28)
- Symlink-safe atomic file writes (`os.CreateTemp` + `O_EXCL` + `Lchown`) and `O_NOFOLLOW` reads across
  privileged helper writers.
- Kept database row-viewer (`db.data.*`) responses out of the on-disk outbox and rejected unrevealed secret
  column filters/sorts.
- Blocked sensitive system paths (`/etc/shadow*`, `/root`, `/home/*/.ssh`, `/etc/servernest`) from Wazuh
  extra log paths.

## 0.51.0 (2026-11-27)
- Operations now survive dropped gateway connections: the queue and running operation persist across
  reconnects, and finished results are stored in `/var/lib/servernest-agent/outbox` (`0700`/`0600`) until
  acknowledged.
- Added `db.data.update` for single-row edits via temporary per-change scoped database credentials.

## 0.50.0 (2026-11-27)
- Added read-only database row browsing (`db.data.tables`, `db.data.rows`, `db.data.count`) using scoped
  read-only database accounts (`SELECT` only, read-only transaction, 5s statement timeout).
- Added Fedora `dnf5` automatic update support (`dnf5-plugin-automatic` and `dnf5-automatic.timer`).

## 0.49.0 (2026-11-27)
- Added package holds (`packages.hold.set`) across `apt`, `dnf`, and `zypper` (never holding
  `servernest-agent` itself) and one-shot `scope` support for test-server-first updates.
- Wazuh temporary dashboard access now waits until the dashboard responds before reporting open.
