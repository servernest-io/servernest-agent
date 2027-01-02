# Install and remove steps of the servernest-agent package, shared by the .deb and the .rpm
# (servernest.io#147, docs/agent-updates.md section 3). scripts/pkg-build.sh copies this file
# into the Debian maintainer scripts and the RPM scriptlets, then calls one function:
#
#   sn_installed first|upgrade   after the files are in place (deb postinst, rpm %post)
#   sn_removing                  before the files go, only when the package is removed for good,
#                                never on an upgrade (deb prerm remove, rpm %preun with $1 = 0)
#   sn_removed                   after the files are gone (deb postrm, rpm %postun with $1 = 0)
#
# Rules:
# - A first install starts nothing. The services need the configuration and keys that enrollment
#   writes (install.sh); install.sh enables and starts them after that, as it does today.
# - An upgrade restarts only the services that are running ("try-restart"), helper first. ServerNest
#   never runs the package manager inside the helper's own cgroup (section 4, step 3), because a
#   helper restart would kill it halfway.
# - Configuration, keys, state and the servernest-agent user are never removed by the package:
#   they belong to the server's enrollment, and apps keep running. "install.sh --uninstall" removes them.
# - Servers set up by install.sh have their own unit files in /etc/systemd/system, which win over
#   the package's units in /usr/lib/systemd/system. The package leaves them alone; moving those
#   servers to the package is a later step (section 7).
# - No systemd running (a container, a chroot): only the files are installed.
# POSIX sh, no bashisms: Debian runs maintainer scripts with dash.

SN_USER=servernest-agent
SN_STATE=/var/lib/servernest-agent
SN_UNITS='servernest-helper.service servernest-agent.service'

sn_systemd() { [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; }

sn_installed() {
	if ! id "$SN_USER" >/dev/null 2>&1; then
		useradd --system --no-create-home --home-dir "$SN_STATE" --shell /usr/sbin/nologin "$SN_USER" ||
			{ echo "servernest-agent: could not create the user $SN_USER" >&2; return 1; }
	fi
	sn_systemd || return 0
	systemctl daemon-reload >/dev/null 2>&1 || true
	if [ "$1" = upgrade ] && [ ! -e /etc/systemd/system/servernest-agent.service ]; then
		# Restarts only what is running; a stopped or never-enrolled agent stays stopped.
		# shellcheck disable=SC2086 # two unit names, split on purpose
		systemctl try-restart $SN_UNITS >/dev/null 2>&1 || true
	fi
	return 0
}

sn_removing() {
	sn_systemd || return 0
	# The services run from install.sh's own unit files: they are not the package's to stop.
	[ -e /etc/systemd/system/servernest-agent.service ] && return 0
	# shellcheck disable=SC2086
	systemctl disable --now $SN_UNITS >/dev/null 2>&1 || true
	return 0
}

sn_removed() {
	sn_systemd || return 0
	systemctl daemon-reload >/dev/null 2>&1 || true
	return 0
}
