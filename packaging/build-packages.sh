#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The ServerNest authors
#
# build-packages.sh: package bin/servernest-agent as .deb and .rpm packages plus SHA256SUMS.
#   sh packaging/build-packages.sh OUT_DIR VERSION AGENT_BINARY
# Writes into OUT_DIR:
#   servernest-agent-VERSION-linux-amd64
#   servernest-agent_VERSION_amd64.deb
#   servernest-agent-VERSION-1.x86_64.rpm
#   SHA256SUMS
# Needs dpkg-deb and rpmbuild (set SN_SKIP_RPM=1 only when testing on a host without rpmbuild).
set -eu
[ $# -eq 3 ] || { echo "usage: $0 OUT_DIR VERSION AGENT_BINARY" >&2; exit 2; }
OUT=$1; VERSION=$2; BIN=$3
PKG=$(cd "$(dirname "$0")" && pwd)
die() { echo "build-packages: $*" >&2; exit 1; }

printf '%s\n' "$VERSION" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' || die "VERSION must look like 1.2.3, not '$VERSION'"
[ -f "$BIN" ] || die "no agent binary at $BIN"
command -v dpkg-deb >/dev/null 2>&1 || die "needs dpkg-deb"
if [ "${SN_SKIP_RPM:-0}" != 1 ]; then
	command -v rpmbuild >/dev/null 2>&1 || die "needs rpmbuild"
fi

"$BIN" version 2>/dev/null | grep -Eq "(^|[^0-9.])$(printf '%s' "$VERSION" | sed 's/\./\\./g')([^0-9.]|\$)" ||
	die "$BIN does not report version $VERSION"

: "${SOURCE_DATE_EPOCH:=$(git -C "$PKG/.." log -1 --format=%ct HEAD 2>/dev/null || echo 1767225600)}"
printf '%s\n' "$SOURCE_DATE_EPOCH" | grep -Eqx '[0-9]+' || die "bad SOURCE_DATE_EPOCH '$SOURCE_DATE_EPOCH'"
export SOURCE_DATE_EPOCH

mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM
umask 022

# Copy the static binary alongside the packages.
install -m 0755 "$BIN" "$OUT/servernest-agent-${VERSION}-linux-amd64"

# Stage /usr/bin/servernest-agent and both systemd units (rewriting ExecStart to /usr/bin).
ST=$TMP/stage
install -d "$ST/usr/bin" "$ST/usr/lib/systemd/system"
install -m 0755 "$BIN" "$ST/usr/bin/servernest-agent"
for u in servernest-agent servernest-helper; do
	n=$(grep -c '^ExecStart=/usr/local/bin/servernest-agent ' "$PKG/$u.service") || true
	[ "$n" = 1 ] || die "$u.service must have exactly one ExecStart=/usr/local/bin/servernest-agent line"
	sed 's#^ExecStart=/usr/local/bin/servernest-agent #ExecStart=/usr/bin/servernest-agent #' "$PKG/$u.service" >"$ST/usr/lib/systemd/system/$u.service"
	chmod 0644 "$ST/usr/lib/systemd/system/$u.service"
done
find "$ST" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

DESC_SHORT='ServerNest agent: connects this server to ServerNest'
DESC_LONG='The agent reports the server'"'"'s health to ServerNest and carries out the actions you
approve in the dashboard. It only connects out: no open ports. The servernest-helper
service makes the approved changes and checks every action'"'"'s signature again.'

# shellcheck disable=SC2016
write_script() {
	{ [ "$2" = yes ] && printf '#!/bin/sh\nset -e\n'; cat "$PKG/pkg/maint.sh"; printf '%s\n' "$3"; } >"$1"
}

# ---------- .deb ----------
D=$TMP/deb
cp -a "$ST" "$D"
install -d "$D/DEBIAN"
SIZE=$(du -sk --exclude=DEBIAN "$D" | awk '{print $1}')
{
	printf 'Package: servernest-agent\nVersion: %s\nArchitecture: amd64\n' "$VERSION"
	printf 'Maintainer: ServerNest <support@servernest.io>\nInstalled-Size: %s\nDepends: passwd\n' "$SIZE"
	printf 'Section: admin\nPriority: optional\nHomepage: https://servernest.io\n'
	printf 'Description: %s\n' "$DESC_SHORT"
	printf '%s\n' "$DESC_LONG" | sed 's/^/ /'
} >"$D/DEBIAN/control"
# shellcheck disable=SC2016
write_script "$D/DEBIAN/postinst" yes 'case "$1" in configure) if [ -z "${2:-}" ]; then sn_installed first; else sn_installed upgrade; fi ;; esac
exit 0'
# shellcheck disable=SC2016
write_script "$D/DEBIAN/prerm" yes 'case "$1" in remove) sn_removing ;; esac
exit 0'
# shellcheck disable=SC2016
write_script "$D/DEBIAN/postrm" yes 'case "$1" in remove | purge) sn_removed ;; esac
exit 0'
chmod 0755 "$D/DEBIAN/postinst" "$D/DEBIAN/prerm" "$D/DEBIAN/postrm"
chmod 0644 "$D/DEBIAN/control"
find "$D" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
dpkg-deb --root-owner-group -Zxz --build "$D" "$OUT/servernest-agent_${VERSION}_amd64.deb" >/dev/null

# ---------- .rpm ----------
if [ "${SN_SKIP_RPM:-0}" != 1 ]; then
	SPEC=$TMP/servernest-agent.spec
	# shellcheck disable=SC2016
	{
		cat <<EOF
Name: servernest-agent
Version: $VERSION
Release: 1
Summary: $DESC_SHORT
License: Apache-2.0
URL: https://servernest.io
AutoReqProv: no
Requires(post): /usr/sbin/useradd

%description
$DESC_LONG

%install
cp -a '$ST/.' %{buildroot}/

%files
%attr(0755,root,root) /usr/bin/servernest-agent
%attr(0644,root,root) /usr/lib/systemd/system/servernest-agent.service
%attr(0644,root,root) /usr/lib/systemd/system/servernest-helper.service

%post
EOF
		cat "$PKG/pkg/maint.sh"
		printf '%s\n\n%%preun\n' 'if [ "$1" -eq 1 ]; then sn_installed first; else sn_installed upgrade; fi'
		cat "$PKG/pkg/maint.sh"
		printf '%s\n\n%%postun\n' 'if [ "$1" -eq 0 ]; then sn_removing; fi'
		cat "$PKG/pkg/maint.sh"
		printf '%s\n' 'if [ "$1" -eq 0 ]; then sn_removed; fi'
	} >"$SPEC"
	rpmbuild -bb --quiet --target x86_64 \
		--define "_topdir $TMP/rpm" --define "_rpmdir $OUT" \
		--define '_build_name_fmt %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm' \
		--define '_buildhost servernest-build' --define 'use_source_date_epoch_as_buildtime 1' \
		--define 'clamp_mtime_to_source_epoch 1' --define '_binary_payload w9.xzdio' \
		--define 'debug_package %{nil}' --define '__os_install_post %{nil}' --define '_build_id_links none' \
		"$SPEC" >/dev/null 2>"$TMP/rpmbuild.log" || { cat "$TMP/rpmbuild.log" >&2; die "rpmbuild failed"; }
fi

# Write SHA256SUMS for every artifact built in OUT.
(
	cd "$OUT"
	rm -f SHA256SUMS
	for f in "servernest-agent-${VERSION}-linux-amd64" "servernest-agent_${VERSION}_amd64.deb" "servernest-agent-${VERSION}-1.x86_64.rpm"; do
		if [ -f "$f" ]; then sha256sum "$f"; fi
	done >SHA256SUMS
)
cat "$OUT/SHA256SUMS"
