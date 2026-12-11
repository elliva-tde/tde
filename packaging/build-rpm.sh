#!/usr/bin/env bash
# build-rpm.sh - build the elliva_tde RPM on an EL server (CentOS Stream / RHEL /
# Rocky / Alma 9 or 10) with the PGDG PostgreSQL packages.
#
#   packaging/build-rpm.sh /path/to/elliva_tde-0.8.2.tar.gz [PG major version, default 18]
#
# Run as a normal user (not root); it asks for sudo only to install build tools.
# Result: ~/rpmbuild/RPMS/x86_64/elliva_tde_18-0.8.2-1.el<N>.x86_64.rpm (+ SRPM).
#
# Copyright (c) 2026, Elliva Software Consulting
# Released under the PostgreSQL Licence; see LICENSE.
set -euo pipefail
TARBALL="${1:?usage: $0 /path/to/elliva_tde-<version>.tar.gz [pg major]}"
PGMAJOR="${2:-18}"
HERE="$(cd "$(dirname "$0")" && pwd)"
SPEC="$HERE/rpm/elliva_tde.spec"
[[ -f "$TARBALL" ]] || { echo "no such file: $TARBALL"; exit 1; }
[[ $EUID -ne 0 ]] || { echo "run as a normal user, not root"; exit 1; }

echo "== build tools"
sudo dnf -y install rpm-build rpmdevtools gcc make openssl-devel redhat-rpm-config \
     "postgresql${PGMAJOR}-devel" >/dev/null
rpmdev-setuptree

echo "== sources"
cp "$TARBALL" ~/rpmbuild/SOURCES/
cp "$SPEC" ~/rpmbuild/SPECS/

echo "== build"
rpmbuild -ba --define "pgmajorversion ${PGMAJOR}" ~/rpmbuild/SPECS/elliva_tde.spec

RPM=$(ls -t ~/rpmbuild/RPMS/x86_64/elliva_tde_${PGMAJOR}-[0-9]*.rpm | head -1)
echo "== result: $RPM"
rpm -qip "$RPM" | grep -E "^(Name|Version|Release|Architecture|License)"
echo "-- files:"
rpm -qlp "$RPM" | grep -v "/usr/share/doc\|/usr/lib/debug\|/usr/share/licenses"
echo "-- requires:"
rpm -qRp "$RPM" | grep -E "postgresql|openssl|python" || true
