#!/usr/bin/env bash
# build-all-el.sh - build the elliva_tde RPM for EL 8, 9 and 10 on ONE server
# and publish all of them to the yum repository.
#
# Uses "mock", which builds each version inside a clean EL8 / EL9 / EL10
# environment on this server, so no separate EL8 or EL9 machine is needed.
#
#   packaging/build-all-el.sh /path/to/elliva_tde-0.8.2.tar.gz ~/yum [PG major, default 18]
#
# Run as a normal user (not root). Environment overrides:
#   ELLIVA_EL_VERSIONS  default "8 9 10"
#   ELLIVA_MOCK_PREFIX  default "alma+epel"  (mock config = <prefix>-<EL>-x86_64)
#
# Copyright (c) 2026, Elliva Software Consulting
# Released under the PostgreSQL Licence; see LICENSE.
set -euo pipefail
TARBALL="${1:?usage: $0 /path/to/elliva_tde-<version>.tar.gz <yum repo checkout> [pg major]}"
REPO="${2:?yum repository checkout, e.g. ~/yum}"
PGMAJOR="${3:-18}"
ELS="${ELLIVA_EL_VERSIONS:-8 9 10}"
PREFIX="${ELLIVA_MOCK_PREFIX:-alma+epel}"
HERE="$(cd "$(dirname "$0")" && pwd)"
SPEC="$HERE/rpm/elliva_tde.spec"
PGDG=https://download.postgresql.org/pub/repos/yum
OUT="$HOME/elliva-rpms"

[[ -f "$TARBALL" ]] || { echo "no such file: $TARBALL"; exit 1; }
[[ -d "$REPO/.git" ]] || { echo "$REPO is not a git checkout of the yum repository"; exit 1; }
[[ $EUID -ne 0 ]] || { echo "run as a normal user, not root"; exit 1; }

echo "== build tools"
sudo dnf -y install mock rpm-build rpmdevtools createrepo_c rpm-sign >/dev/null
if ! id -nG | grep -qw mock; then
    sudo usermod -a -G mock "$USER"
    echo "Added $USER to the 'mock' group. Log out and back in (or run: newgrp mock), then run this script again."
    exit 1
fi
rpmdev-setuptree

echo "== source RPM"
cp "$TARBALL" ~/rpmbuild/SOURCES/
cp "$SPEC" ~/rpmbuild/SPECS/
SRPM=$(rpmbuild -bs --define "pgmajorversion ${PGMAJOR}" ~/rpmbuild/SPECS/elliva_tde.spec | awk '/^Wrote:/{print $2}')
echo "   $SRPM"

FAILED=""
for EL in $ELS; do
    CFG="${PREFIX}-${EL}-x86_64"
    RES="$OUT/el$EL"
    rm -rf "$RES"; mkdir -p "$RES"
    echo "== EL$EL ($CFG) - log: $RES/build.log"
    if mock -r "$CFG" \
         --addrepo="$PGDG/${PGMAJOR}/redhat/rhel-${EL}-x86_64" \
         --addrepo="$PGDG/common/redhat/rhel-${EL}-x86_64" \
         --define "pgmajorversion ${PGMAJOR}" \
         --resultdir "$RES" --rebuild "$SRPM" >"$RES/mock.out" 2>&1; then
        RPM=$(ls "$RES"/elliva_tde_${PGMAJOR}-[0-9]*.x86_64.rpm)
        echo "   built $(basename "$RPM")"
        "$HERE/publish-yum-repo.sh" "$REPO" "$EL" "$RPM"
    else
        echo "   EL$EL FAILED - see $RES/build.log and $RES/root.log"
        FAILED="$FAILED EL$EL"
    fi
done

echo
if [[ -n "$FAILED" ]]; then
    echo "== done, with problems in:$FAILED (the others are published in $REPO)"
else
    echo "== all built and published in $REPO"
fi
echo "Next: cd $REPO && git add -A && git commit -m 'elliva_tde RPMs' && git push"
[[ -z "$FAILED" ]]
