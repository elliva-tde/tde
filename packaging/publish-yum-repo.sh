#!/usr/bin/env bash
# publish-yum-repo.sh - put signed elliva_tde RPMs into a yum repository folder
# that is served by GitHub Pages (repository elliva-tde/yum).
#
#   packaging/publish-yum-repo.sh <checkout of elliva-tde/yum> <EL major: 9|10> <rpm>...
#
# Layout produced (one-time files are created if missing):
#   RPM-GPG-KEY-elliva                      public signing key
#   elliva-tde.repo                         file customers put in /etc/yum.repos.d
#   el/<EL>/x86_64/*.rpm + repodata/        the repository itself
#
# Needs: rpm-sign, createrepo_c, gnupg2, and a GPG key whose name is in
# ELLIVA_GPG_NAME (default "Elliva Software Consulting").
#
# Copyright (c) 2026, Elliva Software Consulting
# Released under the PostgreSQL Licence; see LICENSE.
set -euo pipefail
REPO="${1:?usage: $0 <yum repo checkout> <EL major> <rpm>...}"; EL="${2:?EL major}"; shift 2
[[ $# -gt 0 ]] || { echo "no RPMs given"; exit 1; }
NAME="${ELLIVA_GPG_NAME:-Elliva Software Consulting}"
BASEURL="${ELLIVA_REPO_URL:-https://elliva-tde.github.io/yum}"
command -v rpmsign >/dev/null && command -v createrepo_c >/dev/null || sudo dnf -y install rpm-sign createrepo_c gnupg2 >/dev/null
gpg --list-secret-keys "$NAME" >/dev/null 2>&1 || { echo "no GPG key named '$NAME' (see packaging/README.md)"; exit 1; }

DEST="$REPO/el/$EL/x86_64"; mkdir -p "$DEST"
for r in "$@"; do
  cp "$r" "$DEST/"
  rpmsign --define "_gpg_name $NAME" --addsign "$DEST/$(basename "$r")" >/dev/null
  echo "signed: $(basename "$r")"
done
createrepo_c --update "$DEST" >/dev/null
gpg --batch --yes --local-user "$NAME" --detach-sign --armor "$DEST/repodata/repomd.xml"
[[ -f "$REPO/RPM-GPG-KEY-elliva" ]] || gpg --armor --export "$NAME" > "$REPO/RPM-GPG-KEY-elliva"
[[ -f "$REPO/.nojekyll" ]] || touch "$REPO/.nojekyll"
cat > "$REPO/elliva-tde.repo" <<REPOFILE
[elliva-tde]
name=elliva_tde for PostgreSQL - EL\$releasever - \$basearch
baseurl=$BASEURL/el/\$releasever/\$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=$BASEURL/RPM-GPG-KEY-elliva
skip_if_unavailable=1
REPOFILE
echo "== repository updated in $REPO; now: cd $REPO && git add -A && git commit -m 'elliva_tde RPMs' && git push"
