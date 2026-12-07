#!/usr/bin/env bash
# tools/fetch-wine-source.sh — the Wine source tree the runtime is built from.
#
# The pin is a commit (tools/wine-source-commit), not a release tarball: the
# patch set targets the tree the shipped runtime is built from, which no
# release archive carries (KI-1729). The archive is `git archive` of exactly
# that commit; git verifies every fetched object against the commit id, and
# the archive's pax header names the commit, so a present archive is checked
# by `git get-tar-commit-id` instead of a byte hash a git upgrade could move.
#
#   OXIDE_WINE_GIT   repository to fetch from (default upstream); a local
#                    clone that contains the commit serves without network.
#
# Output: vendor/wine/wine-<commit>.tar, unpacking to wine-<commit>/.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMMIT="$(tr -d '[:space:]' < "$REPO_ROOT/tools/wine-source-commit")"
VERSION="$(tr -d '[:space:]' < "$REPO_ROOT/tools/wine-version")"
GIT_URL="${OXIDE_WINE_GIT:-https://gitlab.winehq.org/wine/wine.git}"
ARCHIVE="${OXIDE_WINE_TARBALL:-$REPO_ROOT/vendor/wine/wine-$COMMIT.tar}"

die() { echo "fetch-wine-source: $*" >&2; exit 1; }
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || die "tools/wine-source-commit is not a full commit id"

names_commit() { [ "$(git get-tar-commit-id < "$1" 2>/dev/null)" = "$COMMIT" ]; }

if [ -f "$ARCHIVE" ] && names_commit "$ARCHIVE"; then
    echo "  wine $COMMIT: present, commit ok"
    exit 0
fi

mkdir -p "$(dirname "$ARCHIVE")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git init -q --bare "$tmp/src.git"
git -C "$tmp/src.git" fetch -q --depth 1 "$GIT_URL" "$COMMIT" || die "cannot fetch $COMMIT from $GIT_URL"
[ "$(git -C "$tmp/src.git" rev-parse FETCH_HEAD)" = "$COMMIT" ] || die "fetched head is not $COMMIT"
git -C "$tmp/src.git" show "$COMMIT:VERSION" | grep -qx "Wine version $VERSION" \
    || die "commit $COMMIT is not Wine $VERSION (tools/wine-version)"
git -C "$tmp/src.git" archive --format=tar --prefix="wine-$COMMIT/" "$COMMIT" > "$tmp/wine.tar"
names_commit "$tmp/wine.tar" || die "archive does not name $COMMIT"
mv "$tmp/wine.tar" "$ARCHIVE"
echo "  wine $COMMIT: fetched from $GIT_URL"
