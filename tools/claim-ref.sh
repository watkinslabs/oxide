#!/usr/bin/env bash
# One owner for atomic number reservations: branch counters (next-branch.sh)
# and ledger ids (issues.py) both claim through here.
#
#   tools/claim-ref.sh NAME     create refs/claims/NAME on origin; exit 0 = yours,
#                               1 = already taken, 2 = push refused for another reason
#   tools/claim-ref.sh --fetch  refresh refs/claims/* from origin (never fatal)
#   tools/claim-ref.sh --max PREFIX   highest N among refs/claims/PREFIXN (local view)
#
# A claim is an empty commit unique to this invocation pushed to a new ref; remote
# ref creation is atomic, so a second claimer of the same NAME is refused.
set -euo pipefail

case "${1:-}" in
  --fetch)
    git fetch -q origin '+refs/claims/*:refs/claims/*' 2>/dev/null || true
    exit 0 ;;
  --max)
    prefix=${2:?prefix}
    git for-each-ref --format='%(refname:short)' "refs/claims/${prefix}*" \
      | sed -n "s#^claims/${prefix}\([0-9][0-9]*\)\$#\1#p" | sort -n | tail -1
    exit 0 ;;
  ''|-*)
    echo "usage: $0 NAME | --fetch | --max PREFIX" >&2; exit 2 ;;
esac

name=$1
base=$(git rev-parse origin/main 2>/dev/null || git rev-parse HEAD)
tree=$(git rev-parse "${base}^{tree}")
sha=$(git commit-tree "$tree" -p "$base" \
      -m "claim ${name} by $(hostname)/$$ at $(date -u +%Y-%m-%dT%H:%M:%SZ)")
# A reservation is not code: repository push hooks (worktree age, gates) do not apply.
if err=$(git push --no-verify -q origin "${sha}:refs/claims/${name}" 2>&1); then
  git update-ref "refs/claims/${name}" "$sha"
  exit 0
fi
# Taken only when the claim ref now exists remotely; any other refusal is not a collision.
if git ls-remote --exit-code origin "refs/claims/${name}" >/dev/null 2>&1; then exit 1; fi
echo "claim-ref: push for ${name} refused (not a collision):" >&2
printf '%s\n' "$err" >&2
exit 2
