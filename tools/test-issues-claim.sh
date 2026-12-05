#!/usr/bin/env bash
# Two clones branched from the same main mint ledger ids and branch numbers:
# claims through tools/claim-ref.sh keep them distinct. Uses a throwaway bare
# origin only; never touches the real remote.
set -euo pipefail
repo_root=$(git rev-parse --show-toplevel)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t
unset ISSUES_LEDGER ISSUES_ARCHIVE ISSUES_CLAIM

git init -q --bare "$tmp/origin.git"
git init -q -b main "$tmp/seed"
mkdir -p "$tmp/seed/tools" "$tmp/seed/scratch/archive"
cp "$repo_root"/tools/{issues.sh,issues.py,claim-ref.sh,next-branch.sh} "$tmp/seed/tools/"
cat >"$tmp/seed/scratch/known_issues.md" <<'LEDGER'
# Known issues
**Live issue count: 1** — 1 `OPEN`.
| Id | Status | Class | Sev | Issue | Evidence | Owner |
|---|---|---|---|---|---|---|
| KI-0005 | OPEN | DEFECT | low | seed | seed | t |
LEDGER
: >"$tmp/seed/scratch/archive/fixed-issues.md"
git -C "$tmp/seed" add -A && git -C "$tmp/seed" commit -qm seed
git -C "$tmp/seed" push -q "$tmp/origin.git" main
git clone -q "$tmp/origin.git" "$tmp/a"
git clone -q "$tmp/origin.git" "$tmp/b"

add() { (cd "$1" && tools/issues.sh --add DEFECT low t "row from $1" ev); }

# Both clones stand on the same ledger (max KI-0005) and neither merges the other.
ida=$(add "$tmp/a")
idb=$(add "$tmp/b")
[ "$ida" = KI-0006 ] || { echo "FAIL: first claim $ida"; exit 1; }
[ "$idb" = KI-0007 ] || { echo "FAIL: second clone minted $idb (collision with $ida)"; exit 1; }
git -C "$tmp/origin.git" show-ref --verify -q refs/claims/KI-0006
git -C "$tmp/origin.git" show-ref --verify -q refs/claims/KI-0007

# Positive control: without claims the same race collides.
git clone -q "$tmp/origin.git" "$tmp/c"
git clone -q "$tmp/origin.git" "$tmp/d"
idc=$(cd "$tmp/c" && ISSUES_CLAIM=0 tools/issues.sh --add DEFECT low t x y)
idd=$(cd "$tmp/d" && ISSUES_CLAIM=0 tools/issues.sh --add DEFECT low t x y)
[ "$idc" = "$idd" ] || { echo "FAIL: control did not collide ($idc vs $idd)"; exit 1; }

# Branch counters still claim through the same owner.
na=$(cd "$tmp/a" && tools/next-branch.sh --claim B one 2>/dev/null | tail -1)
nb=$(cd "$tmp/b" && tools/next-branch.sh --claim B two 2>/dev/null | tail -1)
[ "${na%%-*}" != "${nb%%-*}" ] || { echo "FAIL: branch numbers collided ($na, $nb)"; exit 1; }

echo "issues-claim: PASS ($ida, $idb distinct; control collided at $idc; branches $na, $nb)"
