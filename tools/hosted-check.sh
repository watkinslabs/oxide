#!/usr/bin/env bash
# Type-check workspace crates in feature isolation. With no arguments this is
# the complete integration sweep; --changed-file-list limits a branch gate to
# changed packages plus their workspace reverse-dependency closure.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"
cargo_bin="${OXIDE_CARGO:-$repo/tools/lane-cargo.sh}"
changed_file=""
if [ "${1:-}" = "--changed-file-list" ]; then
    changed_file="${2:?hosted-check: --changed-file-list requires a path}"
elif [ "$#" -ne 0 ]; then
    echo "usage: $0 [--changed-file-list PATH]" >&2
    exit 2
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
"$cargo_bin" metadata --format-version 1 >"$tmp/metadata.json"
if [ -n "$changed_file" ]; then
    crates="$(python3 tools/affected-packages.py --metadata "$tmp/metadata.json" \
        --changed-file-list "$changed_file")"
    scope="affected"
else
    crates="$(python3 - "$tmp/metadata.json" <<'PY'
import json,sys
m=json.load(open(sys.argv[1]))
members=set(m["workspace_members"])
print("\n".join(sorted(p["name"] for p in m["packages"] if p["id"] in members)))
PY
)"
    scope="all"
fi

count=0
failed=""
while IFS= read -r crate; do
    [ -n "$crate" ] || continue
    count=$((count + 1))
    if ! "$cargo_bin" check --quiet -p "$crate" >"$tmp/$crate.log" 2>&1; then
        failed="$failed $crate"
    fi
done <<<"$crates"

if [ -n "$failed" ]; then
    echo "hosted-check: FAIL — these crates do not type-check on their own:" >&2
    for crate in $failed; do
        echo "  --- cargo check -p $crate ---" >&2
        sed 's/^/  /' "$tmp/$crate.log" >&2
    done
    exit 1
fi

echo "hosted-check: PASS — $count $scope crates type-check in isolation"
