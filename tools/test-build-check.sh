#!/usr/bin/env bash
# Build the unified workspace test graph once, then build test targets in
# feature isolation. With no arguments the isolation sweep covers every
# workspace crate; --changed-file-list limits it to the affected closure.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." 2>/dev/null && pwd)" || {
    echo "test-build-check: source tree unavailable (worktree was removed or moved)" >&2
    exit 125
}
if [ ! -f "$repo/Cargo.toml" ]; then
    echo "test-build-check: source tree unavailable (Cargo.toml is missing)" >&2
    exit 125
fi
cd "$repo" || {
    echo "test-build-check: source tree unavailable (cannot enter worktree)" >&2
    exit 125
}
cargo_bin="${OXIDE_CARGO:-$repo/tools/lane-cargo.sh}"
changed_file=""
if [ "${1:-}" = "--changed-file-list" ]; then
    changed_file="${2:?test-build-check: --changed-file-list requires a path}"
elif [ "$#" -ne 0 ]; then
    echo "usage: $0 [--changed-file-list PATH]" >&2
    exit 2
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
"$cargo_bin" metadata --format-version 1 >"$tmp/metadata.json"
if ! "$cargo_bin" test --workspace --no-run --quiet >"$tmp/workspace.log" 2>&1; then
    echo "test-build-check: FAIL — unified workspace test graph does not build:" >&2
    sed 's/^/  /' "$tmp/workspace.log" >&2
    exit 1
fi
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
    if ! "$cargo_bin" test --no-run --quiet -p "$crate" >"$tmp/$crate.log" 2>&1; then
        failed="$failed $crate"
    fi
done <<<"$crates"

if [ -n "$failed" ]; then
    echo "test-build-check: FAIL — these crates' test targets do not build on their own:" >&2
    for crate in $failed; do
        echo "  --- cargo test --no-run -p $crate ---" >&2
        log="$tmp/$crate.log"
        if grep -q "couldn't create a temp dir" "$log" \
            && grep -Eq 'No such file or directory|os error 2' "$log"; then
            echo "  classification: infrastructure failure: target directory vanished" >&2
        else
            echo "  classification: compiler or test-target failure" >&2
        fi
        sed 's/^/  /' "$log" >&2
    done
    exit 1
fi

echo "test-build-check: PASS — workspace graph + $count $scope crates in isolation"
