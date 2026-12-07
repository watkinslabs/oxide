#!/usr/bin/env bash
# Focused RED/GREEN control for test-build-check's first-pass diagnostics.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"

cat >"$tmp/bin/cargo" <<'EOF'
#!/usr/bin/env bash
set -eu
if [ "${1:-}" = metadata ]; then
    root="$(pwd)"
    printf '%s\n' "{\"workspace_root\":\"$root\",\"workspace_members\":[\"fixture\"],\"packages\":[{\"id\":\"fixture\",\"name\":\"diagnostic-fixture\",\"manifest_path\":\"$root/Cargo.toml\"}],\"resolve\":{\"nodes\":[{\"id\":\"fixture\",\"deps\":[]}]}}"
    exit 0
fi
if [ "${2:-}" = --workspace ]; then
    printf '%s\n' workspace >"$FAKE_WORKSPACE_RAN"
    exit 0
fi
if [ "${1:-}" = test ]; then
    echo "error: couldn't create a temp dir: No such file or directory (os error 2)" >&2
    exit 1
fi
exit 0
EOF
chmod +x "$tmp/bin/cargo"

set +e
output="$(PATH="$tmp/bin:$PATH" OXIDE_CARGO="$tmp/bin/cargo" \
    FAKE_WORKSPACE_RAN="$tmp/workspace-ran" "$root/tools/test-build-check.sh" 2>&1)"
status=$?
set -e

[ "$status" -ne 0 ] || {
    echo "test-build-check-selftest: expected the first pass to fail" >&2
    exit 1
}
case "$output" in
    *"couldn't create a temp dir"*) ;;
    *)
        echo "test-build-check-selftest: original diagnostic was lost" >&2
        printf '%s\n' "$output" >&2
        exit 1
        ;;
esac
case "$output" in
    *"infrastructure failure: target directory vanished"*) ;;
    *)
        echo "test-build-check-selftest: vanished target directory was not classified" >&2
        printf '%s\n' "$output" >&2
        exit 1
        ;;
esac

grep -Fq 'source tree unavailable' "$root/tools/test-build-check.sh" || {
    echo "test-build-check-selftest: missing deleted-worktree diagnostic" >&2
    exit 1
}

[ -f "$tmp/workspace-ran" ] || {
    echo "test-build-check-selftest: workspace graph did not run first" >&2
    exit 1
}

echo "test-build-check-selftest: PASS"
