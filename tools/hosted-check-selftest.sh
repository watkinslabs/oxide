#!/usr/bin/env bash
# RED control: an affected crate's isolated host failure must fail the gate.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cat >"$tmp/cargo" <<'EOF'
#!/usr/bin/env bash
set -eu
if [ "${1:-}" = metadata ]; then
    root="$(pwd)"
    printf '%s\n' "{\"workspace_root\":\"$root\",\"workspace_members\":[\"fixture\"],\"packages\":[{\"id\":\"fixture\",\"name\":\"diagnostic-fixture\",\"manifest_path\":\"$root/Cargo.toml\"}],\"resolve\":{\"nodes\":[{\"id\":\"fixture\",\"deps\":[]}]}}"
    exit 0
fi
echo "error: planted affected-crate failure" >&2
exit 1
EOF
chmod +x "$tmp/cargo"
printf '%s\n' tools/hosted-check.sh >"$tmp/changed"

set +e
output="$(OXIDE_CARGO="$tmp/cargo" "$root/tools/hosted-check.sh" \
    --changed-file-list "$tmp/changed" 2>&1)"
status=$?
set -e
[ "$status" -ne 0 ] || { echo "hosted-check-selftest: planted failure passed" >&2; exit 1; }
case "$output" in
    *"planted affected-crate failure"*) ;;
    *) echo "hosted-check-selftest: compiler diagnostic was lost" >&2; exit 1 ;;
esac
echo "hosted-check-selftest: PASS"
