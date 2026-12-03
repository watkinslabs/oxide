#!/usr/bin/env bash
# Claim handoff controls use only an isolated temporary ledger.
set -euo pipefail
repo_root=$(git rev-parse --show-toplevel)
tool=${ISSUES_TOOL:-"$repo_root/tools/issues.sh"}
task_tmp=$(mktemp -d)
trap 'rm -rf "$task_tmp"' EXIT
export ISSUES_LEDGER="$task_tmp/known.md" ISSUES_ARCHIVE="$task_tmp/fixed.md"
cat >"$ISSUES_LEDGER" <<'LEDGER'
# Known issues
**Live issue count: 2** — 1 `OPEN`, 1 `IN-PROGRESS`.
| Id | Status | Class | Sev | Issue | Evidence | Owner |
|---|---|---|---|---|---|---|
| KI-1098 | IN-PROGRESS B3669 | DEFECT | high | [CLAIMED B3669 2026-11-30] retained resource | unchanged evidence | ext4 |
| KI-1099 | OPEN | PERF | med | unclaimed | other evidence | ext4 |
LEDGER
: >"$ISSUES_ARCHIVE"
cp "$ISSUES_LEDGER" "$task_tmp/original"
# Mismatched expectation and non-active status cannot mutate anything.
! "$tool" --transfer-claim KI-1098 B1 B3670 2>/dev/null
cmp "$ISSUES_LEDGER" "$task_tmp/original"
! "$tool" --transfer-claim KI-1099 B3669 B3670 2>/dev/null
cmp "$ISSUES_LEDGER" "$task_tmp/original"
! "$tool" --transfer-claim KI-1098 B3669 'bad|branch' 2>/dev/null
cmp "$ISSUES_LEDGER" "$task_tmp/original"
"$tool" --transfer-claim KI-1098 B3669 B3670
"$tool" --check
python3 - "$ISSUES_LEDGER" "$repo_root/tools" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
import issues
_, rows = issues.load(sys.argv[1])
_, row = issues.find(rows, 'KI-1098')
assert row[1] == 'IN-PROGRESS B3670'
assert row[4].count('[CLAIMED ') == 1
assert row[4].startswith('[CLAIMED B3670 ')
assert row[4].endswith('] retained resource')
assert row[5:] == ['unchanged evidence', 'ext4']
PY
cp "$ISSUES_LEDGER" "$task_tmp/transferred"
# Stale old->new retries fail; explicit same-owner no-op preserves bytes/date.
! "$tool" --transfer-claim KI-1098 B3669 B3670 2>/dev/null
cmp "$ISSUES_LEDGER" "$task_tmp/transferred"
"$tool" --transfer-claim KI-1098 B3670 B3670
cmp "$ISSUES_LEDGER" "$task_tmp/transferred"
# Release is compare-and-set too: stale and OPEN expectations preserve bytes.
! "$tool" --release-claim KI-1098 B3669 2>/dev/null
cmp "$ISSUES_LEDGER" "$task_tmp/transferred"
! "$tool" --release-claim KI-1099 B3670 2>/dev/null
cmp "$ISSUES_LEDGER" "$task_tmp/transferred"
"$tool" --release-claim KI-1098 B3670
"$tool" --check
python3 - "$ISSUES_LEDGER" "$repo_root/tools" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
import issues
_, rows = issues.load(sys.argv[1])
_, row = issues.find(rows, 'KI-1098')
assert row[1] == 'OPEN'
assert '[CLAIMED ' not in row[4]
assert row[4] == 'retained resource'
assert row[5:] == ['unchanged evidence', 'ext4']
PY
cp "$ISSUES_LEDGER" "$task_tmp/released"
! "$tool" --release-claim KI-1098 B3670 2>/dev/null
cmp "$ISSUES_LEDGER" "$task_tmp/released"
! "$tool" --transfer-claim KI-1098 B3670 B3671 2>/dev/null
cmp "$ISSUES_LEDGER" "$task_tmp/released"
# A second marker is an invalid handoff input, not permission to normalize it.
python3 - "$ISSUES_LEDGER" <<'PY'
import sys
path = sys.argv[1]
s = open(path).read().replace('| KI-1098 | OPEN ', '| KI-1098 | IN-PROGRESS B3670 ')
s = s.replace('retained resource', '[CLAIMED B3670 2026-11-30] [CLAIMED B3670 2026-11-30] retained resource')
open(path, 'w').write(s)
PY
cp "$ISSUES_LEDGER" "$task_tmp/malformed"
! "$tool" --transfer-claim KI-1098 B3670 B3671 2>/dev/null
cmp "$ISSUES_LEDGER" "$task_tmp/malformed"
! "$tool" --release-claim KI-1098 B3670 2>/dev/null
cmp "$ISSUES_LEDGER" "$task_tmp/malformed"
echo 'issue claim transfer: all controls pass'
