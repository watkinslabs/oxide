# B3674 stripe contract coverage — active

First command: `cd /home/nd/oxide/kernel-B3657 && git status --short --branch`.

- Main50c526076 includes PR7736/source8e24ef37c borrowed checkpoint/latest and owned request payload transfers. 72 focused passes, both kernel checks pass; KI1103 baseline fresh-write stripe assertion fails unchanged. No new guest/full suite or timing claim.
- Fresh B3674-ext4-stripe-contract-coverage, same checkout; B3673 refs deleted. KI1103 claimed; KI1093 transfer retained. scratch/ext4.md sole execution plan.
- Verified reference7.2-rc4 exact stripe-sized goal must align, larger normalized free goal may be unaligned. Existing balloc/tests/bitmap.rs pins exact versus larger. Integration has exact fallocate preference; fresh write normalizes a PA and cannot demand absolute alignment. Reconcile test to persistence+append/PA behavior, preserve exact allocation coverage; no production policy change to satisfy stale assertion.
- Root sole builder/integrator; no new worktrees or disk copies. Main checkout unrelated userspace/probes/Cargo.lock edit remains. Tests CARGO_TARGET_DIR=/home/nd/ai/parity-housekeeping/host TMPDIR=/home/nd/ai/ext4-current/native-tmp. CLAUDE.md source of truth.
- Full journal pre-mutation credits, extension/restart, completion reservation and caller lock migration remain open KI1093; prior handle unification is not a complete admission engine.

- Source4692bc37c closes KI1103; mount-option25+actual goal unit1PASS. Test-only source: no repeated kernel rebuild. Tests split under500lines. No guest/fullsuite/timing claim. Merge then fresh branch continuing KI1093 full pre-mutation admission under existing unified handles/transaction buffer owners.
