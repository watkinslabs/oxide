# B3673 borrowed checkpoint images — active

First command: `cd /home/nd/oxide/kernel-B3657 && git status --short --branch`.

- Main01bcc39e6 includes PR7735/source d593e3cc3: one checkpoint journal view, 39 focused checks and both kernel checks pass. No new guest/full suite. B3672 local/remote refs deleted.
- Fresh branch B3673-ext4-checkpoint-borrowed-images from exact main, same checkout; KI1093 claim transferred via CLI. Full admission/credits/restart/completion reservation remain open in scratch/ext4.md.
- Current scope: eliminate checkpoint payload cloning before same-LBA deduplication. Borrow latest StagedBlock from retained pending owner through existing shared request coalescer; no parallel write path or shadow state. Preserve all-before-write validation, target ordering, durability, pending restoration and retirement.
- Root sole builder/integrator; no agent source activity. No new worktrees/disks. Main checkout unrelated userspace/probes/Cargo.lock edit must remain.
- Test env CARGO_TARGET_DIR=/home/nd/ai/parity-housekeeping/host TMPDIR=/home/nd/ai/ext4-current/native-tmp. Reference /home/nd/oxide/reference 7.2-rc4; CLAUDE.md rules, deliverable-discipline skill.

- Source8e24ef37c closes KI1101/1102. Units10+journal22+fsync16+mount24PASS =72; mount fresh-write stripe assertion fails unchanged baseline main01bcc39e6 (KI1103 COVERAGE), verified goal-first normalization contract permits it. Both kernel checksPASS. No newguest/fullsuite or matched timing. Logs B3673-{copy-before,copy-restored,journal-owned,copy-integration,stripe-baseline,kernel-x86_64,kernel-aarch64}.log under /home/nd/ai/ext4-current. Merge this cohort, then fresh branch for KI1103 test reconciliation; retain KI1093 full credit gap.
