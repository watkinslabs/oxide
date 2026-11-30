# B3672 checkpoint journal reader ownership — active

First command: `cd /home/nd/oxide/kernel-B3657 && git status --short --branch`.

- Goal: unified Linux-shaped ext4/VFS, no hacks, focused checks, merge/rebranch small cohorts. Root sole builder/integrator; no new worktrees or disk copies.
- Main40c2460ea includes PR7734/source47ad3753d: actual immediate/batch handle owner, 67 focused passes, both kernel target checks. No new guest/full suite. Finished B3671 local/remote refs deleted.
- B3672 starts exact origin/main40c2460ea. KI1093 claim transferred via guarded CLI. Full credits, extension/restart and completion reservation remain incomplete; scratch/ext4.md is sole execution plan.
- Current scope: checkpoint pass uses one journal inode map/parsed header under existing transaction gate, preserving dirty-record check before home writes and barrier before clean marker. No persistent cache, no changed admission policy.
- Main checkout /home/nd/oxide/kernel has unrelated userspace/probes/Cargo.lock edit; preserve. Working checkout /home/nd/oxide/kernel-B3657.
- Test environment CARGO_TARGET_DIR=/home/nd/ai/parity-housekeeping/host TMPDIR=/home/nd/ai/ext4-current/native-tmp. No formatters/stash/stage-all. Author Chris Watkins <chris@watkinslabs.com>.
- Reference /home/nd/oxide/reference version7.2-rc4 verified. CLAUDE.md source of truth; deliverable-discipline applied. No agent source work active.

- B3672 sourced593e3cc3 closes KI1100. Focused39PASS: reader1+journal22+fsync16, both kernel checksPASS. Baseline readcountRED3 versus2; restoredGREEN. Logs /home/nd/ai/ext4-current/B3672-checkpoint-{before,restored,integration}.log and B3672-kernel-{arch}.log. No newguest/fullsuite or matched latency result. Merge then rebranch; next concrete copy removal: checkpoint coalescing clones each old payload before replacement, then writer copies latest again. Borrow retained checkpoint images through existing shared target writer; preserve request validation and error ownership.
