# B3665 ready for integration; next canonical final-file/clone-tree ownership

First command: `cd /home/nd/oxide/kernel-B3657 && git status --short --branch`.

- User goal: complete dependable performant Linux-shaped ext4/VFS; no split ownership/hacks. Latest constraint: named targeted harnesses only, reuse unchanged evidence, no full testing per edit. No new worktrees/images.
- Active checkout /home/nd/oxide/kernel-B3657, branch B3665-filesystem-active-owner, base main67ec6cb8b (B3664 PR7726 merged/deleted). Production commit03a797527. Metadata needs commit/push/PR merge, fetch/verify, main FF, old branch cleanup, next branch atomically claimed in SAME checkout. /home/nd/oxide/kernel read-only main.
- CLAUDE authority; no fmt/stash/stage-all. Explicit named source manifest /tmp/oxide-B3665-source-manifest.txt (88 files). Author Chris Watkins <chris@watkinslabs.com>. User authorized retained-checkout hook bypass for manual targeted validation. Origin GitFoundry; gf client. Merge may succeed then cleanup hook exit7; verify server ancestry/tree before manual deletion.

## Implemented

- Move-only ActiveSuper: metadata Arc distinct from live filesystem use. Context and mount own independent active refs; typed get_tree results, documented legacy birth bridge, collision/exclusive loser release outside shared-super lock. Remove dead s_count shadow. Root dget/dput before active release.
- Native VFS fs::new_fs_context_file(fc,FileCred,make_dentry), is_fs_context_file, with_fs_context. Original File.private_data owns context; inode default fops prevents reopen from inheriting it. Syscalls430–433 retain original File full operation, preserve admission/copy-in ordering, pass actual opener credentials before backend init. fspick initializes native ops and cleaned contexts reinitialize them.
- Mount base use and external pins balance through logical retirement, independent of observer Arc. Anonymous publication/graft/dissolve serialized, detached trees move-only RAII, logical s_mounts unlink. Final cleanup task_work or one embedded delayed list serviced by existing pool reserved node; no ring rejection inline teardown. Hosted same pending list explicitly drained.
- Shared workqueue FIFO admits preallocated StaticWork without capacity charge, coalesces pending, rearms running without concurrent invocation, evacuates offline pool. Existing arbitrary64-worker ceiling KI1051 remains.
- Exit releases exe and namespace owners after MM/files, then drains/closes task work before parent notification; nproc uncharge precedes user namespace release. No new reaper/registry.
- Removed dead MountObjectInode::new_realized and competing move/setattr state (zero production callers); clone-tree inode representation still exists and is KI1062.

## Verification — do not repeat unchanged

All logs /home/nd/ai/ext4-current/.
- Exactly24 native PASS: B3665-lifecycle-green.log12; workqueue-green3; task-work-green1; context-file-green1; keyed-green1; anon-graft-green1; mount-dispatch-green5. Old-source FsContext3 failures and mount2 failures first reproduced (B3665-fs-context-red.log, mount-red.log).
- x86 and ARM actual target check PASS: B3665-{x86,arm}-check.log, ~20s each. Only inherited ARM059_execve unused MmuOps warning. No release/guest/persistence/perf rerun for this cohort; prior B3664 guest results are not qualification of changed code.
- git diff --check and changed Rust file cap pass. Global spec-lint all has preexisting debt; ratchet55 above-baseline keys on both canonical main and candidate, NO candidate key-count increase. B3665-{main-spec-ratchet,spec-ratchet,spec-lint}.log; cite KI0021. Comment-only complexity fixes after checks need no recompile.
- Fixed ledger rows1042/1043/1060/1061/1065 reference03a797527. Remaining new findings1059/1062/1063/1064/1066/1067 OPEN; no complete compatibility/performance claim.

## Next structural repair — designs verified, no source edits

- KI1063: generic File last Arc drop invokes backend release/dput/iput synchronously, violating arbitrary final-put context. Stable File address MUST survive deferred cleanup: OFD/flock/FUSE/9p key it. Locks proposes logical FileRef/WeakFile handle owning one private stable Arc<File>; last handle passes actual original description to task_work/embedded fallback via same reserved pool. Weak logical observers fail after final put. Ordinary close syscall uses consuming sync final-put after flush; internal close stays deferred. Do NOT relocate File body to substitute address. Reserve callback at creation, no allocation in final IRQ put. Interrupt/kthread/closed-task fallback explicit. ~276 files mention Arc/Weak<File>; inventory by semantic owner, no blind global code changes. Minimal RED: final logical put while holding lock release callback needs; weak promotion refused, drain unlocked, original identity and one release proven.
- KI1062/1064/1066: replace cloned-tree inode/vector fd with REAL anonymous Mount tree + existing O_PATH/NEED_UNMOUNT/MountPin. Clone root is walked dentry, not src.mnt_root. No source namespace strong owner; correct origin eligibility. Whole source+propagation reservation before mutation; failed graft leaves original fd tree and IDs reusable, no partial success. One canonical tree walk/setattr transaction for attached and anonymous. Pre-File failure guard dissolves published anon. Remove MountObjectInode and private move/setattr vector arms after migration. Native REDs: room for root but not child => ENOSPC, unchanged IDs/retry; subdirectory-root path lookup; source namespace finalizes while clone survives; dup-close after move keeps graft.
- KI1067: mntns reservation reserve CAS but commit/Drop load/store pending can lose updates; pending decreases before live increases. One canonical transaction over live+pending for ALL reserve/commit/abort/detach callers; atomic subtraction alone insufficient.
- KI1059: VfsPath/task cwd/root only numeric mount IDs, unlike existing File MountPin. Must map all path owner producers before typed migration.
- Existing agents locks/blockio/armcache idle with exclusive ownership history; no fresh trees. All implementation frozen03a. Ask agents for existing read-only findings rather than duplicating work.

## Runtime reuse / old outstanding evidence

- All VMs stopped. Native CARGO_TARGET_DIR=/home/nd/ai/parity-housekeeping/host, TMPDIR=/home/nd/ai/ext4-current/native-tmp. xtask host/debug/xtask with CARGO_MANIFEST_DIR physical checkout/tools/xtask; kernel --arch x86_64/aarch64 --id mm-x/mm-a --features kmain/debug-umh [--check]. Serialize arches.
- Existing guest profiles b3657-c9-gx/ga,4GiB2CPU; stage existing ELF/Image+ISO only, no disk copies. DISPLAY=:0 GDK_BACKEND=x11; GDB21681/2; UART/QMP /tmp/oxide-current.* and /tmp/oxide-arm-current.*. UART helper /tmp/oxide-send-command.py is socket-only; NEVER host Nautilus. ARM actual nativegpu0 screenshot via tools/notepad_qmp.QmpTransactions.screendump, default GTK console KI1019.
- B3664 source1c41 passed shared exit-mm probe Linux/x86/ARM; x86 normal shutdown checker0 root/home (homeRECOVER1 KI1037). ARM native GPU GNOME/Nautilus '/', launcher143 before final poweroff; old6root/31home zero-dtime checker4 findings unchanged KI1036. Host660s signal probe completed no signal; senderKI1025 unknown. No new runtime proof.
- Other open work1033–1037,1044–1048,1051–1056,1058. Current matrix scratch/C1583-ext4-compatibility.md; upstream inventory350KUnit/71ext4/809generic unchanged, mostly unqualified. General maturity goal remains active.
