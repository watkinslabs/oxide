# Filesystem integration

First command: `git status --short` in /home/nd/oxide/kernel-B3657.
Canonical origin GitFoundry; main c391cda31 merged PR7721. Current B3660-architecture-open-flags starts there; production b9767d05a pushed. Only main/current branches, two retained worktrees; no new disk copies.
User requires targeted checks only, no full suites or repeated unchanged builds. Agents frozen, no divergent branches. Root owns integration/runtime/ledger.

## Current result and next command

Finish B3660 PR merge, fetch canonical main, reuse checkout for fresh claimed branch. KI1014 fixed: one VFS architecture-native OpenFlags owner, syscall normalization/handle decoding/F_GETFL/F_SETFL consume it. Old ARM probe failed9/14; new x86 and ARM14/14; Linux x86 control14/14. Native open ladder19, setfl6, flag bits4 pass. Both release builds pass once. No Linux ARM control run for this batch. External B3660-* logs/JSON/hashes.
Next critical issue KI1015: ARM desktop shutdown stalls after systemd-shutdown sends SIGTERM to remaining processes. Reproduce with matching current ELF, diagnose actual PID1/task/lock state. Previous bf5 raw registers lacked matching ELF; prior B3659 ELF retained external live-arm.elf, but current runtime uses b976 mm-a ELF. Never overwrite live matching ELF during next build.
KI1013: overlay upper/workdir mutations bypass generic VFS victim lifetime/topology locking through raw inode calls. Migrate real parent/victim identities into one generic owner; no overlay-specific policy duplicate.

## Current VMs

Both4GiB2CPU, existing profiles b3657-c9-gx and ga. Reused root/home images. Current release kernel b976: target/builds/mm-{x,a}; hashes external B3660-kernels.sha256. Both stages desktop GRUB.
X86 QMP /tmp/oxide-current.qmp, UART .uart, GDB21681, launch session18932. ARM QMP /tmp/oxide-arm-current.qmp, UART .uart, GDB21682, session56930. Verify actual processes before assuming live. Logs target/boot-logs/{x86_64,aarch64}-20261130-022940.log. ARM TCG, x86 KVM. Probe ran in serial debug shell; keyboard GUI tests use QMP, never host Nautilus.
Earlier merged baseline visibly reached GNOME/Nautilus root on both, root+home and responsive Firefox on x86. Current flags probe passes both during normal desktop boot. No complete desktop qualification implied.
Baseline x86 early shutdown left pending journal/orphan state (B3659-x86-baseline-{root,home}.fsck exit4, journal recovery skipped). No host repair applied. New kernels mounted images and passed descriptor probes. Verify persistence after genuinely completed shutdown; dirty read-only fsck alone does not attribute corruption.

## Merged proof

PR7720 main8314fc099: prior integration ext41080pass/9ignored, VFS1967pass/1ignored. Both service probes completed0. Do not rerun suites. Final paired039/471/755: Linux4/0/2sec, Oxide8/4/2sec, whole-second precision. All30 unique original cases attempted passed Linux+x86Oxide. Current external workspace /home/nd/ai/ext4-current.
PR7721 mainc391cda31: KI1011 public nonextent preallocation EOPNOTSUPP; internal buffered/DAX allocation retained, DAX runtime unverified. KI1012 canonical S_DEAD and per-superblock cross-parent rename/ancestry locking. 25focused native checks pass; unchanged descriptor probe Linux22/22, newx86/ARM22/22, oldx86fourfailures. Kernel hashes B3659-kernels.sha256.
ARM boot stall root cause disabled BSP timer PPI27 before sleepable ELF I/O; canonical perCPU clockevent and masked final idle check merged, no CPU-specific workaround.
Mount pins/writer lifetime, alias RO serialization, operation-scoped freeze, delayed physical/quota admission, prepared metadata publication, bounded full/fast-log recovery, directory orphan/final-eviction lifetime merged. Superseded whole-handle undo still needs caller migration/removal.

## Full goal remains active

Sole coverage authority scratch/C1583-ext4-compatibility.md and C1583-ext4-cases.csv:350KUnit14direct11adapted15partial310unmapped;71ext4fstests10pass61unrun;809generic20pass789unrun. Most untested. Do not count native regressions as upstream registrations.
KI1004/1007 shared-journal migration: create/whiteout/exchange/xattr error ownership before generic undo removal. Fast-commit writer and directory commit proof missing. Broader VfsPath mount lifetime needs caller evidence. Full syscall cost/performance goal open.
Do not mark maturity achieved from this batch or desktop boot. Keep merged cohorts, fresh baselines, unified ownership, measured performance, no copied upstream implementation.
