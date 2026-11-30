# Unified filesystem repair integration

First command `git status --short` in /home/nd/oxide/kernel-B3657.
Canonical origin/main8314fc099 merged PR7720; production candidate bf5cee9ce. Current B3659-vfs-directory-lifecycle starts from that exact main. Only main/current branches, two worktrees; no new copies.
User requires targeted checks only. Do not repeat full suites or unchanged builds.
KI1011 c8c8dcd17 and KI1012 6f65dbf44 committed; agents frozen. 25 focused VFS/ext4/tmpfs cases pass. New matched descriptor probe: Linux22/22, old x86 four failures, new x86 and ARM22/22 each. Both B3659 release builds pass. No full suite reruns. Logs external B3659-*; kernel hashes B3659-kernels.sha256.
Root owns integration, ledger, runtime and PRs.

## Source and proof

All production implementations committed. Latest module moves preserve bodies/APIs and bring touched files below500 lines. Agents idle/frozen; no separate agent branches/worktrees.
Core d8d54f634 includes explicit x86/ARM frames, task-owned recursion, fallible map_at and prepared page tables, CPU clockevent bringup and race-free idle.
Filesystem4628f94dd includes physical/quota delayed admission, prepared allocation/extent/indirect publication, freeze/shutdown markers, bounded full/fast-log recovery and directory final-eviction ownership. Raw/live directory size distinction fixed and native41/41green.
VFS3de9b716c retains real mount pins and mount-only writer access through final close; serializes readonly backend transition across attached/detached aliases. Freeze remains operation-scoped. VFS71+ext4 remount10 checks, root18File checks passed.
Module cleanup e01a20991 passed allocator76, core62 and ext4 directory462unit+16image. Old Notepad static harness failure KI0486/KI0574 remains pre-existing; relocated mapping assertions pass.

## Critical ARM boot repair

Old probe had completed4KiB blockread: IoWait.done1, queue0avail/used/seen55,pending0. kernel_init queued onCPU0; bothCPUsidle. CPU0PPI27 disabled but pending, CNTV_CTL5; CPU1enabled. BSP timer enabled only after spawningPID1, too late for ELFinterpreter I/O wait. Canonical perCPU clockevent now initialized before sleepable boot work; no smoke-owned timer setup. Idle masks before final need_resched check and ARM WFI, enables handler delivery after wake.
Clockevent release builds bothPASS, logs /home/nd/ai/ext4-current/clockevent-{x86,arm}.log. ARMheadlessserviceprobe completed0, two serviceversions+hashes,100process launches,namespace fork,100file/link/rename/cmp+sync. ARMrootpostprobe e2fsck-fn0. Logs arm-clockevent-service-probe.log and arm-root-post-clockevent-probe.fsck. Latest merged candidate builds/probes supersede this earlier proof; see below.
Final bf5 release builds both PASS, hashes merge-kernels.sha256. Both service probes completed0. Full integration already completed: ext4 1080pass/9ignored, VFS1967pass/1ignored; final-native-summary.json. Do not rerun suites.

## Runtime inputs

Reuse target/builds/mm-{x,a} kernel outputs and b3657-c9-{gx,ga} guest stages/images. Both4GiB2CPU. ARM RAM physical1..5GiB,3930812KiB usable.
X86 stage restored desktop and rebuilt ISO only; ARM stage still service-probe init. Originals /home/nd/ai/ext4-current/desktop{,-arm}-grub.cfg.
One artifact workspace /home/nd/ai/ext4-current. No extra disk clones/worktrees. Preserve text before deleting stopped runner disk images and reuse workspace.
Final paired039/471/755: Linux4/0/2sec, Oxide8/4/2sec. Whole-second resolution; no ratio for zero or syscall parity claim. All30 unique original cases attempted pass both systems. Logs merge-paired-{linux,oxide}.log.
Live x86 QEMU: existing b3657-c9-gx4GiB2CPU, bf5 ELF, QMP /tmp/oxide-current.qmp, GDB21681. Verify process before assuming live. Serial target/boot-logs/x86_64-20261130-020322.log. GNOME visibly rendered, Nautilus opened VM root without crash; screenshots desktop-current.png, nautilus-root.png external. Home/Firefox responsiveness still to check. Use QMP keyboard, never host Nautilus. Never fsck active disks.
X86 root and ARMroot baselines repaired/checked offline before probes; do not infer historical corruption cause without proof. Linuxreadonly samex86image ran both serviceELFs successfully.

## Remaining full-goal work

Matrix scratch/C1583-ext4-compatibility.md +casesCSV remains sole coverage authority:350KUnit14direct11adapted15partial310unmapped;71ext4fstests10passes61unrun;809generic20passes789unrun. All71ext4nativecontracts planned, not qualified.
KI1004/1007 generic shared-journal caller migration stillopen: Linux handles do not promise per-operation metadata rewind. Current allocator/writeback owners preserve partial progress; create/whiteout/exchange/xattr callers stillneed correct failure ownership before obsolete generic undo removal. FC replay qualifies threepartial registrations; writer and Linux-produced directory commit proof remainopen.
KI1011 public fallocate on legacy nonextent inode wrongly succeeds; internal legacy allocation mustremain. KI1012 generic S_DEAD neverpublished; readdir_dots mustcheck before synthetic entries. Linuxhost rawgetdents64 afterrmdir returnsENOENT; libc enumeration hides it asEOF; createatENOENT,nlink0. Host result linux-dead-directory-contract.json. Root owns next genericVFSrepair aftermainmerge.
Active persistent goal complete Linux-shaped ext4/VFS maturity and performance. Do not mark achieved from this batch or desktop boot. User authorizes explicit checks skips to avoid redundancy and requires merged cohorts/fresh baselines/no duplicate work.

## Immediate next work

Finish B3659 PR merge, fetch canonical main, reuse checkout for fresh claimed branch. KI1014 concrete ARM ABI mismatch: VFS types.rs uses x86 O_DIRECTORY/O_NOFOLLOW/O_DIRECT/O_LARGEFILE/O_TMPFILE; syscall open_flags.rs separately fixes only NOFOLLOW, handle_policy/decode.rs and file/mode.rs repeat x86 constants. Reference confirms ARM directory=1<<14,nofollow=1<<15,direct=1<<16,largefile=1<<17. Unify one architecture-aware owner and consumers; targeted open/GETFL/SETFL/TMPFILE controls on both. Do not patch ext4.
KI1013 overlay upper/workdir raw mutation bypass requires real parent/victim identity and canonical generic locks; no second overlay policy. KI1015 ARM shutdown stalled after sendingSIGTERM; raw registers captured but matching oldELF was overwritten. Do not overwrite live matching mm-a/mm-x ELF in future. Current candidate kernels6f65 production, mm-x/mm-a, both live GUI guests; verify PIDs/QMP. Current ARM log aarch64-20261130-021533.log, x86log x86_64-20261130-021226.log. Earlier ARM GNOME and Nautilus root visibly worked. Current ARM descriptor probe passes during desktop startup.
Baseline x86 forced/early shutdown left pending journal/orphan state (B3659-x86-baseline-{root,home}.fsck exit4 with recovery skipped); no host repair was applied. New candidate mounted those images and passed descriptor probe. Verify recovery/persistence after a genuinely completed shutdown; do not call dirty read-only fsck a proven corruption cause.
