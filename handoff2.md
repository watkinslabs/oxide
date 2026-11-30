# Unified filesystem repair integration

First command `git status --short` in /home/nd/oxide/kernel-B3657.
Canonical remote origin is GitFoundry. main tracks origin/main. GitHub is mirror only.
Only local branches main and B3658-ext4-correctness; only worktrees main + current.
Main9ec8271ce, active production e01a20991, earlier pushed3de9b716c. Pending docs/tools commit and final verification before PR merge. No new feature edits until merge and new branch from fetched main.

## Source and proof

All production implementations committed. Latest module moves preserve bodies/APIs and bring touched files below500 lines. Agents idle/frozen; no separate agent branches/worktrees.
Core d8d54f634 includes explicit x86/ARM frames, task-owned recursion, fallible map_at and prepared page tables, CPU clockevent bringup and race-free idle.
Filesystem4628f94dd includes physical/quota delayed admission, prepared allocation/extent/indirect publication, freeze/shutdown markers, bounded full/fast-log recovery and directory final-eviction ownership. Raw/live directory size distinction fixed and native41/41green.
VFS3de9b716c retains real mount pins and mount-only writer access through final close; serializes readonly backend transition across attached/detached aliases. Freeze remains operation-scoped. VFS71+ext4 remount10 checks, root18File checks passed.
Module cleanup e01a20991 passed allocator76, core62 and ext4 directory462unit+16image. Old Notepad static harness failure KI0486/KI0574 remains pre-existing; relocated mapping assertions pass.

## Critical ARM boot repair

Old probe had completed4KiB blockread: IoWait.done1, queue0avail/used/seen55,pending0. kernel_init queued onCPU0; bothCPUsidle. CPU0PPI27 disabled but pending, CNTV_CTL5; CPU1enabled. BSP timer enabled only after spawningPID1, too late for ELFinterpreter I/O wait. Canonical perCPU clockevent now initialized before sleepable boot work; no smoke-owned timer setup. Idle masks before final need_resched check and ARM WFI, enables handler delivery after wake.
Clockevent release builds bothPASS, logs /home/nd/ai/ext4-current/clockevent-{x86,arm}.log. ARMheadlessserviceprobe completed0, two serviceversions+hashes,100process launches,namespace fork,100file/link/rename/cmp+sync. ARMrootpostprobe e2fsck-fn0. Logs arm-clockevent-service-probe.log and arm-root-post-clockevent-probe.fsck. No QEMU running.
That ELF predates final raw-directory-size correction and module moves. Build final source once on both arches, run same probe and paired cases, then merge. Do not overclaim final artifact match from earlier proof.

## Runtime inputs

Reuse target/builds/mm-{x,a} kernel outputs and b3657-c9-{gx,ga} guest stages/images. Both4GiB2CPU. ARM RAM physical1..5GiB,3930812KiB usable.
Both stage GRUB configs currently service-probe init, NOT desktop. Originals /home/nd/ai/ext4-current/desktop{,-arm}-grub.cfg.
One artifact workspace /home/nd/ai/ext4-current. No extra disk clones/worktrees. Preserve text before deleting stopped runner disk images and reuse workspace.
PairedLinux30/30 and earlier frozenx86Oxide30/30 original guest cases pass.0399s,4714s,7552s vsLinux4/1/2; old471520s. Whole-second values not syscall parity. Isolated039repeat10s and host scratch e2fsck0. history/batch4-oxide retains three-case output; current oxide retains039-only output/disks. input hashes now copied per run by run.sh.
X86 root and ARMroot baselines repaired/checked offline before probes; do not infer historical corruption cause without proof. Linuxreadonly samex86image ran both serviceELFs successfully.

## Remaining full-goal work

Matrix scratch/C1583-ext4-compatibility.md +casesCSV remains sole coverage authority:350KUnit14direct11adapted15partial310unmapped;71ext4fstests10passes61unrun;809generic20passes789unrun. All71ext4nativecontracts planned, not qualified.
KI1004/1007 generic shared-journal caller migration stillopen: Linux handles do not promise per-operation metadata rewind. Current allocator/writeback owners preserve partial progress; create/whiteout/exchange/xattr callers stillneed correct failure ownership before obsolete generic undo removal. FC replay qualifies threepartial registrations; writer and Linux-produced directory commit proof remainopen.
KI1011 public fallocate on legacy nonextent inode wrongly succeeds; internal legacy allocation mustremain. KI1012 generic S_DEAD neverpublished; readdir_dots mustcheck before synthetic entries. Linuxhost rawgetdents64 afterrmdir returnsENOENT; libc enumeration hides it asEOF; createatENOENT,nlink0. Host result linux-dead-directory-contract.json. Root owns next genericVFSrepair aftermainmerge.
Active persistent goal complete Linux-shaped ext4/VFS maturity and performance. Do not mark achieved from this batch or desktop boot. User authorizes explicit checks skips to avoid redundancy and requires merged cohorts/fresh baselines/no duplicate work.
