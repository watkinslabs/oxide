# B3664: finish group lifetime repair, then final integration

First command: `cd /home/nd/oxide/kernel-B3657 && git status --short --branch`.

- Active goal: ext4/VFS maturity, Linux-shaped owners and locking; dependable OS. User explicitly forbids full-suite reruns per edit. Run only named harness cases; final guest verification after combined source is ready.
- Work ONLY in `/home/nd/oxide/kernel-B3657`; `/home/nd/oxide/kernel` is read-only main. CLAUDE.md is policy. No fmt, stashes, new worktrees or image copies. Explicit path manifests for staging. Integration owner alone commits/pushes/merges.
- Main `41b15e590`; sole feature branch `B3664-process-exit-mm-lifecycle`. Source commit `f273acd57` pushed; claim commit `d2b6d089c` adds KI-1057. No PR/merge yet. Default worktree guard falsely rejects retained checkout; user previously authorized hook bypass for manual validation. GitFoundry origin; use gf.
- Group repair cf5606799 pushed,10 focused cases + both target checks passed. Later actual VFS-lock control found immediate zero-user physical retirement under parent inode rwsem: new RED reproduced it, final5 lifecycle cases PASS after always-deferred physical removal. Current final delta: membership.rs + cgroup/tests.rs + root metadata. All VMs stopped. cf560 x86 release built but NOT boot-qualified; rebuild final delta, no repeat typechecks (release builds compile actual targets).

## Delivered source f273acd57

- Live exit_mmap detaches user root descriptors under PT exclusion, invalidates TLB before freeing leaves/tables; separate never-active root cleanup. Structural root lifetime stays independent of mm_users.
- Normal/fatal process exit completes MM teardown before files/notification. Exec activation/slot/residency one IRQ-excluded handoff; old MM put after exec writer unlock. Unused MM_RELEASED queue removed.
- IO requests hold live MM through last access. No cached first-submitter Owner. One canonical sched task-work dispatcher shared with Landlock; original task executes callbacks. Exit/exec drains actual request/callback receipts before MM release. SQ drives its own callbacks; DEFER work stays ring-local.
- Producer handoff resolves independent queue/wait handles before transferring sole driver reference; no command access after publication. IRQ temporary Task Arc uses existing typed Task reclaimer.
- Worker forced schedule replaced with cond_resched. No measured performance improvement claimed.
- Source manifests: `/home/nd/ai/ext4-current/B3664-{source,sched-source,uring-source}-paths.txt`. Original source manifest has69 paths; extend explicitly for group repair.

## Evidence already collected; do not repeat unchanged cases

All logs `/home/nd/ai/ext4-current/`:
- HAL live teardown RED then GREEN module6: B3664-live-teardown-red.log, B3664-hal-live-teardown-green.log.
- VMM lifecycle3: B3664-vmm-lifecycle.log.
- MM slot RED then GREEN4: B3664-exit-order-red.log, B3664-mm-slot-green.log.
- Task work3 and Landlock4+abort1: B3664-task-work.log, B3664-landlock-task-work.log, B3664-landlock-abort.log. Task-work module was subsequently manifest-split and gained existing cond_resched call; new filter task_work::owner::tests.
- NT restart1: B3664-nt-exec-restart.log.
- IO native6 plus shared command handoff2 across B3664-uring-final.log, B3664-uring-final-two.log, B3664-driver-handoff.log. Total30 focused cases, not an ext4 upstream coverage increase.
- Transient generic deferred-object queue/test was removed; do NOT count its4 results as final source coverage. Typed Task reclaim retained.
- Actual final x86/ARM --check passed: B3664-final-{x86,arm}-check.log.
- Release x86 2m14; first ARM killed143 without compiler diagnostic (KI-1025). Traced incremental ARM passed2m06, no SIGTERM captured. Source f273 kernel hashes B3664-final-{x86,arm}-kernel.sha256.
- New `tools/conformance/exit-mm-lifecycle.py`: same one-case Linux+x86+ARM PASS, child-only mapped writable File blocks remount while alive and releases before parent wait returns. Linux JSON B3664-linux-exit-mm.json; guest B3664-final-{x86,arm}-exit-mm-probe.{json,log}.
- x86 serial `target/boot-logs/x86_64-20261130-064437.log`: actual visible GNOME and VM Nautilus `/`, screenshots B3664-x86-visible.png/B3664-x86-nautilus-root.png. Normal poweroff245.275s, QEMU exit0. Offline root/home e2fsck -fn both0; home skips journal recovery, RECOVER stays1. Headers B3664-final-x86-shutdown-superblocks.json unchanged vs B3663. No fsck repair.

## BLOCKING ARM final panic KI-1057

- ARM serial `aarch64-20261130-065004.log`: new exit-MM probe PASS; GDM started; GNOME startup panicked at147.454s sched/cfs.rs124, nr_running1 while offlining group.
- GDB `/home/nd/ai/ext4-current/B3664-arm-fair-panic.gdb`: group81 (0x51), CPU0 sys_unlinkat→do_rmdir_at→CgDirOps→cgroup::rmdir_child→release_group; CPU1 newidle_balance/migrate_one_cfs_with. Does not identify the queued task or prove exit rather than migration produced it.
- Root stopped panic VM via QMP quit; QEMU exit0 is NOT clean guest shutdown. All VMs currently stopped. Read-only crash baselines B3664-arm-panic-{root,home}.fsck and *-status; no image repairs/copies.
- Source hole predates cohort/main41b: exit_task removes visible membership before MM cleanup/mark_done/final switch. rmdir synchronously offlines scheduler hierarchy. Migration also published membership before scheduler move outside writer.
- Linux permits directory unlink while dying tasks still schedule; actual membership/dead/free lifetimes distinct. Never make rmdir EBUSY, skip assertion, retry deletion or revert synchronous MM cleanup.
- Actual focused regression `cargo test -p sched --lib exiting_fair_task_survives_rmdir_until_its_last_scheduling_turn` RED reproduced same assertion1vs0; GREEN passes after current core repair. Logs B3664-fair-group-{red,green}.log.
- Locks delivered: typed GroupSlot atomicID encodes logical GroupHold; GROUPS owns linked state + logical uses; descriptor Arc observers never physically offline. Parent holds last through child retirement. Task hold remains until TaskFree; atomic final put uses existing unlocked RCU drainer. ColdCPU revalidation covers GLOBALS publication via exclusive get_mut. Primary1 + migration/nested/cold3 + existing fair/descriptor6 PASS (10 unique cases); total40 focused cases across cohort. Corrected actual target checks both PASS20.55/20.56s. Logs B3664-fair-group-final.log, B3664-fair-group-edges.log, B3664-fair-group-controls.log; checks B3664-group-{x86,arm}-check.log.

## Next actions

1. Commit final VFS retirement delta + root metadata, then direct release builds. Final5 lifecycle cases passed; unchanged6 fair controls and earlier30 reused (41 unique focused cases). Do not repeat suites.
2. Build combined kernels; stage existing b3657-c9-gx/ga, one corrected final boot per arch. No broad tests. ARM release build may need host signal tracing (KI-1025 unresolved).
3. New scheduler source requires final guest verification; earlier f273 ARM panic blocks merge. Keep Linux/unchanged native results; do not rebuild disk images.
4. Finish metadata matrix/handoff/ledger fixes then gf PR merge, fetch/verify, FF main, delete finished branch, reuse checkout for next branch. No goal-complete claim.

Existing commands/targets (reuse): host target `/home/nd/ai/parity-housekeeping/host`, native TMPDIR `/home/nd/ai/ext4-current/native-tmp`. xtask binary host/debug/xtask; CARGO_MANIFEST_DIR physical checkout/tools/xtask. Kernel `--arch x86_64 --id mm-x --features kmain/debug-umh [--check]`, ARM aarch64/mm-a. Shared kernel Cargo serializes arches.

Final staging existing dirs: x86 cp ELF mm-x/x86_64-unknown-oxide-kernel/release/oxide-x86_64→b3657-c9-gx/stage/boot/oxide-x86_64; grub2-mkrescue existingISO. ARM llvm-objcopy -Obinary mm-a/aarch64-unknown-oxide-kernel/release/oxide-aarch64→ga/stage/boot/oxide-aarch64.Image; grub2-mkrescue -d vendor/grub/arm64-efi existingISO.

Visible launcher env DISPLAY=:0 GDK_BACKEND=x11, unset OXIDE_QEMU_HEADLESS; OXIDE_QEMU_GDB=1 ports21681/21682; UART/QMP `/tmp/oxide-current.{uart,qmp}` and `/tmp/oxide-arm-current.{uart,qmp}`. `xtask grub --arch ... --id b3657-c9-g{x,a} --smp 2 --run-existing`. ARM last run wrapped strace -f -e trace=none -e signal=SIGTERM,SIGINT,SIGHUP; host tracing affects speed, no boot timing comparison. Guest UART helper `/tmp/oxide-send-command.py`; NEVER host Nautilus. Probe runner `/home/nd/ai/ext4-current/run-exit-mm-probe.py {x86,arm}` expects B3664-final launch logs. Shutdown guest `exec systemctl poweroff`. QMP native screen uses tools/notepad_qmp.QmpTransactions.screendump (gpu0), default ARM GTK can show old firmware (KI-1019 OPEN).

Remaining rows: KI-1033/34/35 device vm_file/region/GEM lifetimes; KI-1036 old ARM nojournal persistence (B3663 root6 old unlinked, home31); KI-1037 home RECOVER; KI-1042/43 active superblock ownership leaks in anonymous mount/context close; KI-1044 ELF post-commit failure; KI-1045 PE common exec omissions; KI-1046 SQ per-ring creds; KI-1047 lane-health helper unexpectedly builds (DO NOT RUN); KI-1048 numeric-fd reassignment; KI-1051 worker replenishment; KI-1052 SQ group lifetime; KI-1053/54 cooperative/eventfd notification; KI-1055 driver IOPOLL completion; KI-1056 imported cancelable command ABI. KI-0216 stale no-engine text reconciled to actual remaining parity gaps. Broad upstream inventory remains350KUnit/71ext4fstests/809generic; custom lifecycle cases must not inflate those counts.

KI-1058: existing synchronize_rcu/rcu_barrier helpers may help execute callbacks on caller stack. Normal group/VFS/exit paths invoke neither; do not claim only dedicated drainers execute callbacks. Remaining general RCU execution-owner reconciliation tracked separately. Final VFS regression logs B3664-group-vfs-{red,final}.log.
