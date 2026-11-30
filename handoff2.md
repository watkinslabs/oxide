# B3664 ready to merge; continue filesystem lifecycle

First command: `cd /home/nd/oxide/kernel-B3657 && git status --short --branch`.

- Active goal: complete ext4/VFS maturity with Linux-shaped ownership/locking and usable performant OS. User forbids full-suite reruns per piece; smallest named harnesses, reuse unchanged evidence, final guest verification on combined candidate.
- Work in `/home/nd/oxide/kernel-B3657`; `/home/nd/oxide/kernel` is read-only main. CLAUDE.md authority. No fmt/stash/new worktrees/disk-image copies. Explicit path manifests. Author Chris Watkins <chris@watkinslabs.com>.
- Main41b15e590. Sole branch B3664-process-exit-mm-lifecycle; production source1c41a0b1b pushed. All production source frozen. Current metadata changes need commit/push, gf PR create+merge, fetch/verify, FF main, delete finished branch, reuse checkout on next atomically claimed branch.
- Retained-checkout hook guard falsely stale; user explicitly authorized bypass for manual targeted validation. Use `git -c core.hooksPath=/dev/null ...`. Origin GitFoundry, gf client. Server merge can succeed then cleanup hook fail; verify ancestry/tree before manual branch deletion. No new branch/work before closing cohort.

## Delivered

- f273acd57: live exit_mmap detaches user root entries under PT lock and invalidates before freeing; separate never-active cleanup; structural root vs mm_users lifetime distinct. Exit finishes MM before files/notification; exec swaps hardware/slot/residency IRQ-off then releases old MM outside exec writer.
- Per-request live MM/file context, dead-MM borrow refusal, task-owned I/O callbacks and true cancellation receipts through last uaccess. One generic sched task-work dispatcher shared with Landlock; separate notification reasons. SQ drives own callbacks, DEFER ring-local. Producer transfers driver references without touching command after publication. No cached first submitter, unused MM_RELEASED removed, no generic destructor queue. Unconditional I/O worker yield replaced with existing cond_resched; no measured speed claim.
- cf5606799+1c41a0b1b: namespace unlink vs scheduler resource lifetime; typed GroupSlot encodes logical use in one atomic ID. TaskFree and child ownership retain groups; observer Arc has no physical teardown. Membership writer spans scheduler migration; cold rq revalidation through GLOBALS publication without GROUPS→rq spinlock. Physical retirement always queues via existing RCU path beyond originating VFS locks, child before parent.
- Actual ARM GDM panic group81/nr_running1 was reproduced natively before repair. Source hole predates41b main. GDB B3664-arm-fair-panic.gdb; original serial aarch64-20261130-065004.log. Original panic VM stopped via QMP quit, NOT clean guest poweroff.

## Verification — do not rerun unchanged cases

All external files under `/home/nd/ai/ext4-current/`.
- 41 unique focused native cases total: HAL6, VMM3, MMslot4, TaskWork3, Landlock5, NT1, IO submission6, shared driver handoff2, group lifecycle5+existing fair/descriptor6. No full suite. Transient generic-object reclaimer test was removed; do NOT count its4 results.
- Logs: B3664-{hal-live-teardown-green,vmm-lifecycle,mm-slot-green,task-work,landlock-task-work,landlock-abort,nt-exec-restart,uring-final,uring-final-two,driver-handoff,fair-group-controls,group-vfs-final}.log. Relevant RED logs preserved. Group primary reproduced exact assertion1vs0; VFS actual inode_lock→rmdir test reproduced immediate physical teardown.
- Actual x86/ARM target checks passed; final body-only retirement delta compiled in release builds. Source1c41 ready release x86 2m11s, ARM2m28s. B3664-ready-{x86,arm}-{build.log,kernel.sha256}. Kernel/stage hashes saved; no image copies.
- New tools/conformance/exit-mm-lifecycle.py: same one-case Linux+x86+ARM PASS. Child-only mapped writable File blocks remount while alive and releases before parent wait returns. Linux baseline B3664-linux-exit-mm.json; corrected guest B3664-ready-{x86,arm}-exit-mm-probe.{json,log}. Source unchanged between platforms; upstream inventory counts NOT increased.
- Corrected x86 serial x86_64-20261130-073745.log: actual visible GNOME/Nautilus `/`, image B3664-ready-x86-nautilus-root.png; normal poweroff/QEMU0. Offline root/home checker0. Home still RECOVER1; read-only reader skips replay (KI-1037).
- Corrected ARM serial aarch64-20261130-074055.log: matched probe PASS, actual native GPU GNOME/Nautilus `/`, image B3664-ready-arm-nautilus-root.png. Former group panic absent, no SMP/CPU-stall report. Default GTK console selection still KI-1019. Host tracing affects speed; NO matched performance comparison.
- ARM ready launcher exited143 after home/tmp unmount621/622s and shutdown sync625s, last line635s waiting debug sh1305. No final poweroff capture. All VMs stopped. Host trace only8 child exits0, no terminal signal/main exit; tracer own termination unobserved. DO NOT qualify ARM clean shutdown.
- Offline ARM checker4, EXACT SAME diagnostic text as pre-run panic baseline (except valid summary counts):6 old zero-dtime root inodes89612/14/15/34/40/42, home31 plus unchanged bitmap findings. B3664-ready-arm-persistence-delta.json. No repairs. ARM headers nonjournalled/state0/orphan head0; KI-1036 remains.

## Integration next

1. Metadata currently edits matrix, ledger fixes and this handoff. Commit explicit paths, push. PR body prepared `/tmp/oxide-B3664-pr.md`; fill no more validation claims. Create gf PR from B3664 to main, merge authorized. Native and guest checks above sufficient for this bounded cohort; no full suite. General maturity goal NOT complete.
2. gf server cleanup guard may exit7 after successful merge. Fetch/verify branch ancestry and production tree equality, FF read-only main, remove merged local/remote branch, claim next branch via tools/next-branch.sh --claim; reuse checkout. Only main+active checkout retained.
3. Next filesystem priority: KI-1042/1043 share missing active-superblock owner on abandoned anonymous fsmount/context close. Design one typed active hold across get_tree→context→mount ownership; no per-call compensating puts or global dirty-bit sweep. Core general RCU execution ownership KI-1058 remains and needs reconciliation; do not confuse borrowed allocation refs with logical ownership.

## Host termination diagnosis (KI-1025)

- B3664 first ARM build also143; traced incremental succeeded2m06. Ready ARM build succeeded2m28. Sender unknown, not kernel/source error.
- Blockio verified actual cached xtask binary and source: ARM QEMU direct Command::status, no watchdog/kill/process-group code. Source tools/xtask/src/image_qemu/aarch64.rs327→cmds.rs207. QEMU death by signal maps xtask1, so outer143 alone cannot identify cause.
- One tiny HOST-only signal probe currently exec session56264 (not VM/test suite), deadline660s. State/results `/home/nd/ai/ext4-current/B3664-host-signal-probe.json`; blocks TERM/INT/HUP only to record sigwaitinfo sender pid/uid/comm then exits immediately. Check file without assumptions. Do not boot again just to chase this infrastructure issue.

## Reuse commands

Host CARGO_TARGET_DIR=/home/nd/ai/parity-housekeeping/host; native TMPDIR=/home/nd/ai/ext4-current/native-tmp. xtask host/debug/xtask, CARGO_MANIFEST_DIR physical checkout/tools/xtask. Kernel x86_64/mm-x and aarch64/mm-a, --features kmain/debug-umh [--check]; arch builds serialize. Existing profiles b3657-c9-gx/ga,4GiB2CPU. Stage x86 ELF and ARM llvm-objcopy -Obinary into existing stage/boot, rebuild existingISO via grub2-mkrescue (ARM -d vendor/grub/arm64-efi), never rebuild/copy disks.

Visible launch DISPLAY=:0 GDK_BACKEND=x11, unset OXIDE_QEMU_HEADLESS; GDB21681/21682; UART/QMP /tmp/oxide-current.{uart,qmp} and /tmp/oxide-arm-current.{uart,qmp}; grub --arch ... --id b3657-c9-g{x,a} --smp 2 --run-existing. Guest UART helper /tmp/oxide-send-command.py, NEVER host Nautilus. Probe runner run-ready-exit-mm-probe.py expects B3664-ready launch filenames. Native screenshot tools/notepad_qmp.QmpTransactions.screendump selects gpu0. Shutdown command guest `exec systemctl poweroff`.

## Backlog truth

Fixed in metadata: KI-1038/1039/1040/1041/1049/1050 at f273, KI-1057 at1c41. Open: device vm_file/region/GEM1033–1035; persistence1036/37; abandoned mount/context active refs1042/43; exec1044/45; SQ creds1046; lane-health helper unexpectedly builds1047 (DO NOT RUN); numeric fd identity1048; worker replenishment1051; SQ group lifetime1052; cooperative/eventfd notifications1053/54; imported command IOPOLL1055/cancelable ABI1056. KI-1058 existing synchronize_rcu/barrier helpers may execute callbacks on waiter stack; current cgroup/VFS/exit paths invoke neither, but general callback execution owner remains unresolved. No complete compatibility/performance claim. Matrix scratch/C1583-ext4-compatibility.md; upstream counts remain350KUnit/71ext4/809generic, mostly unqualified.
