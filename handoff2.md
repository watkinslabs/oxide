# B3666 qualified at 473f0bff9; metadata and integration next

First command: `cd /home/nd/oxide/kernel-B3657 && git status --short --branch`.

- Goal: dependable, performant, Linux-shaped ext4/VFS with one owner per invariant. Latest user constraint: named harnesses only; no full suites or unchanged reruns. No new worktrees or disk copies.
- Checkout `/home/nd/oxide/kernel-B3657`, branch `B3666-file-final-release`. Main `/home/nd/oxide/kernel` is read-only at `8102006dc`. B3665 merged as PR7727; old branch deleted locally/remotely. Claim `e59e3891b`; source `473f0bff9` committed and pushed. All production source frozen.
- CLAUDE authority; no fmt/stash/stage-all. Author Chris Watkins <chris@watkinslabs.com>. Named source manifest `/tmp/oxide-B3666-source-manifest.txt` has 305 paths, including 259 mechanical FileRef consumer migrations. Uncommitted changes are metadata only.
- User authorized retained-checkout hook bypass for manual verification: `git -c core.hooksPath=/dev/null ...`. Origin is GitFoundry; use gf. Merge may succeed then cleanup exit7: verify ancestry/tree before manual deletion.

## Implementation

- `FileRef = Arc<FileHandle>` owns logical lifetime; one private stable `Arc<File>` preserves backend/OFD identity through cleanup. Weak logical references expire at final put. All consumers migrated; mixed pointer keys use `File::identity`, SCM garbage collection keeps logical handle keys. No Arc resurrection or address relocation.
- Ordinary close removes slot and flushes unlocked, then `Arc::into_inner` claims synchronous final release. Internal final puts use the same release body through task work or existing workers. Backend release, dput/iput and anonymous mount dissolution run sleepably.
- File and Mount share an intrusive CAS-push/batch-swap queue, one-shot callback reservation and immutable static Hooks. Final publication allocates nothing and takes no locks. Mount discovery uses total live refs, including attached idle and detached pinned mounts, excluding retired metadata observers.
- Task work uses one tagged atomic head with WORKER=1/CLOSED=2, preserving one-load empty fast path and exact rejected payload ownership. Six-publisher close race covered. Reserved work stages through the existing process-only softirq handoff; it only places/wakes work, never runs filesystem callbacks there. One existing worker pool; no new reaper.
- CPU terminal guards prevent nested play-dead before outer BH completion and arbitrate cancellation before hardware changes. ARM refusal restores GIC/clockevent before reopening ACTIVE. This does NOT complete coordinator placement closure: KI1073 remains open.

## Verification

Artifacts under `/home/nd/ai/ext4-current/`.

- 23 unique focused native cases across this repair: file final release3, fput3, flock2, fs-context1, mount1, IRQ admission1, shared list1, socket publication2, reserved work3, other task work4, CPU tail2. No full suite. Relevant REDs captured before fixes.
- Final file harness3/fput3/context1/mount1 reran after atomic repair: `B3666-{final-file-controls,final-fput-controls,final-context-control,final-mount-control}-green.log`. Other logs: `B3666-{file-irq,flock,atomic-admission,reserved-work,task-work-controls,final-list,offline-tail}-green.log`. Actual socket→File→process handoff→worker case: `B3666-file-socket-green.log`.
- Actual final target checks passed on x86/ARM: `B3666-final-{x86,arm}-check.log`, ~20s each. Four inherited oversized files did not grow. Need final spec ratchet; last comparison had the same 55 above-baseline keys and no increases (KI0021).
- New `tools/conformance/file-rights-lifecycle.py`: pass a pipe writer via SCM_RIGHTS, close sender's fd, discard rights with plain datagram read, require reader HUP/EOF. Linux PASS: `B3666-linux-file-rights.json`. Reuse unchanged Linux exit/MM probe evidence from B3664.

## Completed guest qualification

- Final release builds passed: x86 2m13s, ARM 2m21s, source473. Logs `B3666-{x86,arm}-build.log`; kernel/stage digests in `B3666-{x86,arm}-kernel.sha256`. Existing profiles/disks reused, no disk copies or repairs.
- Both guests queried by QMP: base-memory4294967296, plugged0, 2CPU. Serial logs `x86_64-20261130-100053.log` and `aarch64-20261130-100145.log` under target/boot-logs. Both normal poweroff and launcher/QEMU exit0; all VMs now stopped.
- Both independent cases PASS on x86/ARM: `B3666-{x86,arm}-{rights,exit-mm}-probe.json`. Linux rights PASS `B3666-linux-file-rights.json`; unchanged Linux exit-MM baseline reused. No full suites.
- Actual native GPU screenshots `B3666-{x86,arm}-nautilus-root.png` show GNOME and Nautilus at `/`. ARM default GTK console remains KI1019, so native GPU evidence is the claim. Initial x86 idle screen lock was unlocked through guest loginctl; a diagnostic runuser without XDG_SESSION_TYPE failed, but the real GNOME-launched Nautilus opened root in both guests. All app launches/input were guest UART/QMP, never host Nautilus.
- Offline `e2fsck -f -n` root/home returns0 on x86,4 on ARM. `B3666-arm-persistence-delta.json` proves exact same old six root/31 home zero-dtime inode and bitmap diagnostics as B3664, excluding valid usage totals. x86 root state0 and home clean-state/needs_recovery remain; full clean persistence is NOT claimed (KI1036/1037). `B3666-*-header.log` retained.
- Final lint ratchet55 above-baseline keys, no increases vs merged B3665,4849 findings; KI0021. `B3666-final-spec-ratchet.log`. No new file-cap growth.
- Remaining integration: finish metadata, commit six/eight named docs/ledger paths, push, gf PR from B3666, merge authorized, verify ancestry/tree, FF local main, delete completed refs, atomically claim next branch in SAME checkout. Known gf cleanup guard may fail after successful merge; do not replay source.

## Runtime reuse

- xtask `/home/nd/ai/parity-housekeeping/host/debug/xtask`, env CARGO_MANIFEST_DIR physical checkout/tools/xtask. Native CARGO_TARGET_DIR `/home/nd/ai/parity-housekeeping/host`, TMPDIR `/home/nd/ai/ext4-current/native-tmp`.
- Kernel slots mm-x/mm-a, features kmain/debug-umh. Existing guest profiles b3657-c9-gx/ga; stage ELF/Image and regenerate existing ISO only. Grub ARM modules vendor/grub/arm64-efi. OXIDE_QEMU_MEMORY=4G, DISPLAY=:0 GDK_BACKEND=x11, GDB21681/21682, UART/QMP `/tmp/oxide-current.*` and `/tmp/oxide-arm-current.*`, `--smp 2 --run-existing`.
- External runner `run-lifecycle-probe.py <x86|arm> <rights|exit-mm>` uses socket-only UART and preserved compressed source, output prefixes B3666. UART helper `/tmp/oxide-send-command.py` is also socket-only. QMP `tools/notepad_qmp.QmpTransactions.screendump` chooses native gpu0. Never host Nautilus.

## Performance and remaining work

- Final hosted artifacts: `B3666-final-file-benchmark-summary.txt`, `B3666-final-file-paired-timings.csv`, paired binaries. CPU6, 20 alternating pairs ×61 rounds after8 warmups; allocator counts separate. Construction allocations1→3; clones/final cleanup allocate zero. Clone/nonfinal put unchanged3.2–4.2ns. Batch64 create80.6→89.1ns, final+real worker57.6→71.7ns; batch512 create117.1→87.0, final69.0→70.2. Creation changes direction; no general speed or Linux syscall claim. Extra allocations KI1068 remains OPEN.
- KI1063/1070/1071/1072 fixed at473 and archived in metadata. KI1069 is a preexisting imported-driver stack LinuxFile wrapper retained by DRM, separate from the audited pointer migration.
- KI1073: live controllers omit existing placement closure/grace. Read-first plan: request→park bound workers→deadline capacity→deactivate ACTIVE + placement grace→scheduler/workqueue evacuation and CALLABLE closure/grace→terminal IPI/ACK. Ordinary call_fn publication currently uses online mask without guarded callable admission. Rollback restores masks before unparking; verify TLB quiescence. No coordinator changes in this cohort; never patch this with another target-side flag load.
- Filesystem next: KI1059 path/cwd mount pins; KI1062/1064/1066 real anonymous cloned subtree/path fd, walked root, independent source namespace, transactional whole-tree graft preserving fd on ENOSPC; KI1067 one namespace live+pending accounting transaction. Delete obsolete MountObjectInode/vector paths only after migrating actual callers.
- Metadata still needs CLAUDE/docs13/16/52 + matrix/ledger/archive/handoff commit, push, gf PR and merge, verified main FF and old branch cleanup. Matrix `scratch/C1583-ext4-compatibility.md` has current cohort evidence. Upstream inventory remains350 KUnit/71 ext4/809 generic, mostly unqualified. Goal is not complete.
- B3664 runtime baseline is not qualification of473: x86 checker0 with home RECOVER1 KI1037; ARM old6 root/31 home zero-dtime diagnostics checker4 unchanged KI1036, launcher143 before final poweroff KI1025. Host660s signal probe saw no signal. Other open1033–1037,1044–1048,1051–1056,1058 remain.

- Next tight fix KI1074 (net owner): `sock_io.rs::recvfrom_non_tcp_opts` UnixDgram if-let retains Socket/BH guard through q.pop, fds drop, GC and copy despite cloning q. Snapshot Option<Arc<UnixDgramQueue>> in a separate match, then existing receive body outside kind lock. Normal recvmsg already does this. GC itself does not reacquire socket.kind; no direct recursion claim. Raw4/Raw6 also hold guards across byte processing, but do not broaden the descriptor fix or invent new Arc queues. Match the same passed-rights probe before/after rather than guessing a timing contribution. No next-source edits yet.
- Prioritize a controlled fresh small ext4 loop-image lifecycle harness (journal and no-journal, Linux+Oxide+independent reader) for clean-state/orphan claims. Existing ARM input already corrupt and x86 root state0, so unchanged diagnostics alone cannot prove fresh-image correctness. Create a small fixture, not another copied VM disk; no repairs to original images.
