# Filesystem lifecycle integration

First command: git status --short in /home/nd/oxide/kernel-B3657.
Canonical origin GitFoundry. Main b7d670922 merged PR7723. Current B3662-terminal-stop-ack, source13f0138dd (ext4 readonly44ff82848). Same checkout and existing disks; no new worktrees/copies. User requires targeted checks only, no full suites/redundant builds.

## Current cohort ready for merge

KI1020: readonly remount has distinct lifecycle qualification; nonempty orphan file preserves RECOVER+ORPHAN_PRESENT and reports failure while completing RO. Freeze unchanged. Three selected ext4 controls pass; nonempty regression failed before repair.
KI1021: both Stop handlers publish through canonical online/active/capacity/callable owner; sender waits original targets leaving online, removes HAL STOPPED. Only finish_offline enrolls FROZEN. Canonical mask writer IRQ exclusion uses common raw HAL primitives shared by existing architecture gates. Eight selected CPU/mask controls pass; old publisher regression failed before repair. No wider native suite run.
Both release kernels source13f0138dd built with unchanged kmain/debug-umh. x86 actual GTK window visibly GNOME then power_s5 and QEMU0. ARM session processes ran, native captured display stayed boot text: visible desktop NOT qualified. ARM poweroff completed device shutdown/QEMU0, no old secondary-stop warning. One ARM build interrupted143 without diagnostic; traced incremental resume passed, original cause unknown KI1025. No stale artifact counted.
External workspace /home/nd/ai/ext4-current: B3662-final-*-build*.log, stop-irqsafe.log, readonly-{red,focused}.log, final-kernels.sha256, x86-visible.png, arm-gpu0.png, *shutdown-superblocks.json. Serial x86_64-20261130-035448.log and aarch64-20261130-035916.log. Both VMs STOPPED. Reuse profiles b3657-c9-gx/ga4GiB2CPU, no root/home regeneration.
x86 root nowRECOVER1 ORPHAN_PRESENT1 with retained orphans, correcting previousmarkerclear. Home stillRECOVER1. ARM nojournal headersstate0. No new full fsck/replay/repair; older checker4 alone did not prove corruption. Do not force-delete live orphans or enable journal to hide evidence.

## Next concrete repair

Merge current cohort, fetch/FF main, delete finished branch and claim new branch SAME checkout. Then KI1022 File/VMA lifetime: mmap_file::InodeFileBacking retains only igrab inode, not Arc<File>/MountPin. Finalfdclose can deactivate detached mount while mappingstilllive; writable finish_shutdown walks orphan IDs and may free stillmappeddata. All callers (Linux mmap AND NT section/NLS/mapping) must retain canonical File owner; remove inode-only alternate lifetime. Verify actual map/unlink/fdclose/detach/fault/munmap ordering. Linux vm_file is a held File, released on final VMA removal. No new parallel state or policy. Existing bridge in syscalls is target-gated; use meaningful actual boundary coverage, not a phantom hosted helper test.
KI1023 evict_inode discards evict_orphan errors then clearsinode. KI1024 publish_unlink_metadata uses Arc::strong_count>1 whereas canonical eviction uses i_count. Coordinate one orphan/inode lifetime owner; do not blindly free busyinodes. Root owns integration; locks finished read-only audit, armcache source frozen; no outstanding agent changes.
KI1016 WaitList raw current Arc before IRQ exclusion; KI1017 async UMH worker lifetime; KI1013 overlay raw directory mutation bypasses generic VFS owner; KI1004/1007 generic undo migration still open. KI1019 ARM GTK/native console qualification remains open. KI0161 normal kexec CPU_OFF/restartability distinct from terminal stop acknowledgement.

## Prior evidence to reuse

PR7720 native ext41080pass9ignored and VFS1967pass1ignored; both service probes0. Do not rerun suites. Thirty original fstests attempted passed Linux+x86Oxide (10/71ext4,20/809generic); last039/471/755 Linux4/0/2sec vsOxide8/4/2sec, coarsewhole-secondsnotparity.
PR7721 dirs22/22 eachguest, publicnonextentfallocatepolicy and S_DEAD/topologyowner. PR7722 openflag14/14 eachguest. PR7723 shutdownworker/sighand/UMH repairs96focusednative, eachguest9worker/user+5UMH, bothpoweroff0. Current source preserves those changes; no rerun unchangedprobes.
Coverage authority scratch/C1583-ext4-compatibility.md and CSV:350KUnit14direct11adapted15partial310unmapped;71ext4fstests10pass61unrun;809generic20pass789unrun. Fastcommitwriter and directorycommitproof missing. Fullsyscallcost/performancegoal1:1 open. Goal NOT complete from this cohort.
