# Matched desktop and VFS measurements

| Status | Branch | Work |
|---|---|---|
| Active | C1582-desktop-vfs-baseline | KI-0930. Compare guest kernels using one Fedora ext4 root, tools and terminal action. |
| Measured | C1582-desktop-vfs-baseline | Warm pathname throughput at 1, 2 and 4 workers, same file or per-worker file. |
| Measured | C1582-desktop-vfs-baseline | GNOME clock syscall excess isolated to the monotonic vDSO fallback. Warm pathname gap still needs a separate attribution. |

Use disposable images, x86-64 KVM, four vCPUs, matching RAM, sequential runs.
Record kernel and binary identity, filesystem, observed CPUs, successful iterations
and raw repetitions. Use five repetitions per VFS case. Time only warmed workers
opening and closing or reading metadata. Trace a separate terminal action through
the first prompt. Record errors and process identity. Traced times include tracer cost.

## 2026-11-29 paired x86-64 guests

Fedora GNOME ext4 image, Q35/KVM, Haswell-v4, four vCPUs, 4 GiB RAM, host CPU affinity 2–5. Both guests reported four available CPUs and online CPU mask 0–3, and both used the same benchmark and launcher binaries. Each guest ran the cases sequentially. Each trial created its own directory and fixtures, warmed each worker with 100 successful operations, then released all workers together for 10,000 measured open/close or newfstatat operations per worker. File setup and removal were outside the timed interval.

Baseline Linux and ext4-repaired Oxide completed 60/60 trials each. The range is the minimum and maximum of five trials. The ratio divides the two median rates.

| Operation | Files | Workers | Linux ops/s (range) | Oxide ops/s (range) | Linux / Oxide |
|---|---|---:|---:|---:|---:|
| open | same | 1 | 1,337,165 (1,240,328–2,144,170) | 366,660 (365,071–376,117) | 3.65× |
| open | same | 2 | 2,075,202 (1,523,050–2,320,509) | 459,932 (445,114–465,533) | 4.51× |
| open | same | 4 | 2,495,428 (1,986,553–3,210,716) | 520,011 (511,096–548,108) | 4.80× |
| open | private | 1 | 1,555,950 (1,373,848–2,186,433) | 369,013 (348,201–371,953) | 4.22× |
| open | private | 2 | 4,253,455 (3,715,988–4,324,558) | 468,563 (454,335–473,847) | 9.08× |
| open | private | 4 | 4,077,378 (3,117,298–4,707,062) | 530,407 (485,115–543,673) | 7.69× |
| stat | same | 1 | 3,595,369 (3,060,329–3,912,404) | 629,172 (610,516–655,952) | 5.71× |
| stat | same | 2 | 3,552,416 (3,127,012–6,978,109) | 752,695 (736,000–756,624) | 4.72× |
| stat | same | 4 | 5,240,604 (3,664,843–5,879,027) | 877,112 (857,148–913,027) | 5.97× |
| stat | private | 1 | 2,689,077 (2,265,084–3,253,356) | 647,307 (603,790–661,404) | 4.15× |
| stat | private | 2 | 5,169,510 (4,537,579–6,295,445) | 789,921 (770,030–795,140) | 6.54× |
| stat | private | 4 | 5,822,451 (3,988,410–7,124,711) | 914,958 (873,472–926,039) | 6.36× |

Largest gap: two workers opening separate files. Kernel-side attribution is pending. Offline e2fsck of the Oxide control image completed all five phases after the 60 directory create/remove cycles and terminal trials. The Linux copy reported stale free block and inode totals following journal replay at forced guest shutdown.

Terminal launch ran under strace through the foreground Bash prompt. Counts include the successful start exec, shell children and prompt write. GNOME additionally requires a traced terminal-server exec. Unrecognized syscalls and tracer diagnostics invalidate the count. The GNOME comparison has two accepted Linux trials.

| Guest | Workload | Accepted / attempted | Calls per attempt, launch order | Traced seconds, accepted only |
|---|---|---:|---|---|
| Fedora Linux | GNOME | 2/3 | 36,032 / 30,597 / rejected (unknown syscall) | 2.675 / 1.187 |
| Fedora Linux | PTY | 3/3 | 6,431 / 6,431 / 6,431 | 0.345 / 0.437 / 0.161 |
| Ext4-only Oxide | GNOME / PTY | 0/6 | PTY trace reported stray exec or stop phase diagnostics. GNOME failed foreground-shell verification. | — |
| Revised Oxide | GNOME | 3/3 | 52,682 / 48,870 / 48,982 | 10.569 / 7.725 / 12.168 |
| Revised Oxide | PTY | 3/3 | 6,079 / 6,075 / 6,075 | 0.920 / 1.424 / 1.090 |

Two revised GNOME captures split the prompt write across unfinished/resumed records. The original live parser timed out on trailing separator whitespace; replay of those same records with the corrected parser recognized both writes. The revised guest also completed 60/60 VFS trials and passed all five offline filesystem check phases.

Oxide GNOME issued 16,323 / 15,988 / 16,204 clock_gettime syscalls; Linux issued zero in both accepted GNOME traces. Every captured clock ID was CLOCK_MONOTONIC. The x86 vDSO reads CLOCK_REALTIME directly and sends CLOCK_MONOTONIC through the syscall. A host control called each vDSO's clock_gettime entry point 100 times with CLOCK_MONOTONIC and verified each return. The exact Oxide vDSO issued 100 syscalls and the host Linux vDSO issued zero. Elapsed-time savings require a separate measurement. Any change must respect time namespace offsets.

| Input | SHA-256 |
|---|---|
| Fedora Linux 6.19.14-108.fc42.x86_64 | `76fc31fad7d79dcfa29a7d2603d98171a3a57704bffa1734c510813b25bb1587` |
| Sealed guest ext4 image used by all three Oxide runs and Linux | `5dade291d1f896c83693ba4bc5bb133480c7b08c7452142236afff16e54119c1` |
| VFS workload | `bb32faaabdfc89b3bd701a879655f60764aec431743347ef072278afc680bf4f` |
| Original terminal trace launcher (captured before replay correction) | `f74e1b985d3214a4d0bffd82ff8af75e472e21a81a3fde2d8b2b1c9531b3218e` |
| Oxide ext4 control, a04052ec3 | `c94e6fb20c537a0b51ae45f982a4ff7f4dce6a7ee57f32004585d863653471d2` |
| First combined ELF, PID 1 faulted before workload | `dd297ae380df4467ac179756f49554f830a3c94828d76b254e3bd8085a7ccfbc` |
| Revised fork-return ELF | `fa79d3aefc479cba76133046aa7365c469ca824af4a99316495ef760484523a5` |

The booted-image hashes above identify the measured inputs. The filesystem UUID and inode timestamps make freshly prepared images differ. The previous run directory retains the sealed image, comparator serial, GRUB stage, checksums and per-mode raw traces.

```bash
cd /home/nd/oxide/kernel-perf-baseline
runs=/home/nd/ai/oxide-C1582
ext4_elf=/home/nd/ai/oxide-kernel-B3631/builds/default/x86_64-unknown-oxide-kernel/release/oxide-x86_64
trace_elf=/home/nd/ai/oxide-B3632-paired/target/builds/b3632-fork-return/x86_64-unknown-oxide-kernel/release/oxide-x86_64
python3 tools/perf/compare-vfs.py "$runs/combined/linux.serial" "$runs/ext4-control/oxide.serial"
HOST_CPUS=2-5 OXIDE_KERNEL="$ext4_elf" tools/perf/paired-guests.sh --oxide-only "$runs/combined" "$runs/ext4-replay"
HOST_CPUS=2-5 OXIDE_KERNEL="$trace_elf" tools/perf/paired-guests.sh --oxide-only "$runs/combined" "$runs/trace-replay"
```

To prepare a new matched pair, use a fresh output directory and the GNOME template and GRUB stage in `BUILD_OUTPUT` (default `target/builds/default`). Linux must have built-in ext4 and virtio-blk. The runner returns failure for any rejected trace or filesystem check. Individual VFS completion requires 60 valid samples and `OXIDE_FS_DONE 0`.

```bash
HOST_CPUS=2-5 OXIDE_KERNEL="$trace_elf" tools/perf/paired-guests.sh "$runs/new-pair" /boot/vmlinuz-6.19.14-108.fc42.x86_64 /usr/bin/Xvfb
```

Replay the collector against existing raw evidence. Original launch reports survive alongside `replayed-summary.json` and `replayed-syscalls.tsv` in each capture directory.

```bash
for guest in combined/linux fork-return/oxide ext4-control/oxide; do
    for mode in gnome pty; do
        for trial in 1 2 3; do
            tools/perf/terminal-trace.sh --replay "$mode" "$runs/$guest-evidence/trace-$mode-$trial"
        done
    done
done
```

Replay the vDSO control on the original host. The inspected Oxide ELF has one executable LOAD segment with file offset and virtual address zero; the second invocation maps it read-only/executable and calls the exported offset. The host Linux invocation uses the mapped vDSO symbol.

```bash
vdso=/home/nd/ai/oxide-B3632-paired/crates/kernel/syscalls/vdso/vdso-x86_64.so
gcc -O2 -Wall -Wextra -Werror -o "$runs/clock-control" tools/perf/vdso-clock-control.c -ldl
entry=$(nm -D "$vdso" | awk '/ __vdso_clock_gettime(@|$)/ {print $1}')
strace -qq -e trace=clock_gettime -o "$runs/clock-linux.trace" "$runs/clock-control" linux-vdso.so.1
strace -qq -e trace=clock_gettime -o "$runs/clock-oxide.trace" "$runs/clock-control" "$vdso" "$entry"
wc -l "$runs"/clock-{linux,oxide}.trace
```

### Warm syscall and pathname control

The C1587 follow-up ran a single worker on guest CPU 0 against the same file with the ext4-only C1582 Oxide kernel and the Fedora Linux control. Both ran the same static executable from private copies of the same prepared image. Raw syscall numbers bypass libc wrappers for all three operations. A stable O_PATH fd and the name `file-000` refer to the same inode. Both stat calls use newfstatat and AT_EMPTY_PATH. Each of six rounds warms every operation 1,000 times, rotates the timed order and records 100,000 successful calls per operation. [Raw elapsed nanoseconds](C1587-warm-stat-cost.csv)

| Median ns/call | Linux | Oxide |
|---|---:|---:|
| gettid | 42.16 | 224.08 |
| Stat by open fd | 115.72 | 623.99 |
| Stat by name | 249.73 | 1,402.25 |
| Within-round name minus fd | 133.65 | 770.81 |

The name-minus-fd difference between kernels is 637.16 ns, about 55% of the 1,152.52 ns named-stat gap. The raw gettid difference includes the handler, return and loop. These timings cannot assign cost to individual functions. The named path acquires the resolution root and cwd and uses a reference-counted VFS walk. The empty path resolves through the retained fd. Both return the same stat fields. [Path resolution](../crates/kernel/syscalls/src/pathresolve/at.rs)

For ordinary userspace, compile `tools/perf/stat-path-cost.c` and pass the name of a regular file in the working directory. The guest pair used a static PID 1 launcher after two Oxide dynamic PID 1 attempts faulted before starting the benchmark. Neither failed boot supplied timing samples. Build the identical guest program with the following commands, install it at the fixture's existing init override and use the C1582 guest and CPU configuration above.

```sh
musl-gcc -O2 -Wall -Wextra -Werror -Dmain=benchmark -c tools/perf/stat-path-cost.c -o benchmark.o
musl-gcc -O2 -Wall -Wextra -Werror -static -no-pie tools/perf/stat-path-cost-init.c benchmark.o -o static-init
```

The guest executable SHA-256 was `11d14629203bfa689b692d721334ba882975231948e68c898775127316e6c940`. The matched Linux kernel SHA-256 was `76fc31fad7d79dcfa29a7d2603d98171a3a57704bffa1734c510813b25bb1587` and the Oxide ELF SHA-256 was `c94e6fb20c537a0b51ae45f982a4ff7f4dce6a7ee57f32004585d863653471d2`.

### Empty-path descriptor stat on B3643

The same static stat-path-cost executable ran on Fedora Linux 6.19.14 and on two uninstrumented Oxide releases. Each guest used four vCPUs and a fresh copy of the same filesystem, with the worker pinned to guest CPU 0 and QEMU on host CPUs 10–13. Baseline and candidate ran twice in alternating order. Each boot contributed six rounds of 100,000 calls per operation. The table reports median ns/call across 12 samples per Oxide build and six for Linux. The final row subtracts gettid within each round before taking the median. [Raw timings](B3643-fd-stat-cost.csv)

| Operation | Linux | Oxide baseline | Oxide B3643 |
|---|---:|---:|---:|
| gettid | 41.60 | 244.02 | 248.55 |
| newfstatat on retained O_PATH fd and empty name | 113.52 | 663.60 | 609.45 |
| newfstatat on file-000 | 239.00 | 1266.23 | 1265.90 |
| Descriptor stat minus gettid | 72.05 | 421.42 | 361.26 |

The two baseline boot medians for descriptor stat were 660.00 and 663.90 ns. The candidate boot medians were 608.47 and 609.83 ns. Descriptor stat improved 8.16% across all rounds. The change defers pathname-search credentials until a named walk, pins only the inode and mount identity needed for the legacy stat record on the empty-fd path, and reads the device and block size from one live superblock reference. The output still goes through writable-VMA validation and fault-recovering copyout. A hosted control observed two unnecessary credential snapshots on the baseline and zero on the candidate. The guard tests also cover null and invalid path pointers, closed descriptors and AT_FDCWD.

The baseline ELF SHA-256 was `7ea633a39f1b448d42c32fe04964f714d63b555b82b0f81e8ac68ee500c70c9c`, the candidate ELF was `46e2fd64f1f1d0c124ff9b564cd00e9cf76a56342aeaa02a14812e941a0ff5ac`, and the static guest program was `11d14629203bfa689b692d721334ba882975231948e68c898775127316e6c940`.

### Directory search permission on merged B3643

B3644 compared merged B3643 (`9619a5949`) with the same source plus the SELinux state-read and VFS MAC-hook changes. The static PID 1 fixture had SELinux installed and awaiting its first policy. The timed workload searched one directory component per named stat and used the existing descriptor as its control. All runs used the B3643 guest image, CPU affinity and repetition counts described above.

In a separate instrumented baseline boot, 606,040 inode-permission checks averaged 20 ns for discretionary permission, 7 ns for the device gate and 190 ns for mandatory access. Reading whether SELinux had an active policy accounted for 103 ns within the mandatory-access span. The root-path, directory-base and credential spans averaged 72, 78 and 49 ns. These nested spans include timer overhead. Release disassembly showed that reading the SELinux status copied the 1,092-byte server twice. The candidate reads its status under the existing lock, waiting for an active policy writer to publish its result. The VFS loads its registered callback atomically and calls it on every check. A hosted test loaded the distribution policy while a reader requested its state, and the provider test verified that a changed callback takes effect on the next check.

| Operation | Baseline ns/call | B3644 ns/call |
|---|---:|---:|
| gettid | 245.84 | 245.36 |
| Descriptor stat | 607.20 | 603.22 |
| Named stat | 1265.63 | 1161.99 |
| Named minus descriptor stat, within round | 659.91 | 558.21 |

Each kernel contributed 12 samples of 100,000 calls per operation. The boots ran baseline, candidate, candidate, baseline. The two baseline named-stat medians were 1259.86 and 1276.14 ns and the two candidate medians were 1164.35 and 1158.75 ns. Named stat improved 8.19%, and the incremental pathname work improved 15.41%. The previously measured Linux control on the same fixture and host cores reported 239.00 ns for named stat. Timing a loaded desktop policy remains open. [Raw release samples](B3644-stat-name-cost.csv)

The uninstrumented baseline ELF SHA-256 was `33955a7a02c4753bc8b3c8d78ebe50e1ba1f350fa20ff6eb5ae73be6c8add1bf`, the candidate was `8a4dc229dc5048a9fb0f763de982c97632b2de5a90fd398b69e31f75336a13f4` and the separate attribution ELF was `ea7053124f37dfc71dfb71c378e12ba5f4cb044386e8296de174b5b08b7ae96c`.

### x86 local preemption count on B3646

The static warm syscall control ran on four-vCPU Haswell-v4 KVM guests with the worker pinned to guest CPU 0 and QEMU on host CPUs 2–5. Baseline and candidate used private copies of the same ext4 image. Each boot contributed six rotated samples of 100,000 calls per operation. The table gives median ns/call for each boot in launch order. The final column compares the pooled median of 12 samples per build. [Raw elapsed nanoseconds](B3646-x86-preempt-count.csv)

| Operation | Baseline 1 | GS-local 1 | GS-local 2 | Baseline 2 | Pooled reduction |
|---|---:|---:|---:|---:|---:|
| gettid | 213.63 | 168.62 | 168.00 | 200.95 | 21.21% |
| Stat by open fd | 568.43 | 395.79 | 395.64 | 550.71 | 30.37% |
| Stat by name | 1247.24 | 833.69 | 828.63 | 1170.53 | 32.98% |

The baseline ELF SHA-256 was `8226a21e27672e04522337fc347d1b61bcdf7ca11ed05a07cd7eeca54f55346f`. The measured candidate was `55a4175c7e4e7db1d07f53f256e939e58fee92b5a74cbd210e02c2963569c823`. The candidate moved local preemption-count operations into aligned GS-relative instructions. The subsequent boot-CPU topology correction and diagnostic-read changes postdate these measurements.

The revised x86 ELF SHA-256 was `20a560df1d8e585f782816a9c6233c871d6edd33221c1c5d2d0432f5abf5fbdb`. On host CPUs 10–13 the warm syscall guest completed all 18 samples. A separate four-worker guest completed 64 affinity changes and 64,000 stat/yield/getcpu loops, with every worker observing all four guest CPUs. Disassembly of the registered spinlock callbacks showed the count updates as GS-relative ADD and XADD at offset four. Hosted tests exercised firmware listing the BSP last in a full topology and decoding extended APIC IDs. The guests exercised migration while all CPUs were online.
