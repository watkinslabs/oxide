# B3656 paired syscall survey

Oxide revision `e64e49bce`, release ELF SHA-256 `63f9c293e6c57504b4df2cca911b3bfc9cb609f07e470d7cc8b517e36ef1fc9d`. Linux Fedora 6.19.14-108 x86-64 kernel SHA-256 `76fc31fad7d79dcfa29a7d2603d98171a3a57704bffa1734c510813b25bb1587`. Both boots use the same static musl workload SHA-256 `17736e82c879ce38d01b3bcf587efdea7f9abb6967c87b7091c03c73aae3cef7` and ext4 root image SHA-256 `c311b2a1fce0e9eca575977060df4d352f5a5337aa42dcdf8e652ddd18ca15f8`. Q35/KVM, four vCPUs, 4 GiB, identical virtual devices, vCPUs pinned to host CPUs 2–5, worker pinned to vCPU 0. Boot order Linux A, Oxide A, Oxide B, Linux B.

Each boot runs five rotated rounds of 20,000 successful operation iterations after 100 warmups. Every row completed without an error. Each number is the median of five batch averages for that boot, in ns per iteration. Ratio is the pooled median of ten Oxide batch averages divided by that of ten Linux batch averages. This measures elapsed userspace loop time including the harness, and does not subtract loop or timing overhead. Paired operations include both syscalls. The null writev has one 256-byte iovec. The file I/O uses cached 4 KiB offsets on the same file. The mmap pair uses a new anonymous 4 KiB mapping. The mprotect pair changes one existing anonymous 4 KiB mapping read-only then read-write. The sendmsg/recvmsg pair transfers 256 bytes over a Unix stream socket. Security policy was not loaded in this init-based guest. This is not a loaded-policy or multiworker comparison.

| Operation | Linux A | Linux B | Oxide A | Oxide B | Oxide / Linux |
|---|---:|---:|---:|---:|---:|
| gettid | 39.2 | 39.0 | 53.6 | 54.7 | 1.38× |
| getpid | 39.8 | 40.2 | 56.4 | 57.7 | 1.43× |
| getuid | 38.6 | 38.4 | 84.9 | 77.4 | 2.04× |
| clock_gettime_syscall | 65.0 | 64.5 | 140.8 | 147.2 | 2.24× |
| newfstatat_fd | 106.9 | 109.1 | 186.8 | 178.1 | 1.67× |
| newfstatat_path | 232.0 | 230.2 | 323.6 | 311.2 | 1.35× |
| openat_close | 404.1 | 404.9 | 767.5 | 753.8 | 1.88× |
| dup_close | 109.2 | 108.2 | 188.4 | 184.5 | 1.71× |
| pread_4k | 117.1 | 117.3 | 430.2 | 414.6 | 3.60× |
| pwrite_4k | 157.3 | 159.2 | 521.4 | 523.2 | 3.29× |
| writev_null | 77.6 | 76.7 | 476.8 | 482.5 | 6.18× |
| mmap_munmap_4k | 776.5 | 782.1 | 1422.0 | 1397.6 | 1.81× |
| mprotect_pair | 344.6 | 343.4 | 16497.5 | 16396.0 | 47.78× |
| madvise_dontneed | 108.7 | 111.6 | 371.7 | 379.7 | 3.42× |
| sendmsg_recvmsg_256 | 393.6 | 391.6 | 1321.3 | 1324.9 | 3.37× |
| poll_empty | 68.7 | 69.2 | 192.9 | 192.9 | 2.79× |

Raw per-round elapsed times and completed iterations are in [B3656-syscall-survey.csv](B3656-syscall-survey.csv). The executable source is [syscall-survey.c](../tools/perf/syscall-survey.c) and the PID 1 wrapper is [stat-path-cost-init.c](../tools/perf/stat-path-cost-init.c). Raw serial logs and guest affinity maps are in `/home/nd/ai/percpu-cost/guest/{linux,oxide}-survey-{a,b}.*`. Existing function-entry counts and sampled exclusive estimates for the prior stat workload are in [B3652-stat-functions.csv](B3652-stat-functions.csv). Function-level attribution for the new operation shapes is still required; the end-to-end values above cannot identify a responsible function. Loaded SELinux, cold I/O, concurrent scaling, faults, individual send and receive costs, and ARM timings are not measured here.
