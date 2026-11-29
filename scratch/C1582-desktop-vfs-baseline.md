# Matched desktop and VFS measurements

| Status | Branch | Work |
|---|---|---|
| Active | C1582-desktop-vfs-baseline | KI-0930. Compare guest kernels using one Fedora ext4 root, tools and terminal action. |
| Active | C1582-desktop-vfs-baseline | Warm pathname throughput at 1, 2 and 4 workers, same file or per-worker file. |
| Pending | C1582-desktop-vfs-baseline | Inspect the highest excess count or cost. Attribute a mechanism with a focused control before changing kernel code. |

Use disposable images, x86-64 KVM, four vCPUs, matching RAM, sequential runs.
Record kernel and binary identity, filesystem, observed CPUs, successful iterations
and raw repetitions. Use five repetitions per VFS case. Time only warmed workers
opening and closing or reading metadata. Trace a separate terminal action through
the first prompt. Record errors and process identity. Traced times include tracer cost.
