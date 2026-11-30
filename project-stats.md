cargo run -p xtask -- stats 
# oxide2 kernel stats

_Generated: 2026-11-30 10:49:25 UTC. Vendored third-party code (`vendor/`) is excluded from every figure._

## Scale

| Metric | Value |
|---|---:|
| Tracked files | 11687 |
| Crates | 211 |
| Workspace members | 174 |
| Code files / LOC | 10927 / 1554814 |
| Rust files / LOC | 10393 / 1506163 |
| Docs files / LOC | 401 / 53218 |
| Commits | 21696 |
| Merged PRs | 7057 |

## Composition

| Group | Path | Crates | Rust files | Rust LOC |
|---|---|---:|---:|---:|
| Kernel subsystems | `crates/kernel/` | 105 | 9041 | 1301592 |
| Device drivers | `crates/drivers/` | 37 | 560 | 89829 |
| Arch / HAL | `crates/arch/` | 7 | 222 | 40264 |
| Shared kernel libs | `crates/shared/` | 28 | 328 | 44558 |
| Userspace libs | `crates/user/` | 0 | 0 | 0 |
| Build tooling | `tools/` | 2 | 67 | 9044 |

## Kernel subsystems (105)

| Crate | Rust files | Rust LOC |
|---|---:|---:|
| `syscalls` | 1839 | 202103 |
| `net` | 692 | 121490 |
| `f2fs` | 671 | 108128 |
| `sched` | 570 | 87689 |
| `vfs` | 566 | 80123 |
| `fs` | 463 | 75047 |
| `ext4` | 341 | 59388 |
| `ipc` | 481 | 53700 |
| `modules` | 251 | 41615 |
| `bluetooth` | 194 | 28229 |
| `security` | 151 | 24205 |
| `mm-vmm` | 126 | 22249 |
| `mm-pmm` | 139 | 20138 |
| `netlink` | 102 | 17540 |
| `procfs` | 114 | 15774 |
| _90 more_ | | 344174 |

## Device drivers (37)

Crate name states the hardware each covers.

| Crate | Rust files | Rust LOC |
|---|---:|---:|
| `drm` | 53 | 9804 |
| `drv-virtio-input` | 49 | 7302 |
| `drv-zram` | 42 | 6012 |
| `drv-hda` | 43 | 5930 |
| `virtio` | 26 | 5879 |
| `drv-virtio-gpu` | 28 | 5369 |
| `drv-xhci` | 27 | 4640 |
| `drv-virtio-blk` | 25 | 4556 |
| `drv` | 26 | 3639 |
| `fbcon` | 22 | 3232 |
| `drv-ahci` | 13 | 2871 |
| `drv-virtio-net` | 18 | 2722 |
| `drv-nvme` | 17 | 2540 |
| `pci` | 14 | 2447 |
| `drv-vivid` | 11 | 2322 |
| `drv-virtio-snd` | 14 | 2071 |
| `drv-loop` | 13 | 1927 |
| `drv-e1000` | 9 | 1808 |
| `drv-uart-16550` | 9 | 1680 |
| `fbdev` | 8 | 1512 |
| `drv-ps2-keyboard` | 13 | 1372 |
| `vt` | 6 | 1082 |
| `drv-uart-pl011` | 4 | 979 |
| `drv-atlantic` | 10 | 965 |
| `drv-virtio-vsock` | 6 | 835 |
| `drv-virtio-rng` | 5 | 777 |
| `drv-virtio-fs` | 6 | 773 |
| `drv-virtio-9p` | 7 | 739 |
| `drv-mac80211-hwsim` | 6 | 732 |
| `drv-rtl8125` | 7 | 629 |
| `drv-simplefb` | 5 | 616 |
| `drv-vhci` | 6 | 616 |
| `drv-igc` | 6 | 500 |
| `drv-virtio-pmem` | 2 | 400 |
| `drv-bochs` | 1 | 318 |
| `drv-serial` | 1 | 129 |
| `usb-core` | 2 | 104 |

## Arch / HAL (7)

| Crate | Rust files | Rust LOC |
|---|---:|---:|
| `hal-x86_64` | 70 | 14456 |
| `hal-aarch64` | 73 | 13636 |
| `hal` | 40 | 6911 |
| `boot-aarch64` | 26 | 3789 |
| `boot-x86_64` | 9 | 1377 |
| `kernel-bin-x86_64` | 2 | 54 |
| `kernel-bin-aarch64` | 2 | 41 |

## Syscall ABI

| Metric | Value |
|---|---:|
| `NR_*` slots declared | 385 |
| ABI shim slot files | 275 |
| Compliance-matrix rows | 385 |

| Status | Count | Share |
|---|---:|---:|
| `IMPL` | 368 | 95.6% |
| `LINUX-ENOSYS` | 17 | 4.4% |

## Supported surface

| Kind | Count | Names |
|---|---:|---|
| Filesystems | 0 | _none detected_ |
| Address families | 7 | `BLUETOOTH`, `INET`, `INET6`, `NETLINK`, `PACKET`, `UNIX`, `VSOCK` |
| Socket types | 6 | `DGRAM`, `PACKET`, `RAW`, `RDM`, `SEQPACKET`, `STREAM` |
| IP protocols | 8 | `ICMP`, `ICMPV6`, `IP`, `MPTCP`, `RAW`, `SCTP`, `TCP`, `UDP` |

## Specs and tests

| Metric | Value |
|---|---:|
| Specs in `docs/` | 265 |
| DRAFT / FROZEN / unmarked | 21 / 175 / 69 |
| Hosted test functions | 33397 |

## Health

| Metric | Value |
|---|---:|
| Issue rows OPEN | 686 |
| Issue rows IN-PROGRESS | 34 |
| Issue rows FIXED | 0 |
| Files at/over the 500-line split cutoff | 59 |
| Files over the 1000-line hard cap | 8 |

| Largest over the split cutoff | LOC |
|---|---:|
| `crates/kernel/syscalls/src/nt_dispatch.rs` | 1903 |
| `crates/kernel/syscall/src/nt.rs` | 1711 |
| `crates/kernel/syscalls/src/nt_rtl.rs` | 1697 |
| `crates/kernel/syscalls/src/nt_file.rs` | 1301 |
| `userspace/probes/windows-runtime/src/lib.rs` | 1201 |
| `crates/kernel/exec/src/tests/pe_loader.rs` | 1069 |
| `crates/kernel/syscall/src/nt/tests.rs` | 1069 |
| `docs/windows.md` | 1009 |
| `crates/kernel/exec/src/pe_loader/ntdll_catalog.rs` | 837 |
| `docs/15-syscall-abi.md` | 790 |
| `crates/kernel/syscalls/src/nt_rtl_ansi.rs` | 786 |
| `crates/kernel/exec/src/pe_loader.rs` | 759 |
| `crates/shared/pe/src/parser.rs` | 736 |
| `crates/kernel/netlink/src/rtnetlink/route_ops.rs` | 680 |
| `crates/kernel/syscalls/src/nt_registry.rs` | 662 |

## Language mix

| Language | Files | LOC | Share |
|---|---:|---:|---:|
| Rust | 10393 | 1506163 | 90.9% |
| Markdown | 401 | 53218 | 3.2% |
| Other | 99 | 40813 | 2.5% |
| C/C++ | 384 | 24859 | 1.5% |
| Python | 82 | 15396 | 0.9% |
| Shell | 63 | 7841 | 0.5% |
| Config | 222 | 6491 | 0.4% |
| Text | 22 | 1080 | 0.1% |
| Assembly | 5 | 555 | 0.0% |

## Largest files

| File | LOC | Language |
|---|---:|---|
| `scratch/archive/B3629-uart-one-pixel-update-regions.log` | 13730 | Other |
| `scratch/archive/fixed-issues.md` | 5844 | Markdown |
| `Cargo.lock` | 3480 | Other |
| `scratch/archive/done/network-plan.md` | 2377 | Markdown |
| `scratch/C1583-ext4-cases.csv` | 2240 | Other |
| `crates/kernel/syscalls/src/nt_dispatch.rs` | 1903 | Rust |
| `crates/kernel/syscall/src/nt.rs` | 1711 | Rust |
| `crates/kernel/syscalls/src/nt_rtl.rs` | 1697 | Rust |
| `tools/kpi-header-smoke.c` | 1595 | C/C++ |
| `scratch/archive/done/driver_anal.md` | 1531 | Markdown |
| `tools/qemu-mcp/server.py` | 1340 | Python |
| `crates/kernel/syscalls/src/nt_file.rs` | 1301 | Rust |
| `userspace/probes/Cargo.lock` | 1287 | Other |
| `scratch/archive/evidence/kexec-arm-relocation.log` | 1206 | Other |
| `userspace/probes/windows-runtime/src/lib.rs` | 1201 | Rust |
