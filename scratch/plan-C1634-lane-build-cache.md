# C1634 lane build/cache architecture

| Status | Branch | Stage | Exit condition |
|---|---|---|---|
| DONE | C1634-lane-build-cache | Kernel artifacts | `make x86` and `make arm` keep their interface, build through stable-path lane isolation into distinct per-arch targets, never stage rootfs media, and publish the ELF consumed by analysis gates. Cold dual release build: 205.97 s wall with both fat-LTO links concurrent; unchanged warm build: 0.50 s. |
| DONE | C1634-lane-build-cache | Gate scheduling | x86/ARM builds make real concurrent progress; pre-push computes changed packages plus reverse dependants, builds the unified test graph once, then isolates only that closure. Full isolation remains available for CI. A syscalls change selects 6 crates: cold hosted/test-build 44.8/82.0 s; warm 1.2/4.8 s. RED controls prove selection and diagnostics. |
| TODO | C1634-lane-build-cache | Image profiles | Packed profile roots remain immutable and shared; each build namespace references a finalized cached root and owns only writable home/test media. `make qemu-x86`, `make qemu-x86-games`, and existing profile shortcuts retain their spelling. |
| DONE | C1634-lane-build-cache | Cache lifecycle | Make targets report usage, publish one immutable host seed, dry-run reclamation, and explicitly reclaim only inactive lane caches. Shared locks protect running Cargo and checked-out lanes. Host target fell from 28.76 GiB exclusive to 0 after seeding; a fresh 30.02 GiB apparent lane cloned and reused xtask in 2.85 s with 0 exclusive bytes. |
| TODO | C1634-lane-build-cache | Qualification | Cold/warm timing and Btrfs exclusive-byte measurements are recorded against the old pipeline; both arch target builds and representative default/games image preparation pass without boot-looping. |

Constraints: the Makefile remains the public interface; QEMU/KVM stays host-side; worktrees never share a writable Cargo target; full images are not copied when a kernel-only artifact is requested; absence of optional compiler-cache tooling must degrade to a correct local build, not a failed build.
