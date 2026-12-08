# x86 CPU portability plan

Spec: `20§2` (floor, capability record, optional layers), `20§9.1`, `20§11.1`, `20§12`. Order: plain x86-64 boots first, then each newer feature layers on a working baseline.

## 1 Items

| Status | Branch | Item | Linux mechanism mirrored | Row |
|---|---|---|---|---|
| DONE | R1557 | Capability record `cpucaps`: decode, vendor init, dependency-closure sanitize, RDRAND self-test, floor check BSP+AP, AP intersection; arch consumers migrated | per-CPU capability words, cpuid dependency table, boot-CPU ∩ secondaries, verify-CPU floor | — |
| DONE | R1557 | Kernel codegen `cpu = x86-64` (was v3) | kernel built `-march=x86-64` | — |
| DONE | R1557 | Boot HHDM 2 MiB fallback without PDPE1GB; usable RAM clipped to 64 GiB window | direct map uses GB pages only when GBPAGES | KI-2188 (follow-up) |
| DONE | R1557 | RDRAND gated + self-test | RDRAND sanity test at identify | — |
| DONE | R1557 | TSC-deadline gated by feature; periodic fallback no longer restarts | LAPIC timer mode chosen from TSC_DEADLINE_TIMER | — |
| DONE | R1557 | xstate plan: XCR0 from CPUID.0Dh within buffer, withdraw dropped features, APs follow BSP | xstate init: max features → clear features of disabled components | — |
| DONE | R1557 | `OXIDE_QEMU_CPU` (`x86_cpu_model`), default host/KVM, Haswell-v4/TCG | — | — |
| DONE | R1557 | `AT_HWCAP` = CPUID.1 EDX; `/proc/cpuinfo` flags from record; NT feature vector from record | ELF_HWCAP = capability word 0; cpuinfo renders capability flags | — |
| OPEN | — | Direct map sized from the memory map (remove 64 GiB clip on no-GBPAGES) | kernel physical mapping init over e820 RAM ranges | KI-2188 |
| DONE | B4088 | Calibrated LAPIC one-shot clockevent when no TSC-deadline; no-ARAT timer-stop C-states marked and skipped (HPET broadcast: KI-2200) | lapic one-shot + calibration against PM timer/HPET | KI-2189 |
| DONE | B4088 | Clocksource: HPET / acpi_pm, TSC watchdog, unstable-TSC demotion; TSC frequency order 15h/16h/MSR/PIT/reference | clocksource rating + watchdog | KI-2190 |
| DONE | B4095 | Watchdog inter-CPU skew round; AP bring-up TSC warp test + TSC_ADJUST store/align/compensate | clocksource watchdog remote skew, check_tsc_sync_source/target, tsc_store_and_check_tsc_adjust | KI-2201 |
| OPEN | — | kvm-clock; refined TSC calibration; HPET/PM resume rebase; PIT/HPET global clockevent | pvclock, refine work | KI-2202..KI-2205 |
| DONE | B4095 | Intel/Centaur/Zhaoxin vendor hook bodies (TSC model rules, fast strings, MISC_FEATURES shadow, PadLock, word 5), TSX control; clockevent-owned deadline arming (TimerOps::set_oneshot deleted) | early_init_intel/init_intel, init_intel_misc_features, tsx_init/tsx_ap_init, centaur/zhaoxin init, lapic_next_deadline | KI-2230, KI-2231 |
| OPEN | — | PCID/INVPCID per-AS ASIDs with flush fallback | PCID with INVPCID or CR3-based flush | KI-2191 |
| DONE | B4091 | SMEP enable | setup_smep when present | KI-2192 |
| OPEN | — | SMAP (STAC/CLAC in uaccess) ; UMIP + user SGDT/SIDT/SMSW/SLDT/STR emulation | setup_smap / setup_umip + #GP emulation | KI-2213, KI-2214 |
| OPEN | — | AMX: ARCH_REQ_XCOMP_PERM + XFD dynamic fpstate; per-task fpstate sized from CPUID (drop 4096 const) | dynamic fpstate, XFD first-use trap, permission | KI-2193 |
| OPEN | — | XSAVEOPT/XSAVEC/XSAVES selection | xsave variant alternatives | KI-2194 |
| DONE | B4091 | CPU bug bits (affected-CPU tables + ARCH_CAPABILITIES), microcode revision, TSC-deadline microcode errata, AMD init errata (incl. Zenbleed, erratum 1386, RDRAND hide + S3 carry), Intel microcode errata; `/proc/cpuinfo` bugs | bug derivation + vendor init | KI-2195 |
| OPEN | — | vulnerabilities sysfs + mitigation selection; mechanisms (KPTI, VERW, retpoline/rethunk, IBPB/STIBP/SSBD, eIBRS, swapgs fence); old-microcode table; E400 C1E; SYSRET_SS/NULL_SEG consumers; AMD init gaps | mitigation select/update/apply | KI-2215..KI-2221 |
| OPEN | — | aarch64 cpufeature record from ID_AA64* with system-wide safe-value sanitize; HWCAP from it | arm64 cpufeature | KI-2196 |
| OPEN | — | NX/TSC/APIC floor deviation | NX optional via supported-PTE mask; PIC path | KI-2197 |
| DONE | B4089 | `run-smokes.sh` and qemu-mcp ask `xtask qemu-cpu` (the one `-cpu` policy; honours `OXIDE_QEMU_CPU`) | — | KI-2198 |
| DONE | B4089 | CPU-model regression matrix: `make cpu-matrix-x86` / `tools/cpu-matrix-x86.sh` (models × SMP × KVM + TCG control); results `§2` | — | KI-2199 |
| DONE | B4089 | Signal-handler entry resets user xstate to init, PKRU to default (`sched::fpu_user`) | `fpu__clear_user_states` in signal delivery | KI-2208 |
| OPEN | — | Firefox crash on `-cpu host` (KI-2138 on B4075): not reproduced; xstate preserved (probe); KI-2209 FIXED B4090 (clone(CLONE_NEWNET) held the netns state map, NET_RX on the same CPU spun on it; both netns locks now BH-safe); open: KI-2210 #DF on released kstack, startup SIGSEGV in libxul (2/5 launches, B4090 v3) | B4090 | KI-2212 |
| DONE | B4099 | CPU topology: CPUID 1Fh/8000_0026h/0Bh, AMD 8000_0008h/8000_001Eh/NODE_ID, legacy 1+4; APIC-ID decomposition; per-CPU record + sibling masks; MADT package/core counts; consumers TSC trust, TSC sync package sibling, sysfs topology, cpuinfo (sched domains absent: KI-2260; arm: KI-2261) | x86 topology scan, topology_register_apic counts, set_cpu_sibling_map | KI-2244 |
| DONE | B4093 | Coherence pass: vendor ops table, CPUID_FAULT/EST/HW_PSTATE capabilities, one MSR accessor + number table, one xfeature table + `user_xfeatures`, TSC rate/PIT/rdtsc in the clocksource owner, one `-cpu` policy (`§3`) | cpu_dev table, cpufeature bits, msr-index, enum xfeature, tsc owner | KI-2229..KI-2233 |

## 2 Matrix

Target: `basic.target` via `tools/boot-smoke.sh x86`, `-smp 2` unless noted, KVM.

| Model | Result | Evidence |
|---|---|---|
| qemu64 (AMD sig, no XSAVE/1G/TSC-deadline) | PASS 11 s | optional: x2apic only; FXSAVE path; periodic tick |
| Nehalem (x86-64-v2 proxy; QEMU here has no `x86-64-v2` model) | PASS 11 s | optional: x2apic only |
| Skylake-Client | PASS 11 s | xcr0=0x7 area=832; tsc_deadline, pcid, smep/smap, avx2 |
| Icelake-Server | PASS 11 s | xcr0=0x2e7 area=2440 (host layout under KVM) |
| Icelake-Server,vendor=GenuineIntel | PASS 11 s | Intel vendor path (PAT, CPUID-fault MSR probe) |
| EPYC-Genoa | PASS 11 s | xcr0=0x2e7 area=2440; no tsc_deadline → periodic tick |
| host (Threadripper 7960X, Zen 4) | PASS 11 s | xcr0=0x2e7 area=2440; avx512f, pku, pdpe1gb |
| qemu64, SMP 1 | PASS 13 s | B4089 `tools/cpu-matrix-x86.sh`; FXSAVE path (no XSAVE) |
| qemu64, SMP 8 | PASS 23 s | FXSAVE path |
| host, SMP 1 | PASS 11 s | xcr0=0x2e7 area=2440 |
| host, SMP 8 | PASS 11 s | xcr0=0x2e7 area=2440 |
| qemu64, SMP 2, TCG | PASS 19 s | userspace alive probe answered on serial; FXSAVE path |
| host, SMP 4 (GNOME + Firefox) | 6 boots reached GNOME | `tools/guest-xstate-check.py`; xstate probe PASS; Firefox: KI-2212, #DF KI-2210; wedge KI-2209 fixed (B4090 v3: 5 launches, no wedge) |
| qemu64 SMP 4 | NOT RUN | boot budget; host SMP 4 covered by the GNOME runs |

| qemu64, SMP 2 (B4093) | PASS 13 s | FXSAVE path; vendor ops table, CPUID_FAULT capability, clocksource `tsc` with watchdog |
| Skylake-Client, SMP 2 (B4093) | PASS 11 s | xcr0=0x7 area=1048 (R1557: 832; KI-2233) |
| Icelake-Server, SMP 2 (B4093) | PASS 13 s | xcr0=0x2e7 area=2440 |
| EPYC-Genoa, SMP 2 (B4093) | PASS 11 s | xcr0=0x2e7 area=2440 |
| host, SMP 2 (B4093) | PASS 11 s | xcr0=0x2e7 area=2440 |

| qemu64, SMP 2 (B4095) | PASS 11 s | `TSC synchronization [CPU#0 -> CPU#1]: passed` (no TSC_ADJUST: warp test ran); periodic tick path |
| Skylake-Client, SMP 2 (B4095) | PASS 11 s | warp test passed; `lapic-deadline` armed by the clockevent |
| Skylake-Client,vendor=GenuineIntel, SMP 2 (B4095) | PASS 11 s | Intel hooks under KVM (MISC_FEATURES reset via shadow, TSX, fast strings); warp test passed |
| Icelake-Server,vendor=GenuineIntel, SMP 2 (B4095) | PASS 11 s | Intel hooks; xcr0=0x2e7 area=2440; warp test passed |
| EPYC-Genoa, SMP 2 (B4095) | PASS 11 s | calibrated `lapic` one-shot; warp test passed |
| host, SMP 2 (B4095) | PASS 11 s | TSC_ADJUST sibling path (no warp test, as for a same-package CPU); watchdog on, no skew demotion |
| host, SMP 8 (B4095) | PASS 11 s | 7 APs via TSC_ADJUST sibling path; watchdog skew rounds across 8 CPUs, no demotion |

R1557 rows at `-smp 2`, KVM, `tools/boot-smoke.sh x86 240` (`Reached target basic.target` + serial RX probe, guest powered off). Logs: session scratchpad `R1557-<model>.serial`.
| host, 16 = 2 sockets × 4 cores × 2 threads (B4099) | PASS 15 s | packages=2, cores/pkg 4, threads/core 2; sysfs cpu8 pkg 1 core 0 threads 8-9 package 8-15; cpuinfo siblings 8 / cpu cores 4; no invtsc ⇒ AMD 2-package TSCs unsynchronized ⇒ hpet (reference rule, was dead at packages=1) |
| EPYC-Genoa, same topology (B4099) | PASS 15 s | same topology lines; hpet (unsynchronized) |
| Skylake-Client, same topology (B4099) | PASS 13 s | packages=2; AMD vendor under KVM ⇒ unsynchronized ⇒ hpet |
| host, SMP 2 (B4099) | PASS 11 s | packages=1, cores/pkg 2; tsc |
| host,+invtsc, same topology (B4099) | FAIL 2/2 | `TSC synchronization [CPU#0 -> CPU#8]: passed` (cross-socket warp test ran; CPUs 9-15 took the socket-1 TSC_ADJUST); then I/O stall / RCU stall before basic.target: KI-2265 |

B4099 rows: `tools/cpu-matrix-x86.sh` with `<model>:16,sockets=2,cores=4,threads=2:kvm`, one attempt each, timeout 240 s, branch kernel at e86e413957. Logs: `/home/nd/oxide/lane-scratch/B4099/matrix{,2,3}/`.

B4089 rows: one attempt per case, `WINDOWS_NOTEPAD=0`, timeout 240 s, branch kernel at cf4b572025. SMP reaches QEMU through boot-smoke `SMP=` → `xtask grub --smp`; the kept serial logs carry no CPU count, so the in-guest CPU count is not independently confirmed. Logs: `/home/nd/oxide/lane-scratch/B4089/matrix/`.

B4088 clock rows (`tools/boot-smoke.sh x86 240`, KVM, SMP 2, alive probe timing `sleep 5`): EPYC-Genoa PASS, `lapic` one-shot rating 150, calibrated bus 1.000 GHz PM-referenced; qemu64 PASS, `lapic` one-shot rating 100 `c3stop`; Skylake-Client PASS, `lapic-deadline`; host PASS, `lapic-deadline`. Clocksource tsc (PIT 4.2 GHz) with HPET watchdog on every model, no demotion. Guest uptime across `sleep 5`: 5.02–5.04 s; host-timed on `host`: 5.032 s. Logs: session scratchpad `B4088-<model>.serial`.

B4095 rows: `tools/cpu-matrix-x86.sh` one attempt per case, KVM, timeout 240 s, branch kernel at fef14ba631 (serial carries the new `TSC synchronization` line). Logs: `/home/nd/oxide/lane-scratch/B4095/matrix/`.

B4093 rows: `tools/cpu-matrix-x86.sh` one attempt per case, KVM, timeout 240 s, branch kernel at 0bbdf20166 (ELF carries `cpucaps::vendor`/`hygon` symbols). Logs: `/home/nd/oxide/lane-scratch/B4093/matrix/`.

## 3 Coherence audit (B4093)

Reference shape per area vs the tree after R1557/B4088/B4089/B4090/B4091. Action `B4093` = fixed in this lane (old site deleted); a KI = filed with its migration.

| Area | Site | Divergence | Reference shape | Action |
|---|---|---|---|---|
| CPU ident | `cpucaps/identify.rs` `match c.id.vendor` ×2 | scattered vendor `if`s instead of an ops table | one `cpu_dev` per vendor (early_init/bsp_init/init), selected once by vendor string | B4093: `cpucaps::vendor::CpuDev` table (`CPU_DEVS`, `cpu_dev`, `dev_of`); pipeline calls `(dev.early_init)`/`bsp_init`/`init` |
| CPU ident | `cpucaps/feature.rs` `VENDOR_IDS`/`vendor_of` | second vendor-string table beside the vendor code | `c_ident` strings live in each `cpu_dev` | B4093: strings moved into `CpuDev.ident`; `feature.rs` keeps only the enum |
| CPU ident | `cpucaps/decode.rs` `vendor_init` | vendor step (invariant TSC → CONSTANT/NONSTOP_TSC) inside the pure decoder | each vendor's early_init sets it | B4093: `vendor::early_init_tsc` from Intel/AMD/Hygon/Centaur/Zhaoxin early hooks; decoder vendor-free (pinned by test) |
| CPU ident | `amd::bsp_init` vendor guard; Hygon = inline microcode read in identify | special-case path | Hygon has its own `cpu_dev` | B4093: `cpucaps/hygon.rs` device; AMD guard deleted |
| CPU ident | `identify::saves_cpuid_fn1` | AMD suspend match in the generic pipeline | AMD family match beside the AMD code | B4093: moved to `amd.rs` |
| CPU ident | `CpuIdent::amd_ext21_eax` | duplicate of capability word 20 (not intersected) | one capability word | B4093: field deleted; `GP_ON_USER_CPUID` feature |
| CPU ident | Intel P4/Core CONSTANT_TSC model rule, MISC_FEATURES shadow, Centaur/Zhaoxin init | missing hook bodies | per-vendor early/init | B4095 (KI-2231 fixed; Hygon/AMD: KI-2221) |
| CPU ident | `cpuid.rs` `vendor()`/`family_model()`/`brand()`/`hypervisor_present()` | compatibility shims over the record | `boot_cpu_data` fields, `boot_cpu_has` | B4093: shims deleted; procfs, power, kmain, boot_debug, nt_info, cpuidle read `cpucaps::ident()`/`has()` |
| CPU ident | `cpuid.rs::initial_apic_id` via `fault.rs::fault_cpu` | runtime CPUID per fault report | per-CPU number from bring-up | KI-2232 |
| Feature consumers | `cpuid_fault.rs` lazy `KIND` cache + own `rdmsr_safe(PLATFORM_INFO)` | second registry + raw MSR feature probe outside identification | `X86_FEATURE_CPUID_FAULT` set in Intel misc-features init / AMD init; toggle by vendor | B4093: `CPUID_FAULT` capability set by `intel::init`/`amd::init`; `cpuid_fault_kind` = record + vendor; cache deleted |
| Feature consumers | `cpufreq.rs` `backend_from_cpuid` (vendor strings, raw leaf 1 / 8000_0007 words) | raw probe + vendor-string test | `cpu_has(EST)`, `cpu_has(HW_PSTATE)`, EST first | B4093: `EST`/`HW_PSTATE` features (HW_PSTATE scattered from 8000_0007h); `backend_of(est, hw_pstate)` |
| Feature consumers | `syscall.rs` CSTAR, `firmware/.../cpuidle/x86.rs`, `nt_info/arch_x86.rs` | vendor-string byte compares | `x86_vendor == X86_VENDOR_*` | B4093: `cpucaps::Vendor` compares; 0 vendor-string compares left outside `vendor.rs` |
| Feature consumers | `exec/.../processor_features.rs` hosted `local()` | second CPUID→feature mapper | one decoder | B4093: hosted path runs `cpucaps::decode`+`sanitize`; kernel and hosted share `from_record` |
| MSR access | private `rdmsr`/`wrmsr` asm in `syscall.rs`, `cpufreq.rs`, `cpuid_fault.rs`, `regs.rs::read_efer`, `timer.rs` (TSC deadline), `arch-irq/lapic/regs.rs`; `rdmsr_safe` homed in `cpuid_fault.rs` | six copies of one primitive | one msr accessor set | B4093: `cpu::{rdmsr, wrmsr, rdmsr_safe, wrmsr_safe}` only (re-exported for arch-irq); copies deleted |
| MSR access | MSR numbers in `cpuid_fault.rs::msr`, `cpufreq.rs`, `clocksource/freq.rs`, `timer.rs` | numbers outside the MSR table | one msr-index table | B4093: all in `msr.rs` |
| CPU bugs | `cpucaps/bugs.rs` bug set; errata in vendor init | matches | one bug set, errata in vendor init | none; mitigation module absent: KI-2215..KI-2220 |
| xstate | `XFEATURE_MASK_FPSSE` ×3 (`signal/xstate.rs`, `sanitize.rs`, syscalls `xcomp.rs`), AVX512/AMX in `fpu/plan.rs`, component numbers + user masks in syscalls `xcomp.rs` | four copies of the component table | one `enum xfeature` + masks | B4093: `syscall::xfeature` (ABI crate, both arches); hal fpu/plan/signal/sanitize and syscalls import it |
| xstate | `arch_prctl_abi::xcomp_supported(xsave_active, xcr0)` in the slot | supported-set policy outside the FPU owner | `fpu_user_cfg.max_features` from fpu init | B4093: `hal_x86_64::user_xfeatures()` (FPU owner) over `xfeature::user_xfeatures`; ARCH_GET_XCOMP_SUPP/PERM read it |
| xstate | `fpu.rs` CPUID.0Dh read after XSETBV | raw CPUID | xstate init reads 0Dh after programming XCR0 | none (inside the owner) |
| xstate | per-task buffer `ARCH_FPU_SIZE` 4096, XSAVEOPT/C/S selection | fixed size | dynamic fpstate sized from CPUID | KI-2193, KI-2194 |
| Clocks | `timer.rs` `TSC_KHZ`/`set_tsc_khz`/`calibrate_tsc_khz`/`rdtsc`/`pio_*` | TSC rate, PIT gate and counter outside the clocksource owner | `tsc_khz`, PIT calibration in the TSC code | B4093: `clocksource/tsc.rs` (`tsc_khz`, PIT gate via `io`), `clocksource/hw::tsc` the one `rdtsc`; timer.rs keeps RTC + TimerOps |
| Clocks | `crng/src/hw.rs` inline `rdtsc` | raw counter read | `get_cycles` | B4093: reads `clocksource::hw::tsc()` |
| Clocks | `X86TimerOps::set_oneshot` writes `IA32_TSC_DEADLINE`; called by the lapic clockevent | device programming split across HAL trait and clockevent | lapic deadline `set_next_event` inside the clockevent device | B4095: clockevent converts, `lapic::timer_next_deadline` writes; `set_oneshot` deleted on both arches; duplicate MSR number in `lapic/timer.rs` deleted (KI-2230 fixed) |
| Clocks | `procfs/cpuinfo.rs` `cpu MHz` = `tsc_khz` | different source | APERF/MPERF or cpu_khz | KI-2232 |
| Clocks | clocksource rating/watchdog/selection, clockevent rating/per-CPU, LAPIC calibration in `clockevent/x86.rs` | matches | one framework each | none; open gaps KI-2201..KI-2205 |
| HWCAP/cpuinfo/NT | `AT_HWCAP` = word 0; cpuinfo flags/bugs from `FLAGS`/`BUG_FLAGS`; NT vector from record | matches | derived from `boot_cpu_data` | B4093: cpuinfo/NT identity read `cpucaps::ident()` directly; `est`, `cpuid_fault`, `hw_pstate` now named flags |
| QEMU model | `tools/accept.py`, `tools/s3-resume-gate.py`, `tools/perf/paired-guests.sh`, `tools/conformance/fstests/run.sh` hard-code `-cpu Haswell-v4` | second `-cpu` policy | one rule | B4093: all ask `xtask qemu-cpu`; `qemu-native-q35-accept.sh` (`-S`, device realization only) passes no `-cpu` |
| netns | `net/src/net_ns/state.rs` `NET_NS` id-keyed map | second registry beside `NetworkNamespace` | per-net state on the namespace object via the device/socket pointer | KI-2229 (3-step migration) |

Counts: CPU ident 9 (7 fixed), feature consumers 4 (4), MSR access 2 (2), bugs 0, xstate 4 (2; 2 already filed), clocks 5 (2; 2 filed), HWCAP/NT 1 (1), QEMU 1 (1), netns 1 (filed).

Grep proof (B4093 tip): `grep -rnE '__cpuid|cpuid_count\(' --include=*.rs crates | grep -v /tests/ | grep -vE 'cpucaps/|hal-x86_64/src/cpuid.rs|hal-x86_64/src/fpu.rs'` → 2 lines, neither a feature probe: `exec` hosted `local()` feeding `cpucaps::decode`, `membarrier` serializing `cpuid(0)`. MSR instruction sites outside `cpu.rs`: only `global_asm!` entry/trampoline paths (context switch FS/GS, fault stub GS read, AP/resume EFER). Feature-MSR reads outside `cpucaps`: 0 (`clocksource/freq.rs` `PLATFORM_INFO` ratio read is TSC calibration). Vendor-string compares outside `cpucaps/vendor.rs`: 0.
