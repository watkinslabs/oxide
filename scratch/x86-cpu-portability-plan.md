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
| OPEN | — | Watchdog inter-CPU skew check; kvm-clock; refined TSC calibration; HPET/PM resume rebase; PIT/HPET global clockevent | clocksource watchdog remote pass, pvclock, refine work | KI-2201..KI-2205 |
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

R1557 rows at `-smp 2`, KVM, `tools/boot-smoke.sh x86 240` (`Reached target basic.target` + serial RX probe, guest powered off). Logs: session scratchpad `R1557-<model>.serial`.
B4089 rows: one attempt per case, `WINDOWS_NOTEPAD=0`, timeout 240 s, branch kernel at cf4b572025. SMP reaches QEMU through boot-smoke `SMP=` → `xtask grub --smp`; the kept serial logs carry no CPU count, so the in-guest CPU count is not independently confirmed. Logs: `/home/nd/oxide/lane-scratch/B4089/matrix/`.

B4088 clock rows (`tools/boot-smoke.sh x86 240`, KVM, SMP 2, alive probe timing `sleep 5`): EPYC-Genoa PASS, `lapic` one-shot rating 150, calibrated bus 1.000 GHz PM-referenced; qemu64 PASS, `lapic` one-shot rating 100 `c3stop`; Skylake-Client PASS, `lapic-deadline`; host PASS, `lapic-deadline`. Clocksource tsc (PIT 4.2 GHz) with HPET watchdog on every model, no demotion. Guest uptime across `sleep 5`: 5.02–5.04 s; host-timed on `host`: 5.032 s. Logs: session scratchpad `B4088-<model>.serial`.
