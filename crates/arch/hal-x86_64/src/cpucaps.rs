// Module manifest: x86 CPU capability owner (`20§2.2`).
//   feature  — `Feature` numbering, `/proc/cpuinfo` flag names, vendor ids.
//   decode   — CPUID → `CpuCaps` (pure; leaf reader injected).
//   sanitize — dependency closure, forced clears, kernel floor (pure).
//   ids      — Intel model numbers, AMD families.
//   matching — vendor/family/model/stepping table rows, first match.
//   probe    — fault-tolerant MSR/CPUID access the pipeline needs.
//   bugs     — bug-bit numbering, affected-CPU tables, derivation.
//   vendor   — `CpuDev` ops table, selected once by vendor string.
//   intel    — Intel microcode, errata, TSC model rules, fast strings, misc features.
//   amd      — AMD microcode level, Zen generation, init errata, suspend-carried override MSR.
//   hygon    — Hygon early step.
//   centaur  — Centaur early TSC rule, PadLock enables, word 5.
//   zhaoxin  — Zhaoxin early TSC rule, PadLock enables, word 5.
//   tsx      — TSX control: boot decision, per-CPU application.
//   hypervisor — hypervisor platform guarantees (x2APIC without remapping, MSI ext dest).
//   identify — post-decode pipeline order through the selected `CpuDev`.
//   topology — CPUID topology scan, per-CPU records, sibling masks, system counts.
//   live     — the boot record: BSP init, AP intersect, `has`/`set`/`clear`.

pub mod decode;
pub mod feature;
pub mod sanitize;
pub mod ids;
pub mod matching;
pub mod probe;
pub mod bugs;
pub mod vendor;
pub mod intel;
pub mod amd;
pub mod hygon;
pub mod centaur;
pub mod zhaoxin;
pub mod tsx;
pub mod hypervisor;
pub mod identify;
pub mod topology;
mod live;

pub use decode::{CpuCaps, CpuIdent};
pub use feature::{Feature, Vendor};
pub use amd::saves_cpuid_fn1;
pub use live::{clear, has, ident, init_boot, init_secondary, set, words};

#[cfg(test)]
#[path = "cpucaps/tests/mod.rs"]
mod tests;
