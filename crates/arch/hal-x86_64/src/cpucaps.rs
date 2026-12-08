// Module manifest: x86 CPU capability owner (`20§2.2`).
//   feature  — `Feature` numbering, `/proc/cpuinfo` flag names, vendor ids.
//   decode   — CPUID → `CpuCaps` (pure; leaf reader injected).
//   sanitize — dependency closure, forced clears, kernel floor (pure).
//   ids      — Intel model numbers, AMD families.
//   matching — vendor/family/model/stepping table rows, first match.
//   probe    — fault-tolerant MSR/CPUID access the pipeline needs.
//   bugs     — bug-bit numbering, affected-CPU tables, derivation.
//   intel    — Intel microcode revision, microcode errata, init errata.
//   amd      — AMD microcode level, Zen generation, init errata.
//   identify — post-decode pipeline order; suspend-carried override MSR.
//   live     — the boot record: BSP init, AP intersect, `has`/`set`/`clear`.

pub mod decode;
pub mod feature;
pub mod sanitize;
pub mod ids;
pub mod matching;
pub mod probe;
pub mod bugs;
pub mod intel;
pub mod amd;
pub mod identify;
mod live;

pub use decode::{CpuCaps, CpuIdent};
pub use feature::{Feature, Vendor};
pub use identify::saves_cpuid_fn1;
pub use live::{clear, has, ident, init_boot, init_secondary, set, words};

#[cfg(test)]
#[path = "cpucaps/tests/mod.rs"]
mod tests;
