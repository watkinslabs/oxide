// Module manifest: x86 CPU capability owner (`20§2.2`).
//   feature  — `Feature` numbering, `/proc/cpuinfo` flag names, vendor ids.
//   decode   — CPUID → `CpuCaps` (pure; leaf reader injected).
//   sanitize — dependency closure, forced clears, kernel floor (pure).
//   live     — the boot record: BSP init, AP intersect, `has`/`set`/`clear`.

pub mod decode;
pub mod feature;
pub mod sanitize;
mod live;

pub use decode::{CpuCaps, CpuIdent};
pub use feature::{Feature, Vendor};
pub use live::{clear, has, ident, init_boot, init_secondary, set, words};

#[cfg(test)]
#[path = "cpucaps/tests/mod.rs"]
mod tests;
