// Module manifest: x86 CPU topology (`20§2.6`), beside the capability record.
//   dom      — domain levels, CPUID scan result, APIC-ID decomposition (pure).
//   parse    — CPUID scan: extended leaves 1Fh/8000_0026h/0Bh, legacy 1+4 (pure over `Probe`).
//   amd      — AMD/Hygon chain: TOPOEXT re-enable, 8000_0008h, 8000_001Eh, NODE_ID MSR.
//   cache    — L2 cluster and LLC sharing ids from CPUID 4 / 8000_001Dh.
//   record   — per-CPU ids from a scan and the system shifts.
//   system   — package/die/core/thread counts over the registered APIC IDs.
//   siblings — per-CPU records, sibling masks, booted cores.
//   live     — the boot latch, registration, link/unlink, readers.

pub mod dom;
pub mod parse;
mod amd;
mod cache;
pub mod record;
pub mod system;
pub mod siblings;
mod live;

pub use dom::Scan;
pub use parse::parse;
pub use record::Topo;
pub use siblings::{Bits, Policy, DIE_MASK, L2C, LLC, MASK_WORDS, PACKAGE, THREAD};
pub use system::Counts;
pub use live::{booted_cores, counts, initial_apicid_local, link, mask, max_packages, package_sibling, register, topo, unlink};
#[cfg_attr(not(all(target_arch = "x86_64", target_os = "oxide-kernel")), allow(unused_imports))]
pub(super) use live::{boot, secondary};
