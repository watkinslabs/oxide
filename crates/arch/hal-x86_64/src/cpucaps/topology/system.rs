// System-wide topology (`20§2.6`): unit counts, under the domain shifts the
// boot CPU latched, over every firmware-registered APIC ID
// (present and hotpluggable), each level's units being the distinct
// APIC IDs with the bits below that level cleared. Pure.

use super::dom::*;

/// System counts derived from the registered APIC IDs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Counts {
    pub packages: u32,
    pub dies: u32,
    pub dies_per_package: u32,
    pub threads_per_core: u32,
    pub cores_per_package: u32,
    pub threads_per_package: u32,
}

impl Counts {
    /// One package of one thread: the state before registration. # C: O(1)
    pub const ONE: Counts = Counts { packages: 1, dies: 1, dies_per_package: 1, threads_per_core: 1,
                                     cores_per_package: 1, threads_per_package: 1 };
}

/// Distinct level-`dom` units among `apics` whose level-`within` unit is
/// `scope` (`None`: all). # C: O(n²)
fn units(shifts: &[u32; NDOM], apics: &[u32], dom: usize, within: Option<(usize, u32)>) -> u32 {
    let inside = |a: u32| within.is_none_or(|(w, id)| level_apicid(shifts, a, w) == id);
    let mut n = 0;
    for (i, &a) in apics.iter().enumerate() {
        if !inside(a) { continue; }
        let id = level_apicid(shifts, a, dom);
        if !apics[..i].iter().any(|&b| inside(b) && level_apicid(shifts, b, dom) == id) { n += 1; }
    }
    n
}

/// Counts over `apics` (registered APIC IDs). Per-package counts are those
/// of the package holding the lowest APIC ID. # C: O(n²)
pub fn counts(shifts: &[u32; NDOM], apics: &[u32]) -> Counts {
    let Some(&first) = apics.iter().min() else { return Counts::ONE };
    let packages = units(shifts, apics, PKG, None).max(1);
    let dies = units(shifts, apics, DIE, None).max(1);
    let cores = units(shifts, apics, CORE, None).max(1);
    let threads = units(shifts, apics, SMT, None).max(1);
    let pkg = Some((PKG, level_apicid(shifts, first, PKG)));
    Counts {
        packages, dies,
        dies_per_package: 1u32 << count_order(dies).saturating_sub(count_order(packages)),
        threads_per_core: threads.div_ceil(cores),
        cores_per_package: units(shifts, apics, CORE, pkg),
        threads_per_package: units(shifts, apics, SMT, pkg),
    }
}
