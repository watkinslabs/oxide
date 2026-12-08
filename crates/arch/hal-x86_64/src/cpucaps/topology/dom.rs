// Topology domain levels and APIC-ID decomposition (`20§2.6`). Pure.
//
// An APIC ID is a bit field: each domain level owns the bits between the
// shift of the level below and its own shift. Shifts propagate upward, so
// a level CPUID does not enumerate has the width of the level below it.

/// Domain levels, lowest first.
pub const SMT: usize = 0;
pub const CORE: usize = 1;
pub const MODULE: usize = 2;
pub const TILE: usize = 3;
pub const DIE: usize = 4;
pub const DIEGRP: usize = 5;
pub const PKG: usize = 6;
/// Number of domain levels.
pub const NDOM: usize = 7;

/// APIC ID / cache id meaning "not enumerated".
pub const BAD_APICID: u32 = 0xffff;
/// Compute-unit id meaning "not enumerated".
pub const BAD_CU_ID: u32 = 0xff;

/// Order of the smallest power of two ≥ `n` (`n` = 0 → 0). # C: O(1)
pub const fn count_order(n: u32) -> u32 {
    if n <= 1 { 0 } else { u32::BITS - (n - 1).leading_zeros() }
}

/// One CPU's CPUID topology scan.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Scan {
    /// APIC-ID shift above each level.
    pub shifts: [u32; NDOM],
    /// Logical processors CPUID reports at each level.
    pub ncpus: [u32; NDOM],
    /// Order of CPUID.1 EBX[23:16] (logical processors per package).
    pub ebx1_nproc_shift: u32,
    /// AMD nodes per package (not mappable into the APIC ID) and this CPU's node.
    pub amd_nodes_per_pkg: u16,
    pub amd_node_id: u16,
    /// Initial (CPUID-reported) APIC ID.
    pub apicid: u32,
    /// AMD family 15h compute unit; `BAD_CU_ID` elsewhere.
    pub cu_id: u32,
    /// Last-level and L2 cache sharing ids; `BAD_APICID` when not enumerated.
    pub llc_id: u32,
    pub l2c_id: u32,
    /// Hybrid core type: CPUID.1Ah EAX on Intel.
    pub cpu_type: u32,
    /// An extended topology leaf (1Fh, 8000_0026h or 0Bh) parsed.
    pub xtopology: bool,
}

impl Scan {
    /// One thread, one core, nothing enumerated. # C: O(1)
    pub const fn new() -> Self {
        Self { shifts: [0; NDOM], ncpus: [1; NDOM], ebx1_nproc_shift: 0, amd_nodes_per_pkg: 1, amd_node_id: 0,
               apicid: 0, cu_id: BAD_CU_ID, llc_id: BAD_APICID, l2c_id: BAD_APICID, cpu_type: 0, xtopology: false }
    }

    /// Set level `dom` and propagate it to every level above. # C: O(NDOM)
    pub fn set_dom(&mut self, dom: usize, shift: u32, ncpus: u32) {
        self.update_dom(dom, shift, ncpus);
        for d in dom + 1..NDOM { self.shifts[d] = self.shifts[d - 1]; self.ncpus[d] = self.ncpus[d - 1]; }
    }

    /// Set level `dom` only (repair of a broken enumeration). # C: O(1)
    pub fn update_dom(&mut self, dom: usize, shift: u32, ncpus: u32) {
        self.shifts[dom] = shift;
        self.ncpus[dom] = ncpus;
    }
}

impl Default for Scan { fn default() -> Self { Self::new() } }

/// `apicid` with the bits below level `dom` cleared: the level's unit id
/// in APIC-ID space. # C: O(1)
pub const fn level_apicid(shifts: &[u32; NDOM], apicid: u32, dom: usize) -> u32 {
    if dom == SMT { return apicid; }
    let s = shifts[dom - 1];
    if s >= u32::BITS { 0 } else { apicid & (u32::MAX << s) }
}

/// `apicid` shifted down to level `dom`'s id. # C: O(1)
pub const fn shift_apicid(shifts: &[u32; NDOM], apicid: u32, dom: usize) -> u32 {
    if dom == SMT { return apicid; }
    let s = shifts[dom - 1];
    if s >= u32::BITS { 0 } else { apicid >> s }
}

/// Package-relative core id. # C: O(1)
pub const fn core_id(shifts: &[u32; NDOM], apicid: u32) -> u32 {
    let pkg = shifts[PKG];
    let low = if pkg >= u32::BITS { apicid } else { apicid & ((1u32 << pkg) - 1) };
    low >> shifts[SMT]
}
