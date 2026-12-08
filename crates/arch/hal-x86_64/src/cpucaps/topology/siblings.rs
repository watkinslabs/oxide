// Per-CPU topology records and sibling masks (`20§2.6`). A CPU links into
// the masks of every CPU already set up as it comes up and unlinks as it
// goes down; bring-up and hotplug serialize both (one CPU changes at a
// time), readers see each word atomically.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::*};

use super::dom::*;
use super::record::Topo;

/// Words of one CPU mask.
pub const MASK_WORDS: usize = hal::MAX_CPUS.div_ceil(u64::BITS as usize);
/// A CPU mask snapshot.
pub type Bits = [u64; MASK_WORDS];

/// Mask kinds: SMT threads of one core, L2 sharers, LLC sharers, die,
/// package (`core_siblings`).
pub const THREAD: usize = 0;
pub const L2C: usize = 1;
pub const LLC: usize = 2;
pub const DIE_MASK: usize = 3;
pub const PACKAGE: usize = 4;
const NMASK: usize = 5;

struct Mask([AtomicU64; MASK_WORDS]);

impl Mask {
    const fn new() -> Self { Mask([const { AtomicU64::new(0) }; MASK_WORDS]) }
    fn set(&self, cpu: usize) { self.0[cpu / 64].fetch_or(1 << (cpu % 64), Relaxed); }
    fn clear(&self, cpu: usize) { self.0[cpu / 64].fetch_and(!(1 << (cpu % 64)), Relaxed); }
    fn clear_all(&self) { for w in &self.0 { w.store(0, Relaxed); } }
    fn load(&self) -> Bits { core::array::from_fn(|i| self.0[i].load(Relaxed)) }
    fn weight(&self) -> u32 { self.0.iter().map(|w| w.load(Relaxed).count_ones()).sum() }
}

/// CPUs set in `b`, ascending. # C: O(MAX_CPUS)
pub fn cpus(b: Bits) -> impl Iterator<Item = usize> {
    (0..hal::MAX_CPUS).filter(move |&c| b[c / 64] & 1 << (c % 64) != 0)
}

struct Slot {
    valid: AtomicBool,
    /// `Topo` fields in declaration order.
    f: [AtomicU32; 9],
    booted_cores: AtomicU32,
    smt_active: AtomicBool,
    masks: [Mask; NMASK],
}

impl Slot {
    const fn new() -> Self {
        Slot { valid: AtomicBool::new(false), f: [const { AtomicU32::new(0) }; 9], booted_cores: AtomicU32::new(0),
               smt_active: AtomicBool::new(false), masks: [const { Mask::new() }; NMASK] }
    }
}

/// System facts the matching rules read.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// More than one thread per core.
    pub has_smt: bool,
    /// SMT, or more than one core per package.
    pub has_mp: bool,
    /// TopologyExtensions: SMT siblings also share package, die, node and LLC.
    pub topoext: bool,
    pub amd_nodes_per_pkg: u32,
}

fn match_smt(p: &Policy, c: &Topo, o: &Topo) -> bool {
    if p.topoext {
        c.pkg_id == o.pkg_id && c.die_id == o.die_id && c.amd_node_id == o.amd_node_id && c.llc_id == o.llc_id
            && (c.core_id == o.core_id || (c.cu_id != BAD_CU_ID && o.cu_id != BAD_CU_ID && c.cu_id == o.cu_id))
    } else {
        c.pkg_id == o.pkg_id && c.die_id == o.die_id && c.core_id == o.core_id
    }
}

fn match_die(p: &Policy, c: &Topo, o: &Topo) -> bool {
    if c.pkg_id != o.pkg_id || c.die_id != o.die_id { return false; }
    !(p.topoext && p.amd_nodes_per_pkg > 1) || c.amd_node_id == o.amd_node_id
}

fn match_l2c(p: &Policy, c: &Topo, o: &Topo) -> bool {
    if c.l2c_id == BAD_APICID { return match_smt(p, c, o); }
    c.l2c_id == o.l2c_id
}

fn match_llc(c: &Topo, o: &Topo) -> bool { c.llc_id != BAD_APICID && c.llc_id == o.llc_id }

/// Records and masks for every logical CPU.
pub struct Table { slots: [Slot; hal::MAX_CPUS], setup: Mask }

impl Table {
    /// Empty table. # C: O(1)
    pub const fn new() -> Self { Table { slots: [const { Slot::new() }; hal::MAX_CPUS], setup: Mask::new() } }

    /// Record `cpu`'s ids (identification, before `link`). # C: O(1)
    pub fn store(&self, cpu: usize, t: Topo) {
        let Some(s) = self.slots.get(cpu) else { return };
        let v = [t.apicid, t.pkg_id, t.die_id, t.core_id, t.cu_id, t.amd_node_id, t.llc_id, t.l2c_id, t.cpu_type];
        for (a, x) in s.f.iter().zip(v) { a.store(x, Relaxed); }
        s.valid.store(true, Release);
    }

    /// `cpu`'s ids, once stored. # C: O(1)
    pub fn get(&self, cpu: usize) -> Option<Topo> {
        let s = self.slots.get(cpu)?;
        if !s.valid.load(Acquire) { return None; }
        let f = |i: usize| s.f[i].load(Relaxed);
        Some(Topo { apicid: f(0), pkg_id: f(1), die_id: f(2), core_id: f(3), cu_id: f(4), amd_node_id: f(5),
                    llc_id: f(6), l2c_id: f(7), cpu_type: f(8) })
    }

    /// Mask `kind` of `cpu`. # C: O(MASK_WORDS)
    pub fn mask(&self, cpu: usize, kind: usize) -> Bits {
        self.slots.get(cpu).map_or([0; MASK_WORDS], |s| s.masks[kind].load())
    }

    /// Cores of `cpu`'s package that are up (`cpu cores`). # C: O(1)
    pub fn booted_cores(&self, cpu: usize) -> u32 { self.slots.get(cpu).map_or(0, |s| s.booted_cores.load(Relaxed)) }

    /// Whether `cpu`'s core runs more than one thread. # C: O(1)
    pub fn smt_active(&self, cpu: usize) -> bool { self.slots.get(cpu).is_some_and(|s| s.smt_active.load(Relaxed)) }

    fn link_mask(&self, kind: usize, a: usize, b: usize) {
        self.slots[a].masks[kind].set(b);
        self.slots[b].masks[kind].set(a);
    }

    /// Link `cpu` (stored) with every CPU set up before it, counting cores.
    /// # C: O(MAX_CPUS)
    /// # Ctx: bring-up or hotplug of `cpu`, serialized against other links
    pub fn link(&self, cpu: usize, p: &Policy) {
        let Some(c) = self.get(cpu) else { return };
        let me = &self.slots[cpu];
        self.setup.set(cpu);
        me.booted_cores.store(0, Relaxed);
        if !p.has_mp {
            for k in [THREAD, LLC, L2C, PACKAGE, DIE_MASK] { me.masks[k].set(cpu); }
            me.booted_cores.store(1, Relaxed);
            return;
        }
        let setup = self.setup.load();
        for i in cpus(setup) {
            let Some(o) = self.get(i) else { continue };
            let own = i == cpu;
            if own || (p.has_smt && match_smt(p, &c, &o)) { self.link_mask(THREAD, cpu, i); }
            if own || match_llc(&c, &o) { self.link_mask(LLC, cpu, i); }
            if own || match_l2c(p, &c, &o) { self.link_mask(L2C, cpu, i); }
            if own || match_die(p, &c, &o) { self.link_mask(DIE_MASK, cpu, i); }
        }
        let threads = me.masks[THREAD].weight();
        for i in cpus(me.masks[THREAD].load()) { self.slots[i].smt_active.store(threads > 1, Relaxed); }
        for i in cpus(setup) {
            let Some(o) = self.get(i) else { continue };
            if i != cpu && c.pkg_id != o.pkg_id { continue; }
            self.link_mask(PACKAGE, cpu, i);
            let other = &self.slots[i];
            if threads == 1 {
                // A new core: count every core of the package here, and this one everywhere.
                if cpus(other.masks[THREAD].load()).next() == Some(i) { me.booted_cores.fetch_add(1, Relaxed); }
                if i != cpu { other.booted_cores.fetch_add(1, Relaxed); }
            } else if i != cpu && me.booted_cores.load(Relaxed) == 0 {
                me.booted_cores.store(other.booted_cores.load(Relaxed), Relaxed);
            }
        }
    }

    /// Remove `cpu` from every sibling mask (CPU down). # C: O(MAX_CPUS)
    /// # Ctx: hotplug of `cpu`, serialized against links
    pub fn unlink(&self, cpu: usize) {
        let Some(me) = self.slots.get(cpu) else { return };
        let last_thread = me.masks[THREAD].weight() == 1;
        for i in cpus(me.masks[PACKAGE].load()) {
            self.slots[i].masks[PACKAGE].clear(cpu);
            if last_thread { let _ = self.slots[i].booted_cores.fetch_update(Relaxed, Relaxed, |n| n.checked_sub(1)); }
        }
        for i in cpus(me.masks[DIE_MASK].load()) { self.slots[i].masks[DIE_MASK].clear(cpu); }
        for i in cpus(me.masks[THREAD].load()) {
            let s = &self.slots[i];
            s.masks[THREAD].clear(cpu);
            if s.masks[THREAD].weight() == 1 { s.smt_active.store(false, Relaxed); }
        }
        for k in [LLC, L2C] { for i in cpus(me.masks[k].load()) { self.slots[i].masks[k].clear(cpu); } }
        for k in [LLC, L2C, THREAD, PACKAGE, DIE_MASK] { me.masks[k].clear_all(); }
        me.booted_cores.store(0, Relaxed);
        self.setup.clear(cpu);
    }

    /// A CPU of `cpu`'s package other than `cpu` that is set up. # C: O(MAX_CPUS)
    pub fn package_sibling(&self, cpu: usize) -> Option<u32> {
        cpus(self.mask(cpu, PACKAGE)).find(|&i| i != cpu).map(|i| i as u32)
    }
}

impl Default for Table { fn default() -> Self { Self::new() } }
