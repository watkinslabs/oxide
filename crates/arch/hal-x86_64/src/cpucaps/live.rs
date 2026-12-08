#![cfg_attr(not(all(target_arch = "x86_64", target_os = "oxide-kernel")), allow(dead_code))]
// The boot capability record, per `20§2.2`: computed once on the BSP,
// intersected by every AP, read by every consumer through `has`.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::decode::{CpuCaps, CpuIdent};
use super::feature::{Feature, NWORDS};

/// Common feature words across every CPU brought up so far.
static WORDS: [AtomicU32; NWORDS] = [const { AtomicU32::new(0) }; NWORDS];

/// BSP identification, written once by `init_boot` before any AP starts.
struct IdentCell(UnsafeCell<CpuIdent>);
// SAFETY: written only by `init_boot` on the BSP before `READY` is
// released and before any AP or reader exists; read-only afterwards.
unsafe impl Sync for IdentCell {}
static IDENT: IdentCell = IdentCell(UnsafeCell::new(CpuIdent::EMPTY));
static READY: AtomicBool = AtomicBool::new(false);

/// Whether every CPU up so far has `f`. # C: O(1)
#[inline]
pub fn has(f: Feature) -> bool { WORDS[f.word()].load(Ordering::Relaxed) & f.mask() != 0 }

/// Snapshot of the common capability words. # C: O(NWORDS)
pub fn words() -> [u32; NWORDS] { core::array::from_fn(|i| WORDS[i].load(Ordering::Relaxed)) }

/// BSP identification; default (all zero) before `init_boot`. # C: O(1)
pub fn ident() -> &'static CpuIdent {
    let _ = READY.load(Ordering::Acquire);
    // SAFETY: `IDENT` is written only before `READY` is released and never
    // after; the acquire above orders this read after that publication.
    unsafe { &*IDENT.0.get() }
}

/// Record a capability the kernel enabled (OS-state bit). # C: O(1)
pub fn set(f: Feature) { WORDS[f.word()].fetch_or(f.mask(), Ordering::Relaxed); }

/// Withdraw a capability and its dependents (`sanitize::clear`). # C: O(DEPS²)
pub fn clear(f: Feature) {
    let mut c = CpuCaps { words: words(), id: CpuIdent::default() };
    super::sanitize::clear(&mut c, f);
    for (i, w) in c.words.iter().enumerate() { WORDS[i].fetch_and(*w, Ordering::Relaxed); }
}

/// Install a decoded, sanitized BSP record. Split from `init_boot` so the
/// publication contract is one function. # C: O(NWORDS)
/// # SAFETY: BSP only, before any AP starts or any reader of `ident` exists.
unsafe fn publish(c: &CpuCaps) {
    for (i, w) in c.words.iter().enumerate() { WORDS[i].store(*w, Ordering::Relaxed); }
    // SAFETY: per fn contract — single writer, no reader yet.
    unsafe { *IDENT.0.get() = c.id; }
    READY.store(true, Ordering::Release);
}

/// Intersect an AP's words into the record. # C: O(NWORDS)
fn intersect(w: &[u32; NWORDS]) {
    for (i, v) in w.iter().enumerate() { WORDS[i].fetch_and(*v, Ordering::Relaxed); }
}

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
fn decode_local() -> CpuCaps {
    // SAFETY: `cpuid` is unprivileged with no memory effects; `decode`
    // only queries leaves the maximum-leaf values admit.
    let mut c = super::decode::decode(|l, s| unsafe { crate::cpuid::cpuid_count(l, s) });
    super::sanitize::sanitize(&mut c);
    c
}

/// This CPU's hardware, for the identification pipeline; `cpu` is its
/// logical id (the per-CPU base is not installed yet on an AP).
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
struct LocalProbe { cpu: u32 }

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
impl super::probe::Probe for LocalProbe {
    fn rdmsr(&mut self, msr: u32) -> Option<u64> {
        // SAFETY: CPL=0 identification; an unimplemented MSR's #GP is recovered by the exception-table fixup.
        unsafe { crate::cpu::rdmsr_safe(msr) }
    }
    fn wrmsr(&mut self, msr: u32, v: u64) -> bool {
        // SAFETY: CPL=0 identification; the pipeline writes only the errata bits it owns, and a rejected write's #GP is recovered.
        unsafe { crate::cpu::wrmsr_safe(msr, v) }
    }
    fn cpuid(&mut self, l: u32, s: u32) -> (u32, u32, u32, u32) {
        // SAFETY: `cpuid` is unprivileged with no memory effects.
        unsafe { crate::cpuid::cpuid_count(l, s) }
    }
    fn null_seg_clears_base(&mut self) -> bool {
        use crate::msr::IA32_FS_BASE;
        // SAFETY: CPU bring-up, before this CPU runs user code: FS is unused by the kernel; the base is saved and restored around the probe.
        unsafe {
            let old = crate::cpu::rdmsr(IA32_FS_BASE);
            crate::cpu::wrmsr(IA32_FS_BASE, 1);
            core::arch::asm!("mov fs, {z:e}", z = in(reg) 0u32, options(nostack, preserves_flags));
            let now = crate::cpu::rdmsr(IA32_FS_BASE);
            crate::cpu::wrmsr(IA32_FS_BASE, old);
            now == 0
        }
    }
    fn set_misc_shadow(&mut self, v: u64) { crate::cpuid_fault::set_misc_features_shadow(self.cpu, v); }
}

/// Run the post-decode identification steps on this CPU. # C: O(table rows)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
fn identify_local(c: &mut CpuCaps, boot: bool, cpu: u32) {
    let w = super::identify::identify(c, &mut LocalProbe { cpu }, boot, false);
    if let Some(rev) = w.deadline_min_microcode {
        klog::write_raw(b"[cpu] TSC_DEADLINE disabled due to Errata; please update microcode to version: ");
        klog::write_hex_u64(rev as u64);
        klog::write_raw(b" (or later)\n");
    }
}

/// Report missing floor features and stop this CPU. # C: diverges
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
fn floor_halt(missing: u32) -> ! {
    klog::write_raw(b"[cpu] this kernel requires CPU features this processor lacks:");
    for (i, f) in super::sanitize::FLOOR.iter().enumerate() {
        if missing & (1 << i) == 0 { continue; }
        let name = super::feature::FLAGS.iter().find(|(g, _)| g == f).map(|(_, n)| *n).unwrap_or("?");
        klog::write_raw(b" "); klog::write_raw(name.as_bytes());
    }
    klog::write_raw(b"\n");
    loop { crate::cpu::halt(); }
}

/// Decode, sanitize, floor-check and publish the BSP record; latch the
/// topology; run the RDRAND self-test. `cpu` is the BSP's logical id. # C: O(1)
/// # SAFETY: BSP, once, before any AP starts; IRQs masked.
pub unsafe fn init_boot(cpu: u32) {
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    let _ = cpu;
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        let mut c = decode_local();
        let missing = super::sanitize::missing_floor(&c);
        if missing != 0 { floor_halt(missing); }
        identify_local(&mut c, true, cpu);
        let t = super::topology::parse(&mut c, &mut LocalProbe { cpu });
        super::topology::boot(cpu, &t, &c);
        if c.has(super::feature::RDRAND) {
            let s: [Option<u64>; super::sanitize::RDRAND_SAMPLES] = core::array::from_fn(|_| rdrand_once());
            if !super::sanitize::rdrand_samples_sane(&s) {
                super::sanitize::clear(&mut c, super::feature::RDRAND);
                super::sanitize::clear(&mut c, super::feature::RDSEED);
                klog::write_raw(b"[cpu] RDRAND is not reliable on this platform; disabling\n");
            }
        }
        // SAFETY: per fn contract — BSP, before any AP or reader.
        unsafe { publish(&c); }
        log_summary(&c);
    }
}

/// Decode this AP (logical id `cpu`), enforce the floor, store its topology,
/// intersect into the record. # C: O(1)
/// # SAFETY: AP bring-up, after `init_boot`, before this AP runs user code.
pub unsafe fn init_secondary(cpu: u32) {
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    let _ = cpu;
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        let mut c = decode_local();
        let missing = super::sanitize::missing_floor(&c);
        if missing != 0 { floor_halt(missing); }
        identify_local(&mut c, false, cpu);
        let t = super::topology::parse(&mut c, &mut LocalProbe { cpu });
        if let Some((dom, got, want)) = super::topology::secondary(cpu, &t, &c) {
            klog::write_raw(b"[Firmware Bug]: CPU"); klog::write_dec_u64(cpu as u64);
            klog::write_raw(b": Topology domain "); klog::write_dec_u64(dom as u64);
            klog::write_raw(b" shift "); klog::write_dec_u64(got as u64);
            klog::write_raw(b" != "); klog::write_dec_u64(want as u64); klog::write_raw(b"\n");
        }
        intersect(&super::sanitize::secondary_words(&c));
    }
}

/// One RDRAND attempt (self-test only). # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
fn rdrand_once() -> Option<u64> {
    let (v, ok): (u64, u8);
    // SAFETY: called only when CPUID enumerates RDRAND; the instruction is
    // unprivileged, reads no memory and reports success in CF.
    unsafe { core::arch::asm!("rdrand {v}", "setc {ok}", v = out(reg) v, ok = out(reg_byte) ok, options(nomem, nostack)); }
    if ok != 0 { Some(v) } else { None }
}

/// One boot line naming the vendor and the optional layers present.
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
fn log_summary(c: &CpuCaps) {
    use super::feature::*;
    klog::write_raw(b"[cpu] vendor=");
    klog::write_raw(&c.id.vendor_id);
    klog::write_raw(b" family="); klog::write_hex_u64(c.id.family as u64);
    klog::write_raw(b" model="); klog::write_hex_u64(c.id.model as u64);
    klog::write_raw(b" stepping="); klog::write_hex_u64(c.id.stepping as u64);
    klog::write_raw(b" microcode="); klog::write_hex_u64(c.id.microcode as u64);
    klog::write_raw(b" optional:");
    for f in [X2APIC, TSC_DEADLINE_TIMER, CONSTANT_TSC, PCID, INVPCID, SMEP, SMAP, UMIP, RDRAND, RDSEED,
              XSAVE, AVX, AVX2, AVX512F, AMX_TILE, FSGSBASE, PKU, GBPAGES] {
        if !c.has(f) { continue; }
        let name = FLAGS.iter().find(|(g, _)| *g == f).map(|(_, n)| *n).unwrap_or("?");
        klog::write_raw(b" "); klog::write_raw(name.as_bytes());
    }
    klog::write_raw(b"\n[cpu] bugs:");
    for (b, name) in super::bugs::BUG_FLAGS {
        if !c.has(*b) || name.is_empty() { continue; }
        klog::write_raw(b" "); klog::write_raw(name.as_bytes());
    }
    klog::write_raw(b"\n");
}

#[cfg(test)]
pub(super) fn install_for_test(c: &CpuCaps) {
    // SAFETY: hosted test; the record is process-global and tests that call
    // this serialize on the caller's own lock.
    unsafe { publish(c); }
}

#[cfg(test)]
pub(super) fn intersect_for_test(w: &[u32; NWORDS]) { intersect(w); }
