//! lockdep — IRQ-state subset of Linux `CONFIG_PROVE_LOCKING` (`06§3.1`).
//!
//! Linux records, at every lock acquisition, which context it happened in, and
//! keeps per-class usage bits (`LOCK_USED_IN_HARDIRQ`, `LOCK_ENABLED_HARDIRQ`,
//! …). A class ever taken in hard-IRQ context *and* taken elsewhere with IRQs
//! enabled is reported as an `inconsistent {HARDIRQ-ON-W} -> {IN-HARDIRQ-W}`
//! usage violation. That is precisely the `06§3.1` rule: a hard-IRQ handler
//! must never spin on a plain lock a process-context holder owns, because the
//! tick preempts the holder and that CPU can never make progress again.
//!
//! Why this is a runtime check and not a build-time one: `Spinlock::lock` is
//! `#[inline]` and is fully inlined at every call site — the aarch64 kernel ELF
//! contains ZERO `bl` to any lock symbol across 50,602 call sites, so no
//! call-graph analysis of the binary can see an acquisition. Source-level
//! analysis has the same problem plus generics and fn-pointer edges. Linux
//! reached the same conclusion; lockdep has always been runtime.
//!
//! The shared dependency graph uses declared lock classes and task-held frames
//! in `lock_order`. IRQ observations use the same declaration keys.

use core::panic::Location;
use core::sync::atomic::{AtomicPtr, AtomicU8, AtomicU32, Ordering};

/// Reserved key space for explicitly declared lock classes.
pub const MAX_CLASS_RANK: usize = 256;

/// IRQ usage and acquisition ordering use the same static lock class key.
const LOCK_SLOTS: usize = crate::lock_order::key::CLASSES;

/// Linux usage bits, narrowed to the IRQ-state question.
const USED_IN_HARDIRQ: u8 = 1 << 0;
const USED_IN_SOFTIRQ: u8 = 1 << 1;
/// Taken with a bare `lock()` while IRQs were enabled (process context).
const USED_HARDIRQ_ENABLED: u8 = 1 << 2;
const USED_SOFTIRQ_ENABLED: u8 = 1 << 4;
/// Context-hook flag for a process with bottom halves disabled. # C: O(1)
pub const BH_DISABLED: u8 = 1 << 2;
/// One report per class; a wedged CPU must not flood the log.
const REPORTED: u8 = 1 << 3;

static USAGE: [AtomicU8; LOCK_SLOTS] = [const { AtomicU8::new(0) }; LOCK_SLOTS];
/// The two sites printed for a report must witness the same usage conflict.
struct Sites {
    hard: AtomicPtr<Location<'static>>,
    soft: AtomicPtr<Location<'static>>,
    hard_enabled: AtomicPtr<Location<'static>>,
    soft_enabled: AtomicPtr<Location<'static>>,
}

impl Sites {
    const fn new() -> Self {
        Self { hard: AtomicPtr::new(core::ptr::null_mut()), soft: AtomicPtr::new(core::ptr::null_mut()),
               hard_enabled: AtomicPtr::new(core::ptr::null_mut()), soft_enabled: AtomicPtr::new(core::ptr::null_mut()) }
    }

    fn record(&self, observed: u8, site: &'static Location<'static>) {
        for (flag, slot) in [(USED_IN_HARDIRQ, &self.hard), (USED_IN_SOFTIRQ, &self.soft),
                             (USED_HARDIRQ_ENABLED, &self.hard_enabled), (USED_SOFTIRQ_ENABLED, &self.soft_enabled)] {
            if observed & flag != 0 && slot.load(Ordering::Relaxed).is_null() {
                let _ = slot.compare_exchange(core::ptr::null_mut(), core::ptr::from_ref(site).cast_mut(),
                                              Ordering::Release, Ordering::Relaxed);
            }
        }
    }
}
static SITES: [Sites; LOCK_SLOTS] = [const { Sites::new() }; LOCK_SLOTS];

fn print_site(label: &[u8], slot: &AtomicPtr<Location<'static>>) {
    // SAFETY: slots only publish pointers to static caller locations and never free them.
    if let Some(site) = unsafe { slot.load(Ordering::Acquire).as_ref() } {
        klog::write_primary_raw(label);
        klog::write_primary_raw(site.file().as_bytes());
        klog::write_primary_raw(b":");
        klog::write_primary_dec_u64(site.line() as u64);
    }
}

/// Observations dropped after class-key capacity was exhausted.
static UNTRACKED: AtomicU32 = AtomicU32::new(0);

/// Acquisitions that could not be tracked because their key was unavailable.
/// # C: O(1)
pub fn untracked() -> u32 { UNTRACKED.load(Ordering::Acquire) }

/// Execution context of an acquisition, as the scheduler sees it.
#[derive(Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum Ctx {
    Process = 0,
    Softirq = 1,
    Hardirq = 2,
}

impl Ctx {
    fn from_raw(v: u8) -> Ctx {
        match v { 2 => Ctx::Hardirq, 1 => Ctx::Softirq, _ => Ctx::Process }
    }
}

/// `sync` is a leaf crate — it cannot depend on `sched`, which owns
/// `preempt_count`. The scheduler installs this at boot, exactly like the other
/// cross-layer hooks in this tree. Null until then, which reports `Process`;
/// pre-boot acquisitions are single-threaded with IRQs masked, so that is
/// correct rather than merely convenient.
static CTX_HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Reports whether interrupts are ACTUALLY masked on this CPU right now.
///
/// Linux's lockdep asks the hardware (`raw_irqs_disabled()`); it does not infer
/// IRQ state from which lock function was called. That difference matters here:
/// a caller may have masked interrupts by some other means and then taken a
/// bare `lock()`, which is a correct pattern that a method-name-based model
/// misreports as a violation.
///
/// The concrete case is the allocator. `kalloc` disables IRQs itself around the
/// whole alloc/dealloc op (its own `irq_off()` gate, installed at boot in
/// `kmain::early`) and then takes the hole-list lock with a plain `lock()`,
/// exactly because an ISR must not spin on a mainline-held hole list. Judged by
/// method name that reads as "plain in process context", so `KMalloc` was
/// reported as inconsistent on every boot despite being correct.
///
/// Null until installed. While null, lockdep records NOTHING — see
/// the IRQ usage recorder.
static IRQ_STATE_HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Install the context reporter. Boot path, once, before secondary CPUs start.
/// # SAFETY: `f` must be a `'static` fn returning a valid `Ctx` with optional `BH_DISABLED`.
/// # C: O(1)
pub unsafe fn set_context_hook(f: fn() -> u8) {
    CTX_HOOK.store(f as *mut (), Ordering::Release);
}

/// Install the actual-IRQ-state reporter. Boot path, once.
/// # SAFETY: `f` must be a `'static` fn safe to call from any context,
/// including hard IRQ, and must not allocate or take a lock.
/// # C: O(1)
pub unsafe fn set_irq_state_hook(f: fn() -> bool) {
    IRQ_STATE_HOOK.store(f as *mut (), Ordering::Release);
}

/// True iff interrupts are masked on this CPU right now.
fn irqs_disabled() -> bool {
    let p = IRQ_STATE_HOOK.load(Ordering::Acquire);
    if p.is_null() { return false; }
    // SAFETY: non-null only after `set_irq_state_hook` stored a `fn() -> bool`.
    let f: fn() -> bool = unsafe { core::mem::transmute(p) };
    f()
}

fn context() -> u8 {
    let p = CTX_HOOK.load(Ordering::Acquire);
    if p.is_null() { return Ctx::Process as u8; }
    // SAFETY: non-null only after `set_context_hook` stored a `fn() -> u8`.
    let f: fn() -> u8 = unsafe { core::mem::transmute(p) };
    f()
}

/// Record an acquisition and report the first inconsistency per class.
///
/// A successful trylock can hold a lock with IRQs enabled but never waits
/// for the interrupted owner. Bottom-half exclusion and hard IRQ masking
/// affect independent usage bits.
/// # C: O(1)
#[track_caller]
pub(crate) fn note_class_usage(class: u16, rank: u16, name: &'static str, irq_gate: bool, bh_gate: bool, trylock: bool, addr: usize) {
    if IRQ_STATE_HOOK.load(Ordering::Acquire).is_null() { return; }
    let idx = class as usize;
    if idx >= LOCK_SLOTS { UNTRACKED.fetch_add(1, Ordering::Relaxed); return; }
    let raw = context();
    let ctx = Ctx::from_raw(raw & !BH_DISABLED);
    let mut bit = if trylock { 0 } else { match ctx {
        Ctx::Hardirq => USED_IN_HARDIRQ,
        Ctx::Softirq => USED_IN_SOFTIRQ,
        Ctx::Process => 0,
    }};
    if ctx != Ctx::Hardirq && !irq_gate && !irqs_disabled() {
        bit |= USED_HARDIRQ_ENABLED;
        if ctx == Ctx::Process && raw & BH_DISABLED == 0 && !bh_gate { bit |= USED_SOFTIRQ_ENABLED; }
    }
    if bit == 0 { return; }
    if bit & !USAGE[idx].load(Ordering::Acquire) == 0 { return; }
    SITES[idx].record(bit, Location::caller());
    let prev = USAGE[idx].fetch_or(bit, Ordering::AcqRel);
    let now = prev | bit;
    if now & REPORTED != 0 { return; }
    // Two independent violations, both of the same shape — a deferred context
    // spins on a lock its own CPU already holds in process context:
    //
    //   hard IRQ  vs plain process -> the process side needs `lock_irqsave`
    //   softirq   vs plain process -> the process side needs `lock_bh`
    //
    // Linux keeps both (`LOCK_USED_IN_HARDIRQ` / `LOCK_USED_IN_SOFTIRQ` against
    // the matching ENABLED bits). Only the hard-IRQ pair was checked here, so a
    // softirq-shared lock taken plainly in process context — the exact case
    // `spin_lock_bh` exists for — was invisible.
    let hard = now & USED_IN_HARDIRQ != 0 && now & USED_HARDIRQ_ENABLED != 0;
    let soft = now & USED_IN_SOFTIRQ != 0 && now & USED_SOFTIRQ_ENABLED != 0;
    if !hard && !soft { return; }
    if USAGE[idx].fetch_or(REPORTED, Ordering::AcqRel) & REPORTED != 0 { return; }
    report(rank, name, now, addr, &SITES[idx]);
}

fn report(rank: u16, name: &'static str, bits: u8, addr: usize, sites: &Sites) {
    klog::write_primary_raw(b"[LOCKDEP] inconsistent usage: class=");
    klog::write_primary_raw(name.as_bytes());
    klog::write_primary_raw(b" rank=");
    klog::write_primary_dec_u64(rank as u64);
    // The ADDRESS is what identifies the offending lock: the class is shared by
    // ~180 locks, so the name alone does not say which one.
    klog::write_primary_raw(b" lock=0x");
    klog::write_primary_hex_u64(addr as u64);
    if bits & USED_IN_HARDIRQ != 0 && bits & USED_HARDIRQ_ENABLED != 0 {
        klog::write_primary_raw(b" used-in-hardirq AND taken-plain-in-process");
        if bits & USED_IN_SOFTIRQ != 0 { klog::write_primary_raw(b" (also softirq)"); }
    } else {
        klog::write_primary_raw(b" used-in-SOFTIRQ AND taken-plain-in-process (needs lock_bh)");
    }
    if bits & USED_IN_HARDIRQ != 0 && bits & USED_HARDIRQ_ENABLED != 0 {
        print_site(b"\n  hardirq=", &sites.hard);
        print_site(b"  IRQ-enabled=", &sites.hard_enabled);
    } else {
        print_site(b"\n  softirq=", &sites.soft);
        print_site(b"  BH-enabled=", &sites.soft_enabled);
    }
    klog::write_primary_raw(b"\n");
}

/// Class-usage snapshot for the boot-time summary and for tests.
/// Returns `(used_in_hardirq, used_in_softirq, used_plain_process, reported)`.
/// # C: O(1)
pub fn usage(class: u16) -> (bool, bool, bool, bool) {
    let idx = class as usize;
    if idx >= LOCK_SLOTS { return (false, false, false, false); }
    let b = USAGE[idx].load(Ordering::Acquire);
    (b & USED_IN_HARDIRQ != 0, b & USED_IN_SOFTIRQ != 0,
     b & (USED_HARDIRQ_ENABLED | USED_SOFTIRQ_ENABLED) != 0, b & REPORTED != 0)
}

/// Clear all recorded usage. Tests only — the kernel never resets this.
/// # C: O(LOCK_SLOTS)
pub fn reset_for_tests() {
    for slot in USAGE.iter() { slot.store(0, Ordering::Release); }
    for sites in &SITES {
        for slot in [&sites.hard, &sites.soft, &sites.hard_enabled, &sites.soft_enabled] {
            slot.store(core::ptr::null_mut(), Ordering::Release);
        }
    }
    UNTRACKED.store(0, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU8;

    static TEST_CTX: AtomicU8 = AtomicU8::new(0);
    fn hook() -> u8 { TEST_CTX.load(Ordering::Acquire) }
    fn set_ctx(c: Ctx) { TEST_CTX.store(c as u8, Ordering::Release); }

    static TEST_IRQ_OFF: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);
    fn irq_hook() -> bool { TEST_IRQ_OFF.load(Ordering::Acquire) }
    fn set_irqs_disabled(v: bool) { TEST_IRQ_OFF.store(v, Ordering::Release); }

    fn install() {
        // SAFETY: `hook` is a 'static fn with the documented ABI.
        unsafe { set_context_hook(hook); }
        // SAFETY: `irq_hook` is a 'static fn that only reads an atomic.
        unsafe { set_irq_state_hook(irq_hook); }
        set_irqs_disabled(false);
    }

    // Independent declaration keys can share a diagnostic rank.
    const A: u16 = 101;
    const B: u16 = 102;
    const C: u16 = 103;
    const D: u16 = 104;
    const E: u16 = 105;
    const F: u16 = 106;

    fn note_acquire(rank: u16, name: &'static str, irqsafe: bool, key: u16) {
        note_class_usage(key, rank, name, irqsafe, irqsafe, false, key as usize);
    }

    #[test]
    fn plain_process_then_hardirq_is_reported() {
        let _serial = crate::test_serial::gate();
        install();
        reset_for_tests();
        set_ctx(Ctx::Process);
        note_acquire(90, "TestA", false, A);
        assert_eq!(usage(A).3, false, "one context alone is not a violation");
        set_ctx(Ctx::Hardirq);
        note_acquire(90, "TestA", false, A);
        assert!(usage(A).3, "hardirq + plain-process on the SAME lock must report");
    }

    /// The whole point of keying on the instance: two DIFFERENT locks that
    /// merely share a class must not combine into a violation. `TaskList` is
    /// used by ~180 locks, so per-class tracking reported exactly this.
    #[test]
    fn independent_classes_sharing_a_rank_do_not_combine() {
        let _serial = crate::test_serial::gate();
        install();
        reset_for_tests();
        set_ctx(Ctx::Process);
        note_acquire(100, "TaskList", false, A);
        set_ctx(Ctx::Hardirq);
        note_acquire(100, "TaskList", false, B);
        assert!(!usage(A).3, "lock A alone is only ever process-plain");
        assert!(!usage(B).3, "lock B alone is only ever hardirq");
    }

    #[test]
    fn irqsave_everywhere_is_clean() {
        let _serial = crate::test_serial::gate();
        install();
        reset_for_tests();
        set_ctx(Ctx::Process);
        note_acquire(91, "TestB", true, C);
        set_ctx(Ctx::Hardirq);
        note_acquire(91, "TestB", true, C);
        assert!(!usage(C).3, "irqsave at every site is the correct pattern");
    }

    /// The `spin_lock_bh` case: a softirq-shared lock taken plainly in process
    /// context deadlocks the same CPU just as a hard-IRQ one does, and was not
    /// checked at all before.
    #[test]
    fn softirq_plus_plain_process_is_reported() {
        let _serial = crate::test_serial::gate();
        install();
        reset_for_tests();
        const S: u16 = 108;
        set_ctx(Ctx::Process);
        note_acquire(140, "Socket", false, S);
        assert!(!usage(S).3, "process alone is not a violation");
        set_ctx(Ctx::Softirq);
        note_acquire(140, "Socket", false, S);
        assert!(usage(S).3, "softirq + plain-process must report (needs lock_bh)");
    }

    #[test]
    fn softirq_with_bh_protected_process_is_clean() {
        let _serial = crate::test_serial::gate();
        install();
        reset_for_tests();
        const S: u16 = 108;
        // `lock_bh` records irqsafe=true, so a BH-protected process acquisition
        // is not "plain" and must not report.
        set_ctx(Ctx::Process);
        note_acquire(141, "SocketBh", true, S);
        set_ctx(Ctx::Softirq);
        note_acquire(141, "SocketBh", false, S);
        assert!(!usage(S).3, "lock_bh on the process side is the correct pattern");
    }

    #[test]
    fn bottom_half_disable_still_allows_hardirq_preemption() {
        const S: u16 = 108;
        let _serial = crate::test_serial::gate();
        install();
        reset_for_tests();
        set_ctx(Ctx::Process);
        note_class_usage(S, 141, "Bh", false, true, false, S as usize);
        set_ctx(Ctx::Softirq);
        note_acquire(141, "Bh", false, S);
        assert!(!usage(S).3);
        set_ctx(Ctx::Hardirq);
        note_acquire(141, "Bh", false, S);
        assert!(usage(S).3);
    }

    #[test]
    fn hardirq_only_is_clean() {
        let _serial = crate::test_serial::gate();
        install();
        reset_for_tests();
        set_ctx(Ctx::Hardirq);
        note_acquire(92, "TestC", false, D);
        assert!(!usage(D).3, "a lock only ever taken in hard IRQ cannot deadlock this way");
    }

    #[test]
    fn a_bare_lock_with_irqs_already_masked_is_not_a_violation() {
        let _serial = crate::test_serial::gate();
        install();
        reset_for_tests();
        set_ctx(Ctx::Process);
        set_irqs_disabled(true);
        note_acquire(94, "TestIrqOff", false, E);
        assert!(!usage(E).2, "IRQs masked implies not a plain-process acquisition");
        set_ctx(Ctx::Hardirq);
        note_acquire(94, "TestIrqOff", false, E);
        assert!(!usage(E).3, "hardirq + irq-masked-process is the correct pattern");
        set_irqs_disabled(false);
    }

    #[test]
    fn irqs_enabled_still_reports() {
        let _serial = crate::test_serial::gate();
        install();
        reset_for_tests();
        set_ctx(Ctx::Process);
        set_irqs_disabled(false);
        note_acquire(95, "TestIrqOn", false, F);
        set_ctx(Ctx::Hardirq);
        note_acquire(95, "TestIrqOn", false, F);
        assert!(usage(F).3, "a genuinely plain process acquisition must still be caught");
    }

    #[test]
    fn reported_once_per_lock() {
        let _serial = crate::test_serial::gate();
        install();
        reset_for_tests();
        const G: u16 = 107;
        set_ctx(Ctx::Process);
        note_acquire(93, "TestD", false, G);
        set_ctx(Ctx::Hardirq);
        note_acquire(93, "TestD", false, G);
        assert!(usage(G).3);
        note_acquire(93, "TestD", false, G);
        assert!(usage(G).3);
    }
}
