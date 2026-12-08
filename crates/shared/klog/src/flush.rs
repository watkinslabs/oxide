// Console printing — Linux `console_unlock` / `console_flush_all`.
//
// The console owner prints every stored record the consoles have not shown,
// then releases ownership and checks again: a record stored after the owner's
// last look, whose emitter's trylock lost to that same owner, is printed by
// the next pass instead of stranding until the next printk. Ownership and the
// whole pass run with local interrupts masked.
//
// Two console classes keep their own positions, as each Linux console keeps
// its own `seq`:
//   * primary — boot console + serial (`console::primary_only`). Never
//     allocates, so it may run from a caller holding a leaf allocator lock;
//   * auxiliary — fbcon and registered consoles (`console::aux_only`), which
//     may allocate, and so are skipped by a restricted pass (`write_primary_raw`
//     callers) and caught up by the next unrestricted pass.
//
// Deferred printing (Linux `printk_deferred` / NMI context): an emitter in NMI
// context stores its record and returns. Printing from NMI would re-take a
// console driver's port lock that the interrupted code may hold on this very
// CPU (KI-2039). The timer tick runs the deferred pass (`flush_deferred`).

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use crate::{cont, console, irq, lock, logbuf, syslog};

/// Bytes moved from the byte ring per sink call.
const CHUNK_BYTES: usize = 256;
/// Per-CPU NMI depth slots, mirroring `cont::NR_SLOTS`.
const NR_CPUS: usize = 64;

/// Next record the primary consoles print.
static PRIMARY_SEQ: AtomicUsize = AtomicUsize::new(0);
/// Next record the auxiliary consoles print.
static AUX_SEQ: AtomicUsize = AtomicUsize::new(0);
/// Byte-ring position the primary wire has consumed through: the end of the
/// last record the primary pass took. What a handover replays up to.
static PRIMARY_POS: AtomicUsize = AtomicUsize::new(0);
/// Records left for a later pass: an NMI emitter, or auxiliary records a
/// restricted pass could not print.
static DEFERRED: AtomicBool = AtomicBool::new(false);
/// Set once a panic is being reported: printing then ignores ownership
/// (Linux `console_flush_on_panic`), since the owner may be the CPU that died.
static PANIC: AtomicBool = AtomicBool::new(false);
static NMI_DEPTH: [AtomicU32; NR_CPUS] = [const { AtomicU32::new(0) }; NR_CPUS];
/// NMI depth before the cpu-id thunk exists (still UP).
static NMI_DEPTH_EARLY: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class { Primary, Aux }

fn nmi_slot() -> &'static AtomicU32 {
    match lock::cpu_index() { Some(i) if i < NR_CPUS => &NMI_DEPTH[i], _ => &NMI_DEPTH_EARLY }
}

/// Enter NMI context for printk (Linux `printk_nmi_enter`): records stored
/// until the matching exit are printed by the deferred pass. # C: O(1)
pub fn printk_nmi_enter() { nmi_slot().fetch_add(1, Ordering::AcqRel); }

/// Leave NMI context for printk. # C: O(1)
pub fn printk_nmi_exit() {
    let s = nmi_slot();
    if s.load(Ordering::Acquire) != 0 { s.fetch_sub(1, Ordering::AcqRel); }
    DEFERRED.store(true, Ordering::Release);
}

fn in_nmi() -> bool { nmi_slot().load(Ordering::Acquire) != 0 }

/// Mark the machine as reporting a panic. # C: O(1)
pub(crate) fn enter_panic() { PANIC.store(true, Ordering::Release); }

/// Byte position the primary wire has consumed through. # C: O(1)
pub(crate) fn primary_pos() -> usize { PRIMARY_POS.load(Ordering::Acquire) }

fn pending(class: Class) -> bool {
    let cur = match class { Class::Primary => &PRIMARY_SEQ, Class::Aux => &AUX_SEQ };
    cur.load(Ordering::SeqCst) < logbuf::head()
}

/// Print what the consoles have not shown, if this context can become the
/// console owner (Linux `console_trylock` + `console_unlock`). `restricted`
/// limits the pass to the primary consoles. Never waits for an owner.
/// # C: O(pending bytes)
pub(crate) fn console_flush(restricted: bool) {
    if in_nmi() && !PANIC.load(Ordering::Acquire) {
        DEFERRED.store(true, Ordering::Release);
        return;
    }
    loop {
        if !pending(Class::Primary) && (restricted || !pending(Class::Aux)) { break; }
        let _irq = irq::disable();
        let owner = match lock::try_acquire() {
            Some(o) => o,
            // The owner prints this record before letting go. During a panic
            // the owner may be the CPU that died, so print without it.
            None if PANIC.load(Ordering::Acquire) => { drain_locked(true); return; }
            None => return,
        };
        drain_locked(restricted);
        lock::release(owner);
    }
    if restricted && pending(Class::Aux) { DEFERRED.store(true, Ordering::Release); }
}

/// Deferred pass (Linux `defer_console_output` -> irq_work): prints records
/// an NMI emitter or a restricted pass left behind. Called from the timer
/// tick. # C: O(1) when nothing is deferred
pub fn flush_deferred() {
    if !DEFERRED.swap(false, Ordering::AcqRel) { return; }
    console_flush(false);
}

/// Print every pending record. Caller owns the console with local interrupts
/// masked. # C: O(pending bytes)
pub(crate) fn drain_locked(restricted: bool) {
    print_class(Class::Primary);
    if !restricted { print_class(Class::Aux); }
}

fn print_class(class: Class) {
    let cur = match class { Class::Primary => &PRIMARY_SEQ, Class::Aux => &AUX_SEQ };
    loop {
        let head = logbuf::head();
        let mut seq = cur.load(Ordering::Acquire);
        if seq >= head { return; }
        // Lapped by the store: the oldest records are gone.
        if head - seq > logbuf::NR_RECS { seq = head - logbuf::NR_RECS; }
        if let Some(rec) = logbuf::read(seq) {
            print_record(class, &rec);
            if class == Class::Primary { PRIMARY_POS.store(rec.pos + rec.len, Ordering::Release); }
        }
        cur.store(seq + 1, Ordering::Release);
    }
}

fn print_record(class: Class, rec: &logbuf::Rec) {
    let primary_route = rec.route == cont::ROUTE_PRIMARY;
    let shown = match class {
        Class::Primary => primary_route || !syslog::suppress_console(rec.lvl),
        Class::Aux => !primary_route && !syslog::suppress_console(rec.lvl),
    };
    if !shown { return; }
    let mut buf = [0u8; CHUNK_BYTES];
    let end = rec.pos + rec.len;
    let mut cursor = rec.pos;
    while cursor < end {
        // Overwritten by the byte ring before it was printed: drop the rest.
        if cursor < crate::ring_intact_from() { return; }
        let want = core::cmp::min(CHUNK_BYTES, end - cursor);
        let (n, next) = crate::ring_read(cursor, &mut buf[..want]);
        if n == 0 || next - n != cursor || cursor < crate::ring_intact_from() { return; }
        match class {
            Class::Primary => console::primary_only(&buf[..n]),
            Class::Aux => console::aux_only(&buf[..n]),
        }
        cursor = next;
    }
}

/// Forget deferred state and NMI depth (hosted fixtures). # C: O(NR_CPUS)
#[cfg(test)]
pub(crate) fn reset() {
    DEFERRED.store(false, Ordering::Release);
    PANIC.store(false, Ordering::Release);
    NMI_DEPTH_EARLY.store(0, Ordering::Release);
    for d in &NMI_DEPTH { d.store(0, Ordering::Release); }
}
