// Record store — Linux `vprintk_store` and the record index consoles read.
//
// Storing a record and printing it are separate steps, as in Linux: every
// emitter stores its record here under a short lock held with local
// interrupts masked (no I/O, no console call, never preempted), and whoever
// owns the console (`flush.rs`) prints the stored records afterwards. An
// emitter therefore never waits for a console; the slowest thing it can wait
// for is another CPU's memcpy into the byte ring.
//
// A record is one contiguous run of the byte ring (`dmesg.rs`) — timestamp
// plus assembled line — described by its ring position, length, loglevel and
// console route. The descriptor array is indexed by a monotonic sequence
// number; a console that falls more than `NR_RECS` records behind loses the
// oldest, exactly as the byte ring loses its oldest bytes.
//
// Same-CPU nesting (an exception or NMI that logs while this CPU holds the
// store lock) proceeds unserialised rather than deadlock on itself; the worst
// outcome is one garbled record, the tolerance `DmesgRing` documents. Cross-CPU
// acquisition is bounded so a dead holder cannot silence the log.

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Descriptor slots. Sized past the byte ring's line capacity (64 KiB of
/// ~64-byte lines) so the byte ring, not the index, bounds a lagging console.
pub(crate) const NR_RECS: usize = 1024;
/// Descriptor `seq` while a slot is being (re)written.
const SEQ_WRITING: usize = usize::MAX;
/// Store-lock sentinel: free.
const NO_HOLDER: u32 = u32::MAX;
/// Bounded acquisition: the holder only copies bytes, so this is reached
/// only when the holder died with the lock (a fault inside the store).
const MAX_SPINS: u32 = 10_000_000;
/// `meta` packing: length in the low 32 bits, loglevel, then route.
const META_LVL_SHIFT: u32 = 32;
const META_ROUTE_SHIFT: u32 = 40;
const META_BYTE_MASK: u64 = 0xff;
const META_LEN_MASK: u64 = 0xffff_ffff;

struct Desc {
    /// Sequence number this slot currently describes, or `SEQ_WRITING`.
    seq:  AtomicUsize,
    pos:  AtomicUsize,
    meta: AtomicU64,
}

impl Desc {
    const fn new() -> Self {
        Desc { seq: AtomicUsize::new(SEQ_WRITING), pos: AtomicUsize::new(0), meta: AtomicU64::new(0) }
    }
}

static DESCS: [Desc; NR_RECS] = [const { Desc::new() }; NR_RECS];
/// Next sequence number to be stored; records `[0, HEAD)` exist.
static HEAD: AtomicUsize = AtomicUsize::new(0);
static HOLDER: AtomicU32 = AtomicU32::new(NO_HOLDER);

/// One stored record as a console reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Rec {
    pub pos:   usize,
    pub len:   usize,
    pub lvl:   u32,
    pub route: u32,
}

/// Store-lock token; `false` = nested or stolen, do not release.
pub(crate) struct Held(bool);

/// Take the store lock. Caller has masked local interrupts.
/// # C: O(1) uncontended; O(MAX_SPINS) against a dead holder
pub(crate) fn lock() -> Held {
    let me = crate::lock::cpu_id();
    if me != crate::lock::UNKNOWN_CPU && HOLDER.load(Ordering::Acquire) == me { return Held(false); }
    let mut spins: u32 = 0;
    loop {
        if HOLDER.compare_exchange_weak(NO_HOLDER, me, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            return Held(true);
        }
        spins += 1;
        if spins >= MAX_SPINS { return Held(false); }
        core::hint::spin_loop();
    }
}

/// Release the store lock if `h` took it. # C: O(1)
pub(crate) fn unlock(h: Held) {
    if h.0 { HOLDER.store(NO_HOLDER, Ordering::Release); }
}

/// Publish the record `[pos, pos + len)` of the byte ring. Caller holds the
/// store lock. # C: O(1)
pub(crate) fn publish(pos: usize, len: usize, lvl: u32, route: u32) {
    if len == 0 { return; }
    let seq = HEAD.load(Ordering::Acquire);
    let d = &DESCS[seq % NR_RECS];
    d.seq.store(SEQ_WRITING, Ordering::Relaxed);
    // Seqlock write side: the invalidation is visible before any field change.
    core::sync::atomic::fence(Ordering::Release);
    d.pos.store(pos, Ordering::Relaxed);
    let meta = (len as u64 & META_LEN_MASK)
        | ((u64::from(lvl) & META_BYTE_MASK) << META_LVL_SHIFT)
        | ((u64::from(route) & META_BYTE_MASK) << META_ROUTE_SHIFT);
    d.meta.store(meta, Ordering::Relaxed);
    d.seq.store(seq, Ordering::Release);
    // SeqCst pairs with the console owner's release-then-recheck in
    // `flush.rs`: either the owner sees this record, or this CPU's trylock
    // sees the console free and prints it itself.
    HEAD.store(seq + 1, Ordering::SeqCst);
}

/// Sequence number of the next record to be stored. # C: O(1)
pub(crate) fn head() -> usize { HEAD.load(Ordering::SeqCst) }

/// Read record `seq`, or `None` if it was overwritten (or is mid-rewrite).
/// # C: O(1)
pub(crate) fn read(seq: usize) -> Option<Rec> {
    let d = &DESCS[seq % NR_RECS];
    if d.seq.load(Ordering::Acquire) != seq { return None; }
    let pos = d.pos.load(Ordering::Relaxed);
    let meta = d.meta.load(Ordering::Relaxed);
    core::sync::atomic::fence(Ordering::Acquire);
    if d.seq.load(Ordering::Relaxed) != seq { return None; }
    Some(Rec {
        pos,
        len: (meta & META_LEN_MASK) as usize,
        lvl: ((meta >> META_LVL_SHIFT) & META_BYTE_MASK) as u32,
        route: ((meta >> META_ROUTE_SHIFT) & META_BYTE_MASK) as u32,
    })
}
