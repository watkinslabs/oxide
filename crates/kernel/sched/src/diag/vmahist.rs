// [VMAHIST] (`debug-vmahist`): a fatal user fault on an address the program
// believes mapped needs the history that unmapped it. A global ring records
// every address-space-changing syscall; the fault path prints, for the
// faulting mm only, the ring entries and VMAs within a window of the address
// plus the faulting thread's registers and stack words. Read-only: no
// decision anywhere reads this state.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use syscall::nrs::{NR_BRK, NR_MADVISE, NR_MMAP, NR_MPROTECT, NR_MREMAP, NR_MSEAL, NR_MUNMAP,
                   NR_PKEY_MPROTECT, NR_PRCTL, NR_SHMAT, NR_SHMDT};

/// Ring slots; a Firefox start issues a few thousand map changes per process.
const SLOTS: usize = 32768;
/// Half-width of the address window printed around the fault.
const WINDOW: u64 = 4 << 20;
/// Cap on ring lines and VMA lines per dump.
const MAX_LINES: usize = 64;
/// Stack words printed from the faulting sp.
const STACK_WORDS: usize = 48;
/// Dumps per boot; the first faults are the ones that matter.
const MAX_DUMPS: u32 = 6;

struct Slot { seq: AtomicU64, mm: AtomicU64, who: AtomicU64, a: [AtomicU64; 5], ret: AtomicU64 }

impl Slot {
    const fn new() -> Self {
        Self { seq: AtomicU64::new(0), mm: AtomicU64::new(0), who: AtomicU64::new(0),
               a: [const { AtomicU64::new(0) }; 5], ret: AtomicU64::new(0) }
    }
}

static RING: [Slot; SLOTS] = [const { Slot::new() }; SLOTS];
static NEXT: AtomicU64 = AtomicU64::new(1);
static DUMPS: AtomicU32 = AtomicU32::new(0);

fn tracked(nr: u64) -> bool {
    matches!(nr, NR_MMAP | NR_MUNMAP | NR_MPROTECT | NR_MREMAP | NR_MADVISE | NR_BRK | NR_PRCTL
        | NR_PKEY_MPROTECT | NR_SHMAT | NR_SHMDT | NR_MSEAL)
}

fn mm_id(t: &crate::Task) -> u64 {
    // SAFETY: `t` is the running task; reading its own mm slot is single-mutator per `13§5`.
    unsafe { t.mm_ref() }.map_or(0, |mm| alloc::sync::Arc::as_ptr(mm) as u64)
}

/// Record one completed syscall when it changes the address space. # C: O(1)
pub fn record_syscall(nr: u64, a: [u64; 5], ret: i64) {
    if !tracked(nr) { return; }
    let Some(cur) = crate::live::current() else { return };
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let s = &RING[(seq as usize) % SLOTS];
    s.seq.store(0, Ordering::Release);
    s.mm.store(mm_id(cur), Ordering::Relaxed);
    s.who.store(((cur.tid as u64) << 32) | nr, Ordering::Relaxed);
    for (dst, v) in s.a.iter().zip(a) { dst.store(v, Ordering::Relaxed); }
    s.ret.store(ret as u64, Ordering::Relaxed);
    s.seq.store(seq, Ordering::Release);
}

/// Address ranges one recorded call touched: `(start, len)` pairs.
fn ranges(nr: u64, a: &[u64; 5], ret: u64) -> [(u64, u64); 2] {
    match nr {
        NR_MMAP => [(if (ret as i64) < 0 { a[0] } else { ret }, a[1]), (0, 0)],
        NR_MREMAP => [(a[0], a[1]), (ret, a[2])],
        NR_PRCTL => [(a[2], a[3]), (0, 0)],
        NR_BRK => [(a[0], 0), (ret, 0)],
        NR_SHMAT => [(ret, 0), (0, 0)],
        NR_SHMDT => [(a[0], 0), (0, 0)],
        _ => [(a[0], a[1]), (0, 0)],
    }
}

fn near(start: u64, len: u64, addr: u64) -> bool {
    let (lo, hi) = (addr.saturating_sub(WINDOW), addr.saturating_add(WINDOW));
    start < hi && start.saturating_add(len.max(1)) > lo
}

fn hex(label: &[u8], v: u64) { klog::write_raw(label); klog::write_hex_u64(v); }

/// Print the fault, the mm's nearby VMAs and history, and the stack words.
/// `regs` = `[ip, sp, rax, rbx, rcx, rdx, rsi, rdi, rbp, r8]`.
/// # C: O(SLOTS + N_vmas) # Ctx: fault, task context
pub fn fatal_fault(signo: u32, addr: u64, regs: [u64; 10]) {
    if DUMPS.fetch_add(1, Ordering::Relaxed) >= MAX_DUMPS { return; }
    let Some(cur) = crate::live::current() else { return };
    let mm = mm_id(cur);
    klog::write_raw(b"[VMAHIST] fault sig=");
    klog::write_dec_u64(signo as u64);
    klog::write_raw(b" tid="); klog::write_dec_u64(cur.tid as u64);
    klog::write_raw(b" comm="); klog::write_raw(crate::Task::comm_trim(&cur.comm_bytes()).as_bytes());
    hex(b" addr=", addr);
    for (name, v) in [&b" ip="[..], b" sp=", b" rax=", b" rbx=", b" rcx=", b" rdx=", b" rsi=",
                      b" rdi=", b" rbp=", b" r8="].iter().zip(regs) { hex(name, v); }
    klog::write_raw(b"\n");
    // SAFETY: running task's own mm, read-only visit under the VMA read lock.
    if let Some(as_) = unsafe { cur.mm_ref() } {
        let mut lines = 0usize;
        as_.debug_visit_vmas(&mut |v| {
            let (s, e) = (v.start.as_u64(), v.end.as_u64());
            if lines >= MAX_LINES || !near(s, e - s, addr) { return; }
            lines += 1;
            hex(b"[VMAHIST] vma ", s); hex(b"-", e);
            hex(b" prot=", v.prot.bits() as u64); hex(b" flags=", v.flags.bits() as u64);
            match &v.backing {
                vmm::VmaBacking::Anonymous => klog::write_raw(b" anon"),
                vmm::VmaBacking::File { backing, off } => {
                    klog::write_raw(b" file=");
                    klog::write_raw(backing.map_path().unwrap_or(b"?"));
                    hex(b"+", *off);
                }
                _ => klog::write_raw(b" other"),
            }
            if let Some(n) = &v.anon_name { klog::write_raw(b" name="); klog::write_raw(n.as_bytes()); }
            klog::write_raw(b"\n");
        });
    }
    let top = NEXT.load(Ordering::Acquire);
    let mut lines = 0usize;
    for back in 1..=SLOTS as u64 {
        if back >= top || lines >= MAX_LINES { break; }
        let seq = top - back;
        let s = &RING[(seq as usize) % SLOTS];
        if s.seq.load(Ordering::Acquire) != seq || s.mm.load(Ordering::Relaxed) != mm { continue; }
        let who = s.who.load(Ordering::Relaxed);
        let a: [u64; 5] = core::array::from_fn(|i| s.a[i].load(Ordering::Relaxed));
        let ret = s.ret.load(Ordering::Relaxed);
        let nr = who & 0xffff_ffff;
        if !ranges(nr, &a, ret).iter().any(|&(st, len)| near(st, len, addr)) { continue; }
        lines += 1;
        klog::write_raw(b"[VMAHIST] op seq="); klog::write_dec_u64(seq);
        klog::write_raw(b" tid="); klog::write_dec_u64(who >> 32);
        klog::write_raw(b" nr="); klog::write_dec_u64(nr);
        for v in a { hex(b" ", v); }
        hex(b" ret=", ret);
        klog::write_raw(b"\n");
    }
    let mut words = [0u64; STACK_WORDS];
    // SAFETY: `words` is a live kernel buffer of exactly this size; the copy
    // recovers user faults through the exception table and reports the short count.
    let left = unsafe { uaccess::raw_copy_from_user(words.as_mut_ptr().cast(), regs[1], STACK_WORDS * 8) };
    klog::write_raw(b"[VMAHIST] stack");
    for w in words.iter().take(STACK_WORDS - left.div_ceil(8)) { hex(b" ", *w); }
    klog::write_raw(b"\n");
}
