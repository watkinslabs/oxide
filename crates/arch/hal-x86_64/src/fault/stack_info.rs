// Stack identification and the bounds-checked frame-pointer unwinder used by
// the NMI backtrace.
//
// Every frame read is confined to a known stack: the stack containing the
// interrupted `rsp`, or one further known stack the chain links into (an
// interrupt stack returning to its task stack). A frame on no known stack, or
// on a stack already left, ends the walk before any word is read; so the
// walk never touches a guard page or an unmapped slot.

use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

/// One stack's byte range `[lo, hi)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StackInfo { pub lo: u64, pub hi: u64 }

impl StackInfo {
    /// Whether `[addr, addr + len)` lies inside this stack. # C: O(1)
    pub const fn on_stack(&self, addr: u64, len: u64) -> bool {
        addr >= self.lo && addr <= self.hi && len <= self.hi - addr
    }
}

/// Bytes one frame record occupies: saved frame pointer, return address.
const FRAME_BYTES: u64 = 16;
const WORD: u64 = 8;
/// Distinct stacks one walk may visit (task, IRQ, one exception stack).
const MAX_STACKS: usize = 4;

/// Walk the frame-pointer chain from `fp`, starting on the stack that holds
/// `sp`. `info_of` names the stack an address is on; `read` loads one word
/// and is only called for words inside a stack `info_of` returned. `emit`
/// receives return addresses innermost first; at most `max` are produced.
/// # C: O(max)
pub fn unwind(sp: u64, mut fp: u64, max: usize, info_of: impl Fn(u64) -> Option<StackInfo>,
    read: impl Fn(u64) -> u64, mut emit: impl FnMut(u64)) {
    let Some(mut cur) = info_of(sp) else { return };
    let mut seen = [StackInfo { lo: 0, hi: 0 }; MAX_STACKS];
    let mut nseen = 1;
    seen[0] = cur;
    let mut floor = sp;
    for _ in 0..max {
        if fp == 0 || fp % WORD != 0 { return; }
        if !cur.on_stack(fp, FRAME_BYTES) {
            // Leaving this stack: only for one not visited yet.
            let Some(next) = info_of(fp) else { return };
            if !next.on_stack(fp, FRAME_BYTES) || seen[..nseen].contains(&next) || nseen == MAX_STACKS { return; }
            seen[nseen] = next; nseen += 1;
            cur = next; floor = next.lo;
        }
        // Frames grow toward higher addresses within one stack.
        if fp < floor { return; }
        let (next, ret) = (read(fp), read(fp + WORD));
        emit(ret);
        floor = fp + FRAME_BYTES;
        fp = next;
    }
}

/// Where a fault's walk starts: `sp` when it lies on a known stack, else
/// `fp`. A stack overflow leaves `sp` in the guard page while `fp` still
/// names the last complete frame on the overflowed stack. # C: O(1)
pub fn walk_start(sp: u64, fp: u64, info_of: impl Fn(u64) -> Option<StackInfo>) -> u64 {
    if info_of(sp).is_some() { sp } else { fp }
}

/// Fixed per-CPU stacks outside the task-stack window.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum FixedStack { Df, Nmi, Db, Mc, Boot }
const NFIXED: usize = 5;

/// `[lo, hi)` of each CPU's fixed stacks; `hi == 0` = unregistered.
static FIXED: [[(AtomicU64, AtomicU64); NFIXED]; hal::MAX_CPUS] =
    [const { [const { (AtomicU64::new(0), AtomicU64::new(0)) }; NFIXED] }; hal::MAX_CPUS];

/// Record CPU `cpu`'s fixed stack `which` as `[lo, hi)`. # C: O(1)
pub fn register_fixed(cpu: usize, which: FixedStack, lo: u64, hi: u64) {
    let Some(row) = FIXED.get(cpu) else { return };
    let slot = &row[which as usize];
    slot.0.store(lo, Ordering::Relaxed);
    slot.1.store(hi, Ordering::Release);
}

/// The registered fixed stack of `cpu` containing `addr`. # C: O(NFIXED)
pub fn fixed_info(cpu: usize, addr: u64) -> Option<StackInfo> {
    FIXED.get(cpu)?.iter().find_map(|(lo, hi)| {
        let info = StackInfo { hi: hi.load(Ordering::Acquire), lo: lo.load(Ordering::Relaxed) };
        (info.hi != 0 && addr >= info.lo && addr < info.hi).then_some(info)
    })
}

/// Lock-free bounds of the mapped task/IRQ stack containing an address.
pub type StackBoundsHook = fn(u64) -> Option<StackInfo>;
fn no_bounds(_: u64) -> Option<StackInfo> { None }
static BOUNDS_HOOK: AtomicPtr<()> = AtomicPtr::new(no_bounds as *const () as *mut ());

/// Install the stack-window bounds hook.
/// # SAFETY: `h` lives for the kernel's lifetime, takes no locks, and returns
/// only ranges whose pages stay mapped while their stack is live.
/// # C: O(1)
pub unsafe fn install_stack_bounds_hook(h: StackBoundsHook) {
    BOUNDS_HOOK.store(h as *const () as *mut (), Ordering::Release);
}

/// The known stack containing `addr` on CPU `cpu`. # C: O(NFIXED)
pub fn stack_info(cpu: usize, addr: u64) -> Option<StackInfo> {
    let p = BOUNDS_HOOK.load(Ordering::Acquire);
    // SAFETY: only ever written by `install_stack_bounds_hook` or the initializer, both valid `StackBoundsHook`s.
    let hook = unsafe { core::mem::transmute::<*mut (), StackBoundsHook>(p) };
    fixed_info(cpu, addr).or_else(|| hook(addr))
}

#[cfg(test)]
#[path = "stack_info/tests.rs"]
mod tests;
