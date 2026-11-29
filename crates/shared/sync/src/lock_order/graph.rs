//! Type-declared classes, observed nesting and task-owned diagnostic frames.
//! Nodes distinguish an exclusive holder from a shared holder. A recursive
//! reader can wait on an exclusive holder only. A nonrecursive rwsem reader
//! can also wait behind another reader when a writer has queued.
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};
use super::Mode;
use crate::lockdep::Ctx;
use super::key::CLASSES;

const NODES: usize = CLASSES * 2;
const WORDS: usize = NODES.div_ceil(u64::BITS as usize);
const DEPTH: usize = 48;

struct Graph<const N: usize, const W: usize> { edges: [[AtomicU64; W]; N] }

impl<const N: usize, const W: usize> Graph<N, W> {
    const fn new() -> Self {
        Self { edges: [const { [const { AtomicU64::new(0) }; W] }; N] }
    }

    fn add(&self, from: usize, to: usize) -> bool {
        let bit = 1 << (to % 64);
        if self.edges[from][to / 64].load(Ordering::Relaxed) & bit != 0 { return false; }
        if self.edges[from][to / 64].fetch_or(bit, Ordering::SeqCst) & bit != 0 { return false; }
        // Publish before searching. Concurrent insertions which jointly close
        // a cycle cannot both miss each other in the sequentially consistent order.
        let mut todo = [0u64; W];
        let mut seen = [0u64; W];
        todo[to / 64] = bit;
        seen[to / 64] = bit;
        while let Some(w) = todo.iter().position(|bits| *bits != 0) {
            let node = w * 64 + todo[w].trailing_zeros() as usize;
            todo[w] &= todo[w] - 1;
            if node == from { return true; }
            for (i, edges) in self.edges[node].iter().enumerate() {
                let fresh = edges.load(Ordering::SeqCst) & !seen[i];
                seen[i] |= fresh;
                todo[i] |= fresh;
            }
        }
        false
    }
}

#[derive(Clone, Copy)]
pub enum Event {
    Acquire { class: u16, name: &'static str, site: &'static core::panic::Location<'static>, addr: usize, mode: Mode, trylock: bool },
    Release { class: u16, addr: usize },
}
type Hook = fn(Event);
static HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Install the scheduler's IRQ-pinned current-task dispatcher. # C: O(1)
pub fn set_hook(hook: Hook) { HOOK.store(hook as *mut (), Ordering::Release); }

pub(super) fn event(ev: Event) {
    let ptr = HOOK.load(Ordering::Acquire);
    if ptr.is_null() { return; }
    // SAFETY: set_hook only publishes static Rust function pointers of type Hook.
    let hook: Hook = unsafe { core::mem::transmute(ptr) };
    hook(ev);
}

#[derive(Clone, Copy)]
struct Frame { class: u16, addr: usize, mode: Mode, ctx: Ctx, name: &'static str, site: &'static core::panic::Location<'static> }

const EMPTY: Frame = Frame { class: 0, addr: 0, mode: Mode::Write, ctx: Ctx::Process, name: "", site: core::panic::Location::caller() };
struct Held { frames: [Frame; DEPTH], len: usize, disabled: bool }

#[derive(Clone, Copy)]
enum Issue { Cycle(Frame, Frame), Capacity }

impl Held {
    const fn new() -> Self { Self { frames: [EMPTY; DEPTH], len: 0, disabled: false } }

    fn update<const N: usize, const W: usize>(&mut self, graph: &Graph<N, W>, ev: Event, ctx: Ctx) -> Option<Issue> {
        if self.disabled { return None; }
        match ev {
            Event::Release { class: _, addr } => {
                if let Some(i) = self.frames[..self.len].iter().rposition(|f|
                    f.addr == addr && f.ctx == ctx)
                {
                    self.frames.copy_within(i + 1..self.len, i);
                    self.len -= 1;
                }
                None
            }
            Event::Acquire { class, name, site, addr, mode, trylock } => {
                if class as usize >= N / 2 || self.len == DEPTH {
                    self.disabled = true;
                    return Some(Issue::Capacity);
                }
                let new = Frame { class, name, site, addr, mode, ctx };
                let mut issue = None;
                if !trylock {
                    for prev in &self.frames[..self.len] {
                        if prev.ctx != ctx { continue; }
                        let from = prev.class as usize * 2 + usize::from(prev.mode != Mode::Write);
                        let to = class as usize * 2;
                        let exclusive_cycle = graph.add(from, to);
                        let shared_cycle = mode != Mode::RecursiveRead && graph.add(from, to + 1);
                        if exclusive_cycle || shared_cycle { issue = Some(Issue::Cycle(*prev, new)); }
                    }
                }
                self.frames[self.len] = new;
                self.len += 1;
                issue
            }
        }
    }
}

static GRAPH: Graph<NODES, WORDS> = Graph::new();
static CYCLES: AtomicU64 = AtomicU64::new(0);
static INCOMPLETE: AtomicU64 = AtomicU64::new(0);

/// Acquisitions that exposed a previously unseen cyclic edge. # C: O(1)
pub fn cycle_count() -> u64 { CYCLES.load(Ordering::Relaxed) }
/// Task-stack overflows, unrepresentable ranks or reentrant updates. # C: O(1)
pub fn incomplete_count() -> u64 { INCOMPLETE.load(Ordering::Relaxed) }

pub struct TaskLocks { held: UnsafeCell<Held>, busy: AtomicBool }
// SAFETY: observe grants access to held only to the unique successful busy claimant.
unsafe impl Sync for TaskLocks {}

impl TaskLocks {
    /// Empty dependency state for a newly created task. # C: O(DEPTH)
    pub const fn new() -> Self { Self { held: UnsafeCell::new(Held::new()), busy: AtomicBool::new(false) } }

    /// Caller pins current and masks local interrupts. Instrumentation reached
    /// while reporting or in a nested NMI cannot wait on the interrupted CPU.
    /// # C: O(held depth × graph size) on new edges
    pub fn observe(&self, ev: Event, ctx: Ctx) {
        if self.busy.swap(true, Ordering::Acquire) {
            INCOMPLETE.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // SAFETY: busy excludes reentrant and remote access to this task's held array.
        let issue = unsafe { &mut *self.held.get() }.update(&GRAPH, ev, ctx);
        match issue {
            Some(Issue::Cycle(held, wanted)) => {
                CYCLES.fetch_add(1, Ordering::Relaxed);
                klog::write_primary_raw(b"[LOCKDEP] dependency cycle held=");
                print_frame(held);
                klog::write_primary_raw(b" wanted=");
                print_frame(wanted);
                klog::write_primary_raw(b"\n");
            }
            Some(Issue::Capacity) => {
                INCOMPLETE.fetch_add(1, Ordering::Relaxed);
                klog::write_primary_raw(b"[LOCKDEP] task dependency tracking exhausted\n");
            }
            None => {}
        }
        self.busy.store(false, Ordering::Release);
    }
}

fn print_frame(frame: Frame) {
    klog::write_primary_raw(frame.name.as_bytes());
    klog::write_primary_raw(match frame.mode { Mode::Write => b"/W@", Mode::Read => b"/r@", Mode::RecursiveRead => b"/R@" });
    klog::write_primary_hex_u64(frame.addr as u64);
    klog::write_primary_raw(b" ");
    klog::write_primary_raw(frame.site.file().as_bytes());
    klog::write_primary_raw(b":");
    klog::write_primary_dec_u64(frame.site.line() as u64);
}

#[cfg(test)]
mod tests;
