use super::*;
extern crate std;
use alloc::vec::Vec;
use std::collections::HashMap;

// Slot layout of the task-stack window: guard page, then 16 KiB stack.
const A: StackInfo = StackInfo { lo: 0x1_1000, hi: 0x1_5000 };
const B: StackInfo = StackInfo { lo: 0x1_6000, hi: 0x1_a000 }; // guard 0x1_5000..0x1_6000
const IRQ: StackInfo = StackInfo { lo: 0x8_1000, hi: 0x8_5000 };

fn info_of(addr: u64) -> Option<StackInfo> {
    [A, B, IRQ].into_iter().find(|s| addr >= s.lo && addr < s.hi)
}

/// Memory that faults (panics) on any read outside a mapped stack.
struct Mem(HashMap<u64, u64>);
impl Mem {
    fn read(&self, a: u64) -> u64 {
        assert!(info_of(a).is_some(), "read of unmapped/guard address {a:#x}");
        *self.0.get(&a).unwrap_or(&0)
    }
    fn frame(&mut self, fp: u64, next: u64, ret: u64) { self.0.insert(fp, next); self.0.insert(fp + 8, ret); }
}

fn walk(m: &Mem, sp: u64, fp: u64) -> Vec<u64> {
    let mut out = Vec::new();
    unwind(sp, fp, 16, info_of, |a| m.read(a), |r| out.push(r));
    out
}

#[test]
fn chain_running_off_the_stack_top_stops_before_the_next_guard() {
    // The case seen live: rsp near the top of a slot, last frame links past
    // the top into the next slot's guard page.
    let mut m = Mem(HashMap::new());
    m.frame(0x1_4f00, 0x1_4ff0, 0xaaa);
    m.frame(0x1_4ff0, 0x1_5008, 0xbbb);
    m.frame(0x1_5008, 0x1_6100, 0xccc); // would sit in the guard page
    assert_eq!(walk(&m, 0x1_4db8, 0x1_4f00), [0xaaa, 0xbbb]);
}

#[test]
fn frame_straddling_the_top_is_not_read() {
    let mut m = Mem(HashMap::new());
    m.frame(0x1_4f00, 0x1_4ff8, 0xaaa); // record would cover 0x1_4ff8..0x1_5008
    assert_eq!(walk(&m, 0x1_4e00, 0x1_4f00), [0xaaa]);
}

#[test]
fn irq_stack_links_once_into_the_task_stack() {
    let mut m = Mem(HashMap::new());
    m.frame(0x8_4f00, 0x1_3000, 0x111); // IRQ entry frame -> interrupted task frame
    m.frame(0x1_3000, 0x8_4f80, 0x222); // back to the IRQ stack: refused
    m.frame(0x8_4f80, 0, 0x333);
    assert_eq!(walk(&m, 0x8_4e00, 0x8_4f00), [0x111, 0x222]);
}

#[test]
fn unknown_start_stack_or_descending_chain_reads_nothing_more() {
    let mut m = Mem(HashMap::new());
    assert!(walk(&m, 0x5_0000, 0x5_0010).is_empty());
    m.frame(0x1_3000, 0x1_2000, 0x444); // next frame below the current: corrupt
    m.frame(0x1_2000, 0, 0x555);
    assert_eq!(walk(&m, 0x1_2f00, 0x1_3000), [0x444]);
}

#[test]
fn fixed_stacks_are_found_per_cpu() {
    register_fixed(3, FixedStack::Nmi, 0x9_0000, 0x9_4000);
    assert_eq!(fixed_info(3, 0x9_3ff8), Some(StackInfo { lo: 0x9_0000, hi: 0x9_4000 }));
    assert_eq!(fixed_info(3, 0x9_4000), None);
    assert_eq!(fixed_info(2, 0x9_1000), None);
}

#[test]
fn overflow_walk_starts_from_the_frame_pointer_below_the_guard() {
    // Guard-page hit on B: rsp sits in 0x1_5000..0x1_6000, the frame chain
    // still lies on B.
    let mut m = Mem(HashMap::new());
    m.frame(0x1_6040, 0x1_6100, 0xaaa);
    m.frame(0x1_6100, 0, 0xbbb);
    let (sp, fp) = (0x1_5fc0, 0x1_6040);
    assert!(walk(&m, sp, fp).is_empty());
    assert_eq!(walk(&m, walk_start(sp, fp, info_of), fp), [0xaaa, 0xbbb]);
    assert_eq!(walk_start(0x1_6010, fp, info_of), 0x1_6010);
}
