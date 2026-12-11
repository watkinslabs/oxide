// The slot arithmetic and the naming, tested against the real window geometry.
//
// The fault this exists for: `rsp=0xfffffb0000006000` on a `#DF`, which is
// exactly a slot's lowest stack byte — the stack exhausted to its last byte,
// the next push in the guard page. The register dump could not say WHICH stack,
// and the two candidates have different budgets and different fixes.

use super::*;

#[test]
fn unused_bytes_reports_the_first_written_byte() {
    let mut stack = [0u8; 32];
    assert_eq!(unused_bytes(&stack), 32);
    stack[19] = 1;
    assert_eq!(unused_bytes(&stack), 19);
    stack[3] = 1;
    assert_eq!(unused_bytes(&stack), 3);
}

/// The geometry the window is actually built with, restated so a change to
/// either constant fails here rather than silently renaming every slot: a
/// slot is one guard page plus a `Large` stack; a `Thread` stack maps its top.
const PAGE: u64 = 4096;
const STACK: u64 = 16 * 1024;
const LARGE: u64 = 72 * 1024;
const GUARD: u64 = SLOT_BYTES - STACK;

fn span_of(va: u64) -> Option<Span> { span_in(va, StackSize::Thread) }

fn slot_base(n: u64) -> u64 { KSTACK_VA_BASE + n * SLOT_BYTES }

#[test]
fn an_address_below_the_window_is_not_a_kernel_stack() {
    assert_eq!(span_of(0), None);
    assert_eq!(span_of(KSTACK_VA_BASE - 1), None);
}

#[test]
fn an_address_past_the_last_slot_is_not_a_kernel_stack() {
    assert_eq!(span_of(KSTACK_VA_BASE + MAX_STACKS as u64 * SLOT_BYTES), None);
}

#[test]
fn a_slot_holds_one_guard_page_below_a_large_stack() {
    assert_eq!(SLOT_BYTES, PAGE + LARGE);
    let s = span_in(slot_base(1) + PAGE, StackSize::Large).expect("inside the window");
    assert_eq!(s.stack_lo, slot_base(1) + PAGE);
    assert_eq!(s.stack_hi - s.stack_lo, LARGE);
    assert!(s.is_guard(slot_base(1) + PAGE - 1));
}

#[test]
fn the_tag_records_the_size_and_keeps_the_kind() {
    let tag = tag_of(TAG_TASK, StackSize::Large);
    assert_eq!(size_from_tag(tag), StackSize::Large);
    assert_eq!(kind_from_tag(tag), StackKind::Task);
    assert_eq!(size_from_tag(tag_of(TAG_TASK, StackSize::Thread)), StackSize::Thread);
    assert_eq!(size_from_tag(TAG_NONE), StackSize::Thread);
}

#[test]
fn a_slot_is_a_guard_page_then_the_stack() {
    let s = span_of(slot_base(1) + GUARD).expect("inside the window");
    assert_eq!(s.slot, 1);
    assert_eq!(s.guard_lo, slot_base(1));
    assert_eq!(s.stack_lo, slot_base(1) + GUARD);
    assert_eq!(s.stack_hi, slot_base(1) + SLOT_BYTES);
    assert_eq!(s.stack_hi - s.stack_lo, STACK);
}

/// The observed fault, reproduced as arithmetic: an `rsp` on slot 1's floor
/// means the stack was exhausted to its last byte.
#[test]
fn the_observed_fault_address_is_slot_ones_stack_floor() {
    let rsp = slot_base(2) - STACK;
    let s = span_of(rsp).expect("inside the window");
    assert_eq!(s.slot, 1);
    assert_eq!(s.stack_lo, rsp, "rsp is the lowest stack byte");
    assert_eq!(s.headroom(rsp), 0, "no bytes left");
    assert!(s.is_guard(rsp - 1), "the next push lands in the guard page");
}

#[test]
fn a_top_belongs_to_the_next_slots_guard_page_not_this_one() {
    // The stack's `top` is one past its last byte, so it is NOT in this slot.
    let top = slot_base(3) + SLOT_BYTES;
    assert_eq!(span_of(top).expect("still in the window").slot, 4);
    assert_eq!(span_of(top - 1).expect("last byte").slot, 3);
}

#[test]
fn the_guard_page_is_the_bytes_below_the_stack() {
    let s = span_of(slot_base(2) + GUARD).unwrap();
    assert!(s.is_guard(slot_base(2)));
    assert!(s.is_guard(slot_base(2) + GUARD - 1));
    assert!(!s.is_guard(s.stack_lo), "the floor is stack, not guard");
    assert!(!s.is_guard(s.stack_hi - 1));
}

#[test]
fn headroom_is_the_distance_above_the_floor() {
    let s = span_of(slot_base(5) + GUARD).unwrap();
    assert_eq!(s.headroom(s.stack_lo), 0);
    assert_eq!(s.headroom(s.stack_lo + 256), 256);
    assert_eq!(s.headroom(s.stack_hi), STACK);
}

#[test]
fn a_slot_tagged_at_allocation_is_named_by_that_tag() {
    assert_eq!(kind_from_tag(TAG_IRQ), StackKind::Irq);
    assert_eq!(kind_from_tag(TAG_TASK), StackKind::Task);
}

/// Untagged must be its own answer, never a defaulted TASK: a slot nobody owns
/// is a real failure mode and reporting it as a task stack hides it.
#[test]
fn an_untagged_slot_is_reported_unowned_not_task() {
    assert_eq!(kind_from_tag(TAG_NONE), StackKind::Unowned);
    assert_eq!(kind_from_tag(200), StackKind::Unowned);
}

#[test]
fn the_names_are_the_ones_the_fault_report_prints() {
    assert_eq!(StackKind::Irq.name(), b"IRQ");
    assert_eq!(StackKind::Task.name(), b"TASK");
    assert_eq!(StackKind::Unowned.name(), b"UNOWNED");
}

const TL: u64 = 0xffff_ffff_8000_0000;
const TH: u64 = 0xffff_ffff_8200_0000;

/// The whole point: a stack filled by one site repeating must name that site.
/// A static depth walk measures one pass, so this is what explains the gap
/// between "8.7 KB worst case" and a stack that died at 16 KB.
#[test]
fn one_site_repeated_is_found_and_counted() {
    let isr = TL + 0x6f05f;
    let mut w = alloc::vec::Vec::new();
    for _ in 0..300 { w.push(isr); w.push(0xdead_beef); }
    let (a, n) = top_repeat(&w, TL, TH);
    assert_eq!(a, isr);
    assert_eq!(n, 300);
}

#[test]
fn data_words_outside_kernel_text_are_not_counted() {
    let w = [0u64, 1, 0x7fff_ffff_ffff, TH, TL - 1];
    assert_eq!(top_repeat(&w, TL, TH), (0, 0));
}

/// A deep-but-varied chain has no dominant site — which is the answer that says
/// "this was depth, not repetition", the opposite diagnosis.
#[test]
fn a_chain_of_distinct_sites_reports_no_dominant_repeat() {
    let w: alloc::vec::Vec<u64> = (0..200).map(|i| TL + i * 0x40).collect();
    let (_, n) = top_repeat(&w, TL, TH);
    assert!(n <= 2, "no site should dominate a varied chain, got {n}");
}

/// The dominant site must win even when it is not seen first.
#[test]
fn a_late_dominant_site_still_wins() {
    let early = TL + 0x100;
    let isr = TL + 0x200;
    let mut w = alloc::vec::Vec::new();
    for _ in 0..5 { w.push(early); }
    for _ in 0..500 { w.push(isr); }
    assert_eq!(top_repeat(&w, TL, TH).0, isr);
}

/// The chain comes out innermost first, because a stack is read low address up
/// and the innermost frame is the lowest one.
#[test]
fn the_frame_chain_reads_innermost_first() {
    let inner = TL + 0x10;
    let outer = TL + 0x20;
    let w = [0u64, inner, 0xdead_beef, outer, 0];
    let mut out = [0u64; 8];
    let n = text_frames(&w, TL, TH, &mut out);
    assert_eq!(&out[..n], &[inner, outer]);
}

/// One frame's link register can appear twice in a row; that is one call site,
/// not two frames.
#[test]
fn a_repeated_adjacent_word_is_one_frame() {
    let site = TL + 0x40;
    let w = [site, site, site];
    let mut out = [0u64; 8];
    assert_eq!(text_frames(&w, TL, TH, &mut out), 1);
}

/// Recursion must stay visible: the same site separated by other frame words is
/// the signature that tells a runaway apart from a deep chain.
#[test]
fn a_recursive_site_is_not_folded_away() {
    let site = TL + 0x40;
    let w = [site, 0, site, 0, site];
    let mut out = [0u64; 8];
    assert_eq!(text_frames(&w, TL, TH, &mut out), 3);
}

/// The report runs on a ~4 KiB overflow stack, so the buffer is small and the
/// walk must stop at it rather than write past.
#[test]
fn the_chain_stops_at_the_caller_s_buffer() {
    let w: alloc::vec::Vec<u64> = (0..200).map(|i| TL + i * 0x40).collect();
    let mut out = [0u64; 4];
    assert_eq!(text_frames(&w, TL, TH, &mut out), 4);
    assert_eq!(out[3], TL + 3 * 0x40);
}

/// Words outside kernel text are stack data, never return sites.
#[test]
fn non_text_words_are_not_frames() {
    let w = [0u64, 1, TH, TL - 1, 0x7fff_ffff_ffff];
    let mut out = [0u64; 8];
    assert_eq!(text_frames(&w, TL, TH, &mut out), 0);
}

/// KI-2000: a `#DF` at the switch's `ret` with rsp in a freed slot; the fault
/// printer then scanned that slot's unmapped stack and faulted until the
/// runaway guard halted it, losing the register dump. Slots here are high and
/// distinct so concurrent tests never share a tag.
const FREED_SLOT: usize = MAX_STACKS - 3;
const LIVE_SLOT: usize = MAX_STACKS - 2;

#[test]
fn a_freed_slot_is_neither_mapped_nor_resumable() {
    let sp = slot_base(FREED_SLOT as u64) + GUARD + 0x800;
    crate::kstack::tag_slot(FREED_SLOT, TAG_NONE);
    let found = crate::kstack::describe_fault(sp);
    assert_eq!(found.map(|(kind, _)| kind), Some(StackKind::Unowned));
    assert!(!resumable(found), "resume on a freed slot must be refused");
}

#[test]
fn a_live_slot_and_an_address_outside_the_window_are_resumable() {
    let sp = slot_base(LIVE_SLOT as u64) + GUARD + 0x800;
    crate::kstack::tag_slot(LIVE_SLOT, TAG_TASK);
    assert!(resumable(crate::kstack::describe_fault(sp)));
    assert!(resumable(crate::kstack::describe_fault(KSTACK_VA_BASE - 0x1000)), "boot/idle stacks are not judged");
    crate::kstack::tag_slot(LIVE_SLOT, TAG_IRQ);
    assert!(resumable(crate::kstack::describe_fault(sp)));
}

/// The hosted process has nothing mapped in the kstack window, so a scan that
/// reads a freed slot crashes this test binary instead of returning.
#[test]
fn the_fault_printer_does_not_read_a_freed_slot() {
    crate::kstack::tag_slot(FREED_SLOT, TAG_NONE);
    let span = span_of(slot_base(FREED_SLOT as u64) + GUARD).expect("inside the window");
    assert_eq!(crate::kstack::stack_top_repeat(&span), (0, 0));
}
