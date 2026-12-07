use super::*;

fn regs() -> X64Registers {
    X64Registers { rax: 1, rcx: 2, rdx: 3, rbx: 4, rsp: 0x7000, rbp: 6, rsi: 7, rdi: 8, r8: 9, r9: 10,
        r10: 11, r11: 12, r12: 13, r13: 14, r14: 15, r15: 16, rip: 0x4000, rflags: 0x246, cs: 0x33, ss: 0x2b }
}

fn asking(flags: u32) -> [u8; CONTEXT_BYTES] {
    let mut out = [0xeeu8; CONTEXT_BYTES];
    out[CTX_FLAGS..CTX_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
    out
}

fn flags(bytes: &[u8; CONTEXT_BYTES]) -> u32 { u32::from_le_bytes(bytes[CTX_FLAGS..CTX_FLAGS + 4].try_into().unwrap()) }

/// The record uses the architectural `CONTEXT` layout: `Rax` at 0x78, `Rsp`
/// at 0x98, `Rip` at 0xf8, `EFlags` at 0x44.
#[test]
fn a_full_get_reports_every_register_at_its_context_offset() {
    let mut out = asking(CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER);
    x64_get_context(&mut out, &regs(), None, None, 0x2b);
    assert_eq!(read_u64(&out, 0x78), 1);
    assert_eq!(read_u64(&out, 0xf0), 16);
    assert_eq!(read_u64(&out, 0x98), 0x7000);
    assert_eq!(read_u64(&out, 0xf8), 0x4000);
    assert_eq!(u32::from_le_bytes(out[0x44..0x48].try_into().unwrap()), 0x246);
    assert_eq!(u16::from_le_bytes(out[0x38..0x3a].try_into().unwrap()), 0x33);
    assert_eq!(flags(&out), CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER);
}

/// Only the named groups are written; the stack pointer belongs to control.
#[test]
fn a_get_touches_only_the_groups_it_names() {
    let mut out = asking(CONTEXT_AMD64 | CONTEXT_INTEGER);
    x64_get_context(&mut out, &regs(), None, None, 0x2b);
    assert_eq!(read_u64(&out, 0x78), 1);
    assert_eq!(read_u64(&out, 0x98), 0xeeee_eeee_eeee_eeee, "Rsp is control");
    assert_eq!(read_u64(&out, 0xf8), 0xeeee_eeee_eeee_eeee, "Rip is control");
    assert_eq!(out[0x100], 0xee, "floating point was not asked for");
}

/// A floating-point request with no reachable image reports the other groups
/// and leaves that one out of `ContextFlags`.
#[test]
fn an_unreachable_fpu_image_is_left_out_of_the_reported_flags() {
    let mut out = asking(CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_FLOATING_POINT);
    x64_get_context(&mut out, &regs(), None, None, 0x2b);
    assert_eq!(flags(&out), CONTEXT_AMD64 | CONTEXT_CONTROL);
    let image = [0x11u8; X64_FLT_SAVE_BYTES];
    let mut out = asking(CONTEXT_AMD64 | CONTEXT_FLOATING_POINT);
    x64_get_context(&mut out, &regs(), Some(&image), None, 0x2b);
    assert_eq!(flags(&out), CONTEXT_AMD64 | CONTEXT_FLOATING_POINT);
    assert_eq!(out[0x100..0x300], image[..]);
}

/// A set of the integer group leaves control alone, and the reverse.
#[test]
fn a_set_applies_only_the_groups_it_names() {
    let mut context = [0u8; CONTEXT_BYTES];
    for (index, offset) in GENERAL.iter().copied().enumerate() {
        context[offset..offset + 8].copy_from_slice(&(100 + index as u64).to_le_bytes());
    }
    context[0xf8..0x100].copy_from_slice(&0x9000u64.to_le_bytes());
    context[0x44..0x48].copy_from_slice(&0x202u32.to_le_bytes());
    context[CTX_FLAGS..CTX_FLAGS + 4].copy_from_slice(&(CONTEXT_AMD64 | CONTEXT_INTEGER).to_le_bytes());
    let applied = x64_apply_context(&context, &regs());
    assert_eq!((applied.regs.rax, applied.regs.r15), (100, 115));
    assert_eq!((applied.regs.rsp, applied.regs.rip, applied.regs.rflags), (0x7000, 0x4000, 0x246));
    context[CTX_FLAGS..CTX_FLAGS + 4].copy_from_slice(&(CONTEXT_AMD64 | CONTEXT_CONTROL).to_le_bytes());
    let applied = x64_apply_context(&context, &regs());
    assert_eq!((applied.regs.rsp, applied.regs.rip, applied.regs.rflags), (104, 0x9000, 0x202));
    assert_eq!((applied.regs.rax, applied.regs.cs, applied.regs.ss), (1, 0x33, 0x2b), "selectors are not taken");
    assert_eq!(applied.floating, None);
}

/// What a get reports, a set of the same record restores unchanged.
#[test]
fn a_get_then_set_round_trips() {
    let mut out = asking(CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER);
    x64_get_context(&mut out, &regs(), None, None, 0x2b);
    assert_eq!(x64_apply_context(&out, &X64Registers::default()).regs, X64Registers { cs: 0, ss: 0, ..regs() });
}

/// The caller always owns its own frame; a debug-held thread's frame is read
/// in place; every other thread does the work itself.
#[test]
fn the_owner_follows_where_the_target_is() {
    assert_eq!(owner(true, true), Owner::Caller);
    assert_eq!(owner(true, false), Owner::Caller);
    assert_eq!(owner(false, true), Owner::Stopped);
    assert_eq!(owner(false, false), Owner::Target);
}

/// A thread that never ran is entered at the runtime's thunk with its
/// startup record one return slot above the stack; any other frame is the
/// thread's own context.
#[test]
fn the_start_entry_is_the_thunk_with_its_record_above_the_stack() {
    let (thunk, record) = (0x7ff0_1000, 0x5_fff0);
    assert!(at_start_entry(thunk, record - 8, record, thunk));
    assert!(!at_start_entry(thunk + 1, record - 8, record, thunk), "past the thunk's first instruction");
    assert!(!at_start_entry(thunk, record - 16, record, thunk), "the thunk already moved its stack");
    assert!(!at_start_entry(thunk, record - 7, record + 1, thunk), "a record is aligned");
    assert!(!at_start_entry(thunk, u64::MAX - 7, 0, thunk));
}

/// The record a start resumes on `rsp` sits wholly below it, aligned, with
/// the entry stack one slot below; the reference places a new thread's
/// record the same way from its own initial stack pointer.
#[test]
fn the_start_record_sits_below_the_stack_it_resumes_on() {
    assert_eq!(start_record_at(0x6_0000 - 0x28), Some((0x6_0000 - 0x30 - CONTEXT_BYTES as u64, 0x6_0000 - 0x38 - CONTEXT_BYTES as u64)));
    let (record, entry) = start_record_at(0x6_0000 - 0x68).unwrap();
    assert!(record + CONTEXT_BYTES as u64 <= 0x6_0000 - 0x68 && record % 16 == 0 && entry == record - 8);
    assert_eq!(start_record_at(0x100), None);
}

/// A get of a thread at its start entry reports its startup record; a set
/// rewrites the named groups of that record and keeps its selectors.
#[test]
fn a_thread_at_its_start_reports_and_takes_its_startup_record() {
    let selectors = pe::nt_context::UserSelectors { cs: 0x33, ss: 0x2b };
    let mut record = [0u8; CONTEXT_BYTES];
    pe::nt_context::write_startup_context(&mut record, 0x7ff0_2000, 0x1400_1000, 0x3000, 0x5_ffd8, selectors);
    let mut out = asking(CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_FLOATING_POINT);
    x64_get_start_context(&mut out, &record, &[0; 6]);
    assert_eq!(flags(&out), CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_FLOATING_POINT);
    assert_eq!((read_u64(&out, 0xf8), read_u64(&out, 0x80), read_u64(&out, 0x88)), (0x7ff0_2000, 0x1400_1000, 0x3000),
        "the start routine with entry and argument, not the thunk");
    assert_eq!((read_u64(&out, 0x78), read_u64(&out, 0x90), read_u64(&out, 0x98)), (0, 0, 0x5_ffd8));
    assert_eq!(start_mxcsr(&out), 0x1f80);
    let mut set = out;
    set[0xf8..0x100].copy_from_slice(&0x7ff0_9000u64.to_le_bytes());
    set[0x98..0xa0].copy_from_slice(&0x5_ff98u64.to_le_bytes());
    set[0x80..0x88].copy_from_slice(&0x77u64.to_le_bytes());
    set[0x38..0x3a].copy_from_slice(&0x23u16.to_le_bytes());
    set[CTX_FLAGS..CTX_FLAGS + 4].copy_from_slice(&(CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER).to_le_bytes());
    x64_set_start_context(&mut record, &set);
    assert_eq!((start_resume_rip(&record), start_resume_rsp(&record), read_u64(&record, 0x80)), (0x7ff0_9000, 0x5_ff98, 0x77));
    assert_eq!(u16::from_le_bytes(record[0x38..0x3a].try_into().unwrap()), 0x33, "selectors are not taken");
}

/// `CONTEXT_ALL` (control, integer, segments, floating point, debug) is
/// served whole: the debug group carries `Dr0`..`Dr3`, `Dr6`, `Dr7` at
/// 0x48..0x70 and is named in the reported flags.
#[test]
fn a_get_of_context_all_serves_the_debug_registers() {
    const CONTEXT_ALL: u32 = CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_FLOATING_POINT | CONTEXT_DEBUG_REGISTERS;
    assert_eq!(CONTEXT_ALL, 0x0010_001f);
    let debug = [0x4242_4240, 0x11, 0x126b_b070, 0x0bad_bad0, 0xffff_0ff1, 0xffff_0115];
    let image = [0u8; X64_FLT_SAVE_BYTES];
    let mut out = asking(CONTEXT_ALL);
    x64_get_context(&mut out, &regs(), Some(&image), Some(&debug), 0x2b);
    assert_eq!(flags(&out), CONTEXT_ALL);
    assert_eq!([0x48, 0x50, 0x58, 0x60, 0x68, 0x70].map(|at| read_u64(&out, at)), debug);
    let mut out = asking(CONTEXT_ALL);
    x64_get_context(&mut out, &regs(), Some(&image), None, 0x2b);
    assert_eq!(flags(&out), CONTEXT_ALL & !CONTEXT_DEBUG_REGISTERS, "an unreachable debug group is left out");
    assert_eq!(read_u64(&out, 0x48), 0xeeee_eeee_eeee_eeee);
    let selectors = pe::nt_context::UserSelectors { cs: 0x33, ss: 0x2b };
    let mut record = [0u8; CONTEXT_BYTES];
    pe::nt_context::write_startup_context(&mut record, 0x7ff0_2000, 0x1400_1000, 0x3000, 0x5_ffd8, selectors);
    let mut out = asking(CONTEXT_ALL);
    x64_get_start_context(&mut out, &record, &debug);
    assert_eq!(flags(&out), CONTEXT_ALL, "a new thread's context answers CONTEXT_ALL whole");
    assert_eq!(read_u64(&out, 0x70), 0xffff_0115);
}

/// A set names the debug group only through its flags.
#[test]
fn a_set_carries_debug_registers_only_when_named() {
    let mut context = [0u8; CONTEXT_BYTES];
    for (index, at) in [0x48, 0x50, 0x58, 0x60, 0x68, 0x70].into_iter().enumerate() { context[at..at + 8].copy_from_slice(&(index as u64 + 1).to_le_bytes()); }
    context[CTX_FLAGS..CTX_FLAGS + 4].copy_from_slice(&(CONTEXT_AMD64 | CONTEXT_CONTROL).to_le_bytes());
    assert_eq!(x64_requested_debug(&context), None);
    context[CTX_FLAGS..CTX_FLAGS + 4].copy_from_slice(&(CONTEXT_AMD64 | CONTEXT_DEBUG_REGISTERS).to_le_bytes());
    assert_eq!(x64_requested_debug(&context), Some([1, 2, 3, 4, 5, 6]));
}
