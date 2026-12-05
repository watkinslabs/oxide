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
    x64_get_context(&mut out, &regs(), None, 0x2b);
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
    x64_get_context(&mut out, &regs(), None, 0x2b);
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
    x64_get_context(&mut out, &regs(), None, 0x2b);
    assert_eq!(flags(&out), CONTEXT_AMD64 | CONTEXT_CONTROL);
    let image = [0x11u8; X64_FLT_SAVE_BYTES];
    let mut out = asking(CONTEXT_AMD64 | CONTEXT_FLOATING_POINT);
    x64_get_context(&mut out, &regs(), Some(&image), 0x2b);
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
    x64_get_context(&mut out, &regs(), None, 0x2b);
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
