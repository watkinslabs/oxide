use super::*;
use crate::nt_exception::thread_context::{x64_apply_context, x64_get_context, CONTEXT_AMD64, CONTEXT_CONTROL, CONTEXT_INTEGER};
use crate::nt_exception::CONTEXT_BYTES;
use pe::nt_context::{CTX_FLAGS, CTX_RIP};

const DISPATCHER: u64 = 0x7ff0_0000_1000;
const STUB_RSP: u64 = 0x7000_0000_ef00;
const CALLER_RIP: u64 = 0x6fff_0000_2345;
const ORDINAL: u64 = 0x1a;
const SELECTOR: u64 = 0x4e54_0000_0000_0217;

fn put(stub: &mut StubFrame, offset: usize, value: u64) { stub[offset..offset + 8].copy_from_slice(&value.to_le_bytes()); }

/// A stub frame as the dispatcher leaves it at its `syscall`: caller rdi
/// 0x107, rsi 0x106, r15..r12 0x115..0x112, rbp 0x105, rbx 0x103, return
/// address `CALLER_RIP`, first argument 0x777.
fn stub() -> StubFrame {
    let mut stub = [0u8; X64_WINE_DISPATCHER_FRAME_BYTES];
    for (index, value) in [0x107, 0x106, 0x115, 0x114, 0x113, 0x112, 0x105, 0x103].into_iter().enumerate() {
        put(&mut stub, X64_WINE_DISPATCHER_SAVED + 8 * index, value);
    }
    put(&mut stub, X64_WINE_DISPATCHER_CALLER_RIP, CALLER_RIP);
    put(&mut stub, X64_WINE_DISPATCHER_ARG0, 0x777);
    stub
}

/// The live frame of a thread in a service: the stub's own registers.
fn frame() -> X64Registers {
    X64Registers { rax: SELECTOR, rcx: DISPATCHER + X64_WINE_DISPATCHER_RETURN, rdx: 0x204, rbx: 0x203,
        rsp: STUB_RSP, rbp: 0x205, rsi: STUB_RSP + 0x20, rdi: ORDINAL, r8: 0x208, r9: 0x209, r10: 0x777,
        r11: 0x246, r12: STUB_RSP + 0xf8, r13: ORDINAL, r14: 0x214, r15: 0x215,
        rip: DISPATCHER + X64_WINE_DISPATCHER_RETURN, rflags: 0x246, cs: 0x33, ss: 0x2b }
}

fn read(record: &[u8; CONTEXT_BYTES], offset: usize) -> u64 { u64::from_le_bytes(record[offset..offset + 8].try_into().unwrap()) }

fn asking(flags: u32) -> [u8; CONTEXT_BYTES] {
    let mut out = [0u8; CONTEXT_BYTES];
    out[CTX_FLAGS..CTX_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
    out
}

#[test]
fn position_names_the_syscall_and_the_return_point_only() {
    assert_eq!(position(DISPATCHER + X64_WINE_DISPATCHER_RETURN, DISPATCHER), Position::Returned);
    assert_eq!(position(DISPATCHER + X64_WINE_DISPATCHER_RETURN - 2, DISPATCHER), Position::Entering);
    assert_eq!(position(DISPATCHER + X64_WINE_DISPATCHER_RETURN + 1, DISPATCHER), Position::Outside);
    assert_eq!(position(CALLER_RIP, DISPATCHER), Position::Outside);
}

/// Get: a thread in a service reports its caller — Rip in the caller's text
/// just past its call, Rsp above the return slot, the nonvolatiles the stub
/// saved — never the stub.
#[test]
fn get_of_a_thread_in_a_service_reports_the_caller() {
    let caller = Caller::new();
    let regs = context_of(&frame(), Some(DISPATCHER), &caller, |at| { assert_eq!(at, STUB_RSP); Some(stub()) }).unwrap();
    assert_eq!(regs.rip, CALLER_RIP);
    assert_eq!(regs.rsp, STUB_RSP + 0x100);
    assert_eq!((regs.rdi, regs.rsi, regs.rbp, regs.rbx), (0x107, 0x106, 0x105, 0x103));
    assert_eq!((regs.r12, regs.r13, regs.r14, regs.r15), (0x112, 0x113, 0x114, 0x115));
    assert_eq!((regs.rax, regs.rcx, regs.rdx, regs.r8, regs.r9), (ORDINAL, 0x777, 0x204, 0x208, 0x209));
    let mut out = asking(CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER);
    x64_get_context(&mut out, &regs, None, None, 0x2b);
    assert_eq!(read(&out, CTX_RIP), CALLER_RIP);
    // The restarted position is the same stub frame.
    let mut entering = frame();
    entering.rip -= 2;
    assert_eq!(context_of(&entering, Some(DISPATCHER), &caller, |_| Some(stub())).unwrap().rip, CALLER_RIP);
    // Outside a service, or with no runtime support region, the frame is the context.
    let mut outside = frame();
    outside.rip = CALLER_RIP;
    assert_eq!(context_of(&outside, Some(DISPATCHER), &caller, |_| unreachable!()), Some(outside));
    assert_eq!(context_of(&frame(), None, &caller, |_| unreachable!()), Some(frame()));
    // An unreadable stub frame is not reported as anything.
    assert_eq!(context_of(&frame(), Some(DISPATCHER), &caller, |_| None), None);
}

/// Set: a context set in a service is held for that stub frame, reported by
/// the next get, and leaves the live stub frame untouched.
#[test]
fn set_of_a_thread_in_a_service_is_held_and_read_back() {
    let caller = Caller::new();
    let live = frame();
    let base = context_of(&live, Some(DISPATCHER), &caller, |_| Some(stub())).unwrap();
    let mut record = asking(CONTEXT_AMD64 | CONTEXT_INTEGER);
    for (offset, value) in [(0x78, 101u64), (0x90, 102), (0x80, 103), (0xb0, 106), (0xf0, 114)] {
        record[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    let applied = x64_apply_context(&record, &base).regs;
    assert_eq!(set_target(&live, Some(DISPATCHER)), SetTarget::Service(STUB_RSP));
    caller.set(STUB_RSP, applied);
    let read_back = context_of(&live, Some(DISPATCHER), &caller, |_| unreachable!()).unwrap();
    assert_eq!((read_back.rax, read_back.rbx, read_back.rcx, read_back.rdi, read_back.r15), (101, 102, 103, 106, 114));
    assert_eq!(read_back.rip, CALLER_RIP, "control was not set");
    // A nested service's stub frame is another key.
    assert_eq!(caller.get(STUB_RSP - 0x400), None);
    let mut outside = frame();
    outside.rip = CALLER_RIP;
    assert_eq!(set_target(&outside, Some(DISPATCHER)), SetTarget::Frame);
}

/// Restart: the interrupted service re-enters through the stub's own
/// `syscall` (its frame was never rewritten), the held context waits through
/// it, and the completed service returns to exactly the new Rip — never two
/// bytes before it — with its status in Rax.
#[test]
fn a_restarted_service_completes_then_returns_to_the_set_context() {
    let caller = Caller::new();
    let mut new = context_of(&frame(), Some(DISPATCHER), &caller, |_| Some(stub())).unwrap();
    new.rip = 0x5000_0000_000a;
    new.rsp = 0x5000_0000_8000;
    new.rflags = 0x346;
    new.rbx = 102;
    caller.set(STUB_RSP, new);
    // The interrupted pass: the restart decision is still to be applied.
    let mut live = frame();
    live.rax = 0;
    assert_eq!(settle(&live, Some(DISPATCHER), true, &caller), None);
    // The restart rewound the stub frame to its `syscall`: still nothing applies.
    live.rip -= 2;
    assert_eq!(settle(&live, Some(DISPATCHER), false, &caller), None);
    assert_eq!(live.rip, DISPATCHER + X64_WINE_DISPATCHER_RETURN - 2, "the stub re-enters its own syscall");
    // The re-entered service completes with STATUS_SUCCESS.
    live.rip += 2;
    let out = settle(&live, Some(DISPATCHER), false, &caller).unwrap();
    assert_eq!(out.rip, 0x5000_0000_000a);
    assert_eq!((out.rsp, out.rflags, out.rbx, out.rax), (0x5000_0000_8000, 0x346, 102, 0));
    assert_eq!((out.cs, out.ss), (0x33, 0x2b));
    // Applied once.
    assert_eq!(settle(&live, Some(DISPATCHER), false, &caller), None);
}

/// A nested service returning through its own (lower) stub frame does not
/// take the context held for the outer one.
#[test]
fn a_nested_service_does_not_take_the_outer_context() {
    let caller = Caller::new();
    caller.set(STUB_RSP, frame());
    let mut nested = frame();
    nested.rsp = STUB_RSP - 0x800;
    assert_eq!(settle(&nested, Some(DISPATCHER), false, &caller), None);
    assert!(settle(&frame(), Some(DISPATCHER), false, &caller).is_some());
}
