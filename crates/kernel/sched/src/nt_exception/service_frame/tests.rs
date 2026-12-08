use super::*;
use crate::nt_exception::thread_context::{x64_apply_context, x64_get_context, CONTEXT_AMD64, CONTEXT_CONTROL, CONTEXT_INTEGER};
use crate::nt_exception::CONTEXT_BYTES;
use pe::nt_context::{CTX_FLAGS, CTX_RIP};

/// Just past the `syscall` in a runtime's service thunk.
const AFTER_SYSCALL: u64 = 0x1_7000_1234;
const RSP: u64 = 0x7fff_0000_8a00;
const ORDINAL: u64 = 0x5;

/// The frame of a thread whose wait was interrupted, before the rewind.
fn frame() -> X64Registers {
    X64Registers { rax: ORDINAL, rcx: AFTER_SYSCALL, rdx: 0x204, rbx: 0x203, rsp: RSP, rbp: 0x205, rsi: 0x206,
        rdi: 0x207, r8: 0x208, r9: 0x209, r10: 0x2d4, r11: 0x246, r12: 0x212, r13: 0x213, r14: 0x214, r15: 0x215,
        rip: AFTER_SYSCALL, rflags: 0x246, cs: 0x33, ss: 0x2b }
}

fn rewound() -> X64Registers { X64Registers { rip: AFTER_SYSCALL - SYSCALL_BYTES, ..frame() } }

fn asking(flags: u32) -> [u8; CONTEXT_BYTES] {
    let mut out = [0u8; CONTEXT_BYTES];
    out[CTX_FLAGS..CTX_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
    out
}

fn read(record: &[u8; CONTEXT_BYTES], offset: usize) -> u64 { u64::from_le_bytes(record[offset..offset + 8].try_into().unwrap()) }

/// The debugger's register set of debugger.c:2058-2069 (Rax..R15 = 101..114).
fn integer_set() -> [u8; CONTEXT_BYTES] {
    let mut record = asking(CONTEXT_AMD64 | CONTEXT_INTEGER);
    for (offset, value) in [(0x78, 101u64), (0x80, 103), (0x88, 104), (0x90, 102), (0xa8, 105), (0xb0, 106), (0xb8, 107),
        (0xc0, 108), (0xc8, 109), (0xd0, 110), (0xd8, 111), (0xe0, 112), (0xe8, 113), (0xf0, 114)] {
        record[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    record
}

/// Get: a thread pulled out of a wait reports its caller resuming just past
/// the `syscall`, before and after the return path rewinds the frame onto
/// it; with nothing interrupted the frame is the context.
#[test]
fn get_reports_the_caller_past_the_syscall_on_both_sides_of_the_rewind() {
    let service = Service::new();
    assert_eq!(service.context_of(&rewound()), rewound(), "nothing recorded: the frame");
    service.interrupt(&frame());
    for live in [frame(), rewound()] {
        let regs = service.context_of(&live);
        assert_eq!(regs.rip, AFTER_SYSCALL);
        let mut out = asking(CONTEXT_AMD64 | CONTEXT_CONTROL);
        x64_get_context(&mut out, &regs, None, None, 0x2b);
        assert_eq!(read(&out, CTX_RIP), AFTER_SYSCALL);
    }
    let other = X64Registers { rsp: RSP - 0x100, ..rewound() };
    assert_eq!(service.context_of(&other), other, "another frame is not the interrupted service");
}

/// Set: held for the interrupted frame, read back by the next get, the live
/// frame left the service's; a frame outside it is written directly.
#[test]
fn set_inside_an_interrupted_service_is_held_and_read_back() {
    let service = Service::new();
    assert!(!service.set(&frame(), frame()), "nothing interrupted: write the frame");
    service.interrupt(&frame());
    let applied = x64_apply_context(&integer_set(), &service.context_of(&frame())).regs;
    assert!(service.set(&frame(), applied));
    let back = service.context_of(&rewound());
    assert_eq!((back.rax, back.rbx, back.rcx, back.rdx, back.rsi, back.rdi), (101, 102, 103, 104, 105, 106));
    assert_eq!((back.r8, back.r11, back.r12, back.r15), (107, 110, 111, 114));
    assert_eq!(back.rip, AFTER_SYSCALL, "control was not set");
    // A later interruption of the same call keeps what was set.
    service.interrupt(&frame());
    assert_eq!(service.context_of(&frame()).rbx, 102);
}

/// Restart: the frame is rewound and re-enters the service with its own
/// arguments (the held context never reaches it), the record survives the
/// rewind, and the completed service returns to exactly the set Rip — never
/// two bytes before it — with its status in Rax.
#[test]
fn a_restart_re_enters_the_service_and_completes_to_the_set_context() {
    let service = Service::new();
    service.interrupt(&frame());
    let mut new = service.context_of(&frame());
    (new.rip, new.rflags, new.rbx) = (0x5000_000a, 0x346, 102);
    assert!(service.set(&frame(), new));
    assert_eq!(service.settle(&frame(), true), None, "this pass still owes the restart");
    assert_eq!(service.settle(&rewound(), false), None, "rewound: re-enter with the service's own registers");
    assert!(service.armed());
    let completed = X64Registers { rax: 0, ..frame() };
    let out = service.settle(&completed, false).expect("the completed service returns to the set context");
    assert_eq!(out.rip, 0x5000_000a);
    assert_eq!((out.rax, out.rbx, out.rflags, out.cs, out.ss), (0, 102, 0x346, 0x33, 0x2b));
    assert!(!service.armed(), "applied once");
    assert_eq!(service.settle(&completed, false), None);
}

/// A service that completes with nothing set ends its record and leaves
/// the frame alone.
#[test]
fn a_completion_with_nothing_set_ends_the_record() {
    let service = Service::new();
    service.interrupt(&frame());
    assert_eq!(service.settle(&frame(), false), None);
    assert!(!service.armed());
    assert!(!service.set(&frame(), frame()));
}
