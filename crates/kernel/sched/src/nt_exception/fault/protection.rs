// User `#GP`/`#NP` -> Windows exception, x86-64.
//
// A native NT kernel gives the debug-service, assertion and fast-fail
// software interrupts (`int 0x2d`, `int 0x2c`, `int 0x29`) user-callable
// gates of their own. This kernel's IDT is shared with the Linux personality,
// where those vectors are not user-callable, so the instruction arrives as a
// general-protection fault whose error code names the IDT slot it tried to
// use. The decision below recovers what the native gate would have raised,
// and for a zero error code inspects the faulting instruction for the
// privileged-instruction report. Pure decode: no kernel state, hosted tested.

use super::{access_violation, Raised, NO_FAULT_ADDRESS, READ_FAULT, STATUS_BREAKPOINT,
            STATUS_ILLEGAL_INSTRUCTION, STATUS_PRIVILEGED_INSTRUCTION};

pub const STATUS_STACK_BUFFER_OVERRUN: u32 = 0xc000_0409;
pub const STATUS_ASSERTION_FAILURE: u32 = 0xc000_0420;
/// `EXCEPTION_RECORD.ExceptionFlags`: execution cannot resume.
pub const EXCEPTION_NONCONTINUABLE: u32 = 0x01;

/// Error-code table-indicator field (bits 0..2): `0b010` = IDT slot,
/// `0b100` = LDT selector.
const ERR_TABLE_MASK: u64 = 0x7;
const ERR_IDT: u64 = 0x2;
const ERR_LDT: u64 = 0x4;
const ERR_INDEX_SHIFT: u32 = 3;

/// Software-interrupt vectors with a native NT meaning.
pub const VEC_FAST_FAIL: u64 = 0x29;
pub const VEC_ASSERTION: u64 = 0x2c;
pub const VEC_DEBUG_SERVICE: u64 = 0x2d;
/// `int 0x2d` service codes (`Rax`) the native gate completes silently in a
/// 64-bit code segment: print, load symbols, unload symbols, command string.
const SILENT_DEBUG_SERVICES: [u64; 4] = [1, 3, 4, 5];
/// The native debug-service gate resumes this far past the `int 0x2d`
/// opcode: the two-byte instruction plus the one-byte slot that follows it.
pub const DEBUG_SERVICE_SKIP: u64 = 3;
/// Instruction bytes the privileged-instruction decode inspects, and the
/// prefix count at which the CPU refuses the instruction as too long.
pub const INSN_BYTES: usize = 16;
const MAX_PREFIXES: usize = 15;

/// What one user `#GP`/`#NP` becomes for a Windows thread.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Protection {
    /// Continue user execution `advance` bytes past the faulting PC; no
    /// exception is raised.
    Resume { advance: u64 },
    /// Raise `raised`. `advance` moves the interrupted PC before the context
    /// is captured; `first_chance` is false for a fast-fail, which reaches
    /// the debugger as a second chance and then ends the process.
    Raise { raised: Raised, advance: u64, first_chance: bool },
}

/// Registers the decode reads.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Interrupted { pub pc: u64, pub rax: u64, pub rcx: u64, pub cs64: bool }

/// Decode one user general-protection or segment-not-present fault.
///
/// `err` is the CPU error code; `insn` holds the readable prefix of the
/// instruction bytes at `pc` (empty when unreadable). A zero error code
/// first asks whether the instruction is privileged; an IDT error code names
/// the software interrupt that was attempted; anything else is an access
/// violation naming no linear address, or the LDT selector that refused.
/// # C: O(INSN_BYTES)
pub fn decode(err: u64, regs: Interrupted, insn: &[u8]) -> Protection {
    let raise = |raised| Protection::Raise { raised, advance: 0, first_chance: true };
    if err == 0 {
        if let Some(code) = privileged(insn) { return raise(Raised::simple(code, regs.pc)); }
    }
    if err & ERR_TABLE_MASK == ERR_IDT {
        if let Some(outcome) = software_interrupt(err >> ERR_INDEX_SHIFT, regs) { return outcome; }
    }
    let selector = if err & ERR_TABLE_MASK == ERR_LDT { err & !ERR_TABLE_MASK } else { NO_FAULT_ADDRESS };
    raise(access_violation(READ_FAULT, selector, regs.pc))
}

/// The native gate's behaviour for `int vector`; `None` for a vector with no
/// NT meaning. # C: O(1)
fn software_interrupt(vector: u64, regs: Interrupted) -> Option<Protection> {
    let one = |code: u32, flags: u32, address: u64, info: u64| Raised {
        code, flags, address, parameters: [info, 0, 0], count: 1 };
    Some(match vector {
        VEC_FAST_FAIL => Protection::Raise {
            raised: one(STATUS_STACK_BUFFER_OVERRUN, EXCEPTION_NONCONTINUABLE, regs.pc, regs.rcx),
            advance: 0, first_chance: false },
        VEC_ASSERTION => Protection::Raise { raised: Raised::simple(STATUS_ASSERTION_FAILURE, regs.pc),
                                             advance: 0, first_chance: true },
        VEC_DEBUG_SERVICE => {
            if regs.cs64 && SILENT_DEBUG_SERVICES.contains(&regs.rax) {
                return Some(Protection::Resume { advance: DEBUG_SERVICE_SKIP });
            }
            // The breakpoint names the resume PC; the dispatcher's breakpoint
            // rewind then leaves the handler's context just past the `int`.
            let resume = regs.pc.wrapping_add(DEBUG_SERVICE_SKIP);
            Protection::Raise { raised: one(STATUS_BREAKPOINT, 0, resume, regs.rax),
                                advance: DEBUG_SERVICE_SKIP, first_chance: true }
        }
        _ => return None,
    })
}

/// The privileged-instruction status for `insn`, skipping legacy and REX
/// prefixes; `None` when the bytes name no privileged instruction.
/// # C: O(INSN_BYTES)
pub fn privileged(insn: &[u8]) -> Option<u32> {
    let mut prefixes = 0;
    for (index, &byte) in insn.iter().enumerate() {
        match byte {
            // Segment overrides, REX, operand/address size, lock, rep.
            0x2e | 0x36 | 0x3e | 0x26 | 0x40..=0x4f | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3 => {
                prefixes += 1;
                if prefixes >= MAX_PREFIXES { return Some(STATUS_ILLEGAL_INSTRUCTION); }
            }
            0x0f => return match insn.get(index + 1)? {
                // clts, invd, wbinvd, mov to/from control and debug registers.
                0x06 | 0x08 | 0x09 | 0x20..=0x23 => Some(STATUS_PRIVILEGED_INSTRUCTION),
                _ => None,
            },
            // ins/outs, int n, in/out, hlt, cli, sti.
            0x6c..=0x6f | 0xcd | 0xe4..=0xe7 | 0xec..=0xef | 0xf4 | 0xfa | 0xfb =>
                return Some(STATUS_PRIVILEGED_INSTRUCTION),
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
#[path = "protection/tests.rs"]
mod tests;
