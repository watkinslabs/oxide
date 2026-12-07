// A Windows thread whose GS base no longer names its TEB.
//
// A 64-bit Windows thread reaches its TEB through the GS base. Loading a
// selector into GS (a copy-protection trick, or the exception test's
// `mov %eax,%gs`) can leave the base zero on CPUs that clear it with the
// selector, after which every `gs:`-relative access faults. The reference
// runtime repairs the base and retries such a fault instead of raising it;
// the decision is the same here, one layer down. Pure, hosted tested.

use super::{EXECUTE_FAULT, protection::INSN_BYTES};

/// `#PF` error-code bits that become the access parameter (`x86_64::page_fault`).
const ACCESS_SHIFT: u32 = 1;
const ACCESS_MASK: u64 = 0x09;
/// The CPU's instruction-length limit counted in prefixes.
const MAX_PREFIXES: usize = 15;

/// Whether an unresolved user `#PF` is retried after restoring GS to `teb`:
/// a 64-bit thread, not an instruction fetch, a live base other than the
/// TEB, and a `gs:`-prefixed instruction at the PC. # C: O(INSN_BYTES)
pub fn repairs(err: u64, cs64: bool, base: u64, teb: u64, insn: &[u8]) -> bool {
    teb != 0 && cs64 && (err >> ACCESS_SHIFT) & ACCESS_MASK != EXECUTE_FAULT
        && base != teb && gs_prefixed(&insn[..insn.len().min(INSN_BYTES)])
}

/// Whether the instruction carries a GS segment override among its prefixes.
/// # C: O(INSN_BYTES)
pub fn gs_prefixed(insn: &[u8]) -> bool {
    let mut prefixes = 0;
    for &byte in insn {
        match byte {
            0x65 => return true,
            0x2e | 0x36 | 0x3e | 0x26 | 0x40..=0x4f | 0x64 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3 => {
                prefixes += 1;
                if prefixes >= MAX_PREFIXES { return false; }
            }
            _ => return false,
        }
    }
    false
}

#[cfg(test)]
#[path = "gs_base/tests.rs"]
mod tests;
