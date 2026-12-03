//! Object services a launcher may call before its image handoff
//! (`31ab§3`). The prefix bootstrap runs in the starting process before any
//! PE code: it creates the boot event by name with `OBJ_OPENIF`, waits on
//! it, and closes it. The launcher is still Linux personality there, so
//! exactly these services are admitted for it; every other object service
//! stays NT-only. Ungated: the dispatch gate is kernel-only.

use syscall::nt::NtObjectCall;

/// Whether `call` runs for a caller of the given personality. A pre-image
/// caller gets a named event create, a non-alertable single wait and a
/// close; an unnamed create, an alertable wait (no APC owner before the
/// handoff) and every other service are refused. # C: O(1)
pub(crate) const fn admitted(nt_personality: bool, call: &NtObjectCall, named: bool) -> bool {
    if nt_personality { return true; }
    match call {
        NtObjectCall::CreateEvent { .. } => named,
        NtObjectCall::WaitEvent { alertable, .. } => *alertable == 0,
        NtObjectCall::Close { .. } => true,
        _ => false,
    }
}

#[cfg(test)]
#[path = "tests/nt_prelaunch.rs"]
mod tests;
