//! Reported NT process-parent identity from scheduler-owned state.

/// Parent process id: an NT creation parent when present, else the native
/// creating task. # C: O(1)
pub(crate) const fn reported_parent(nt_parent: u32, native_parent: u32) -> u32 {
    if nt_parent != 0 { nt_parent } else { native_parent }
}

#[cfg(test)]
#[path = "tests/nt_process_parent.rs"]
mod tests;
