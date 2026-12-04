//! No Unix-side service forwarders: the Windows layer is x86-64 only.

/// # C: O(1)
pub fn set_peb(_peb: u64) {}
