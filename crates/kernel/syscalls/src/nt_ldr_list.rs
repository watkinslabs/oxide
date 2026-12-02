// Walk of a process's module load-order list. The list lives in user memory
// the process may rewrite, so the walk ends at the list head, at an unreadable
// link, or at a cycle that does not pass through the head; it ends at no fixed
// entry count. A process holds as many modules as it loaded: a count bound
// makes every module past it unknown to the kernel.

/// The first entry after `head` for which `found` holds. `link(entry)` reads
/// the entry's forward link; `None` from it ends the walk. Brent's cycle check
/// keeps the walk finite on a corrupt list while reading each link once.
/// # C: O(entries) link reads
pub fn find_entry(head: u64, mut link: impl FnMut(u64) -> Option<u64>, mut found: impl FnMut(u64) -> bool) -> Option<u64> {
    let mut entry = link(head)?;
    let (mut mark, mut power, mut steps) = (head, 1u64, 0u64);
    loop {
        if entry == 0 || entry == head { return None; }
        if found(entry) { return Some(entry); }
        entry = link(entry)?;
        if entry == mark { return None; }
        steps += 1;
        if steps == power { mark = entry; power = power.saturating_mul(2); steps = 0; }
    }
}

#[cfg(test)]
#[path = "tests/nt_ldr_list.rs"]
mod tests;
