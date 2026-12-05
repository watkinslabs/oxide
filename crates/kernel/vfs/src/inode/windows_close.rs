//! Inode-owned NT open count and the deletions deferred to the inode's
//! last NT close.
//!
//! A delete disposition on one NT open removes the name only once no NT
//! open of the inode remains, so another open (another process) keeps the
//! file named until it closes too. A POSIX-semantics delete removes the
//! name at its own open's close and is not deferred here.

extern crate alloc;

use alloc::{boxed::Box, vec::Vec};
use sync::{Inode as InodeLockClass, Spinlock};

/// A deferred removal, run once at the inode's last NT close.
pub type DeferredUnlink = Box<dyn FnOnce() + Send>;

struct State { opens: usize, deferred: Vec<DeferredUnlink> }

/// Open count and deferred removals of one inode's NT opens.
pub struct WindowsCloseContext { state: Spinlock<State, InodeLockClass> }

impl Default for WindowsCloseContext { fn default() -> Self { Self::new() } }

impl WindowsCloseContext {
    pub const fn new() -> Self { Self { state: Spinlock::new(State { opens: 0, deferred: Vec::new() }) } }

    /// One NT open of the inode began. # C: O(1)
    pub fn open(&self) { self.state.lock().opens += 1; }

    /// NT opens of the inode alive now. # C: O(1)
    pub fn opens(&self) -> usize { self.state.lock().opens }

    /// One NT open ended; the last runs every deferred removal. # C: O(N_deferred)
    pub fn close(&self) {
        let run = {
            let mut state = self.state.lock();
            state.opens = state.opens.saturating_sub(1);
            if state.opens != 0 { return; }
            core::mem::take(&mut state.deferred)
        };
        for unlink in run { unlink(); }
    }

    /// Run `unlink` at the inode's last NT close, or now when no NT open
    /// remains. # C: O(1)
    pub fn defer(&self, unlink: DeferredUnlink) {
        {
            let mut state = self.state.lock();
            if state.opens != 0 { state.deferred.push(unlink); return; }
        }
        unlink();
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use super::*;

    /// A removal deferred by one open waits for every open of the inode.
    #[test]
    fn a_deferred_removal_waits_for_the_last_open() {
        let context = WindowsCloseContext::new();
        let ran = Arc::new(AtomicUsize::new(0));
        context.open();
        context.open();
        let seen = Arc::clone(&ran);
        context.defer(Box::new(move || { seen.fetch_add(1, Ordering::SeqCst); }));
        context.close();
        assert_eq!(ran.load(Ordering::SeqCst), 0, "another open keeps the name");
        context.close();
        assert_eq!(ran.load(Ordering::SeqCst), 1);
        let seen = Arc::clone(&ran);
        context.defer(Box::new(move || { seen.fetch_add(1, Ordering::SeqCst); }));
        assert_eq!(ran.load(Ordering::SeqCst), 2, "with no open left the removal runs at once");
    }
}
