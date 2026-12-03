//! Admission FIFO of one queue: commands wait here, in order, until the
//! worker gives each a slot. Fence ids are issued at admission.

use alloc::collections::VecDeque;

use super::cmd::RuntimeCmd;
use super::{damage, present};

/// Ordinary commands admitted but not yet submitted, per queue.
pub(super) const COMMAND_CAPACITY: usize = 64;

/// One admitted entry.
pub(super) enum Pending {
    Cmd(RuntimeCmd),
    /// Guest pages a released object owned: returned once every command
    /// admitted before them was answered. Never refused, never sent.
    Release(drm::dumb::GuestPages),
}

pub(super) struct CommandRing {
    pending: VecDeque<Pending>,
    /// `Pending::Cmd` entries, the ones capacity bounds.
    admitted: usize,
    pub(super) running: bool,
    pub(super) bound: Option<present::Binding>,
    /// Last fence id issued (`fence_drv.current_fence_id`).
    fence_seq: u64,
}

impl CommandRing {
    pub(super) const fn new() -> Self {
        Self { pending: VecDeque::new(), admitted: 0, running: false, bound: None, fence_seq: 0 }
    }

    pub(super) fn can_push(&self, count: usize) -> bool {
        count != 0 && count <= COMMAND_CAPACITY.saturating_sub(self.admitted)
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize { self.admitted }

    pub(super) fn is_empty(&self) -> bool { self.pending.is_empty() }

    fn issue_fences(&mut self, cmds: &[RuntimeCmd]) {
        for f in cmds.iter().filter_map(RuntimeCmd::fence) {
            self.fence_seq += 1;
            f.0.fence.emit(self.fence_seq);
        }
    }

    pub(super) fn push(&mut self, cmds: &[RuntimeCmd]) {
        for cmd in cmds { self.pending.push_back(Pending::Cmd(cmd.clone())); }
        self.admitted += cmds.len();
    }

    /// Admit an entire command sequence or leave the FIFO untouched. Fences
    /// take their ids here, in queue order, so ids on one timeline grow in
    /// the order the device answers them.
    pub(super) fn push_if_space(&mut self, cmds: &[RuntimeCmd]) -> bool {
        if !self.can_push(cmds.len()) { return false; }
        self.issue_fences(cmds);
        self.push(cmds);
        true
    }

    /// Admit a release: the commands retiring the host object, then its
    /// pages. Outside capacity, the way the reference's object free never
    /// fails for want of queue room. # C: O(cmds)
    pub(super) fn push_release(&mut self, cmds: &[RuntimeCmd], pages: Option<drm::dumb::GuestPages>) {
        self.issue_fences(cmds);
        self.push(cmds);
        if let Some(pages) = pages { self.pending.push_back(Pending::Release(pages)); }
        if self.bound.is_some_and(|b| cmds.iter().any(|c| matches!(c, RuntimeCmd::Unref { res_id } if *res_id == b.res_id))) {
            self.bound = None;
        }
    }

    pub(super) fn pop(&mut self) -> Option<Pending> {
        let entry = self.pending.pop_front()?;
        if matches!(entry, Pending::Cmd(_)) { self.admitted -= 1; }
        Some(entry)
    }

    /// Withdraw the `n` ordinary commands just admitted at the tail (their
    /// worker could not be started); each fails its waiter.
    pub(super) fn withdraw(&mut self, n: usize) {
        for _ in 0..n {
            match self.pending.pop_back() {
                Some(Pending::Cmd(cmd)) => { self.admitted -= 1; cmd.abort(); }
                Some(other) => { self.pending.push_back(other); return; }
                None => return,
            }
        }
    }

    /// Return an entry the worker could not submit yet to the FIFO head.
    pub(super) fn unpop(&mut self, entry: Pending) {
        if matches!(entry, Pending::Cmd(_)) { self.admitted += 1; }
        self.pending.push_front(entry);
    }

    /// Drop every admitted entry: commands fail their waiters; the pages of
    /// releases go to `orphan`, as the device may still reach them.
    pub(super) fn clear(&mut self, mut orphan: impl FnMut(drm::dumb::GuestPages)) {
        while let Some(entry) = self.pop() {
            match entry { Pending::Cmd(cmd) => cmd.abort(), Pending::Release(pages) => orphan(pages) }
        }
    }

    pub(super) fn present_plan(&self, res_id: u32, w: u32, h: u32,
        rect: present::Rect, upload: bool) -> ([RuntimeCmd; present::MAX_STEPS], usize, Option<present::Binding>) {
        let next = present::Binding { res_id, w, h };
        let (steps, n) = present::plan(self.bound, next, rect, damage::BYTES_PER_PIXEL as u32, upload);
        let mut cmds = core::array::from_fn(|_| RuntimeCmd::Unref { res_id: 0 });
        for (out, step) in cmds.iter_mut().zip(steps.iter()).take(n) {
            *out = match *step {
                present::Step::Transfer { rect, offset } =>
                    RuntimeCmd::Transfer { res_id, x: rect.x, y: rect.y, w: rect.w, h: rect.h, off: offset },
                present::Step::SetScanout => RuntimeCmd::SetScanout { res_id, w, h },
                present::Step::Flush { rect } =>
                    RuntimeCmd::Flush { res_id, x: rect.x, y: rect.y, w: rect.w, h: rect.h },
            };
        }
        let bound = steps.iter().take(n).any(|step| matches!(step, present::Step::SetScanout))
            .then_some(next);
        (cmds, n, bound)
    }
}
