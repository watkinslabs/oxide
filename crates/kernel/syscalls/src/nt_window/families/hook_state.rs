//! Canonical hook registry and in-progress notification walks under one owner lock.
use alloc::vec::Vec;
use ipc::win32_hook::{ChainLease, Hook, HookRegistry, HookThread, WH_WINEVENT};
use super::hook_event::Notification;

/// `running` is each thread's stack of hooks whose procedures are on its
/// stack now, innermost last: CallNextHookEx continues from the innermost.
pub(super) struct State { pub registry: HookRegistry, next: u64, events: Vec<Pending>, running: Vec<(u64, u32)> }
struct Pending { token: u64, caller: HookThread, event: Notification, after: Option<u32>, lease: ChainLease }
pub(super) enum Step { Call(Hook, Notification), Done }

impl State {
    /// # C: O(1)
    pub const fn new() -> Self { Self { registry: HookRegistry::new(), next: 1, events: Vec::new(), running: Vec::new() } }

    /// Retain the canonical chain before any client callback. # C: O(N_threads + allocation)
    pub fn begin(&mut self, caller: HookThread, event: Notification) -> Option<u64> {
        let next = self.next.checked_add(1)?;
        self.events.try_reserve(1).ok()?;
        let lease = self.registry.hold_chain(WH_WINEVENT, caller).ok()?;
        let token = self.next; self.next = next;
        self.events.push(Pending { token, caller, event, after: None, lease });
        Some(token)
    }

    /// Continue past the saved cursor, including a removed hook. # C: O(N_notifications + N_threads + N_hooks)
    pub fn step(&mut self, token: u64, thread: u64) -> Option<Step> {
        let index = self.events.iter().position(|pending| pending.token == token && pending.caller.thread == thread)?;
        let pending = &mut self.events[index];
        if let Some(next) = self.registry.next_hook(WH_WINEVENT, pending.after, pending.caller, pending.event.event) {
            let hook = self.registry.get(next.handle)?.clone();
            pending.after = Some(next.handle);
            return Some(Step::Call(hook, pending.event));
        }
        let pending = self.events.remove(index);
        self.registry.release_chain(pending.lease);
        Some(Step::Done)
    }

    /// Hook `handle`'s procedure starts on `thread`. `false` when it cannot
    /// be recorded. # C: O(1) amortised
    pub fn enter(&mut self, thread: u64, handle: u32) -> bool {
        if self.running.try_reserve(1).is_err() { return false; }
        self.running.push((thread, handle)); true
    }

    /// The innermost hook procedure running on `thread` returned. # C: O(N_running)
    pub fn leave(&mut self, thread: u64) {
        if let Some(index) = self.running.iter().rposition(|(owner, _)| *owner == thread) { self.running.remove(index); }
    }

    /// The hook whose procedure `thread` is running, innermost. # C: O(N_running)
    pub fn running(&self, thread: u64) -> Option<u32> {
        self.running.iter().rev().find(|(owner, _)| *owner == thread).map(|(_, handle)| *handle)
    }

    /// Release walks before removing the exiting thread's hook tables. # C: O(N_notifications * N_hooks)
    pub fn forget_thread(&mut self, thread: u64) {
        while let Some(index) = self.events.iter().position(|pending| pending.caller.thread == thread) {
            let pending = self.events.remove(index);
            self.registry.release_chain(pending.lease);
        }
        self.running.retain(|(owner, _)| *owner != thread);
        self.registry.cleanup_thread(thread);
    }
}
