//! One scoped owner for journal-handle nesting in every transaction mode.
use core::marker::PhantomData;
use crate::mount::{JournalHandle, Mount};

pub(in crate::mount) struct JournalHandleScope<'a> {
    mount: &'a Mount,
    context: u64,
    _same_context: PhantomData<*mut ()>,
}

impl Mount {
    /// Retain the current context's canonical handle, independent of batching.
    /// # C: O(log active contexts)
    pub(in crate::mount) fn journal_handle_start(&self) -> JournalHandleScope<'_> {
        let context = crate::mount::core::ctx_id();
        let mut state = self.state.lock();
        pmm::kassert!(state.running_buffers.is_some(), "journal handle requires a running transaction");
        if !state.handles.contains_key(&context) { state.active_handles += 1; }
        state.handles.entry(context).or_insert_with(|| JournalHandle { depth: 0 }).depth += 1;
        JournalHandleScope { mount: self, context, _same_context: PhantomData }
    }
}

impl Drop for JournalHandleScope<'_> {
    fn drop(&mut self) {
        pmm::kassert!(crate::mount::core::ctx_id() == self.context, "journal handle changed execution context");
        let stopped = {
            let mut state = self.mount.state.lock();
            pmm::kassert!(state.handles.contains_key(&self.context), "journal handle scope lost its owner");
            let handle = state.handles.get_mut(&self.context).unwrap();
            pmm::kassert!(handle.depth != 0, "journal handle depth underflow");
            handle.depth -= 1;
            if handle.depth == 0 {
                state.handles.remove(&self.context);
                pmm::kassert!(state.active_handles != 0, "journal active handle count underflow");
                state.active_handles -= 1;
                true
            } else { false }
        };
        if stopped { self.mount.batch_wait.wake_all(); }
    }
}
