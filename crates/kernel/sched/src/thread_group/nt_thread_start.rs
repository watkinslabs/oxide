//! Per-process record of the runtime entries every NT thread starts through.
//! Written once when the process image is committed; read by every thread
//! creation path.

impl super::ThreadGroup {
    /// The runtime's initialization thunk and thread-start routine, when the
    /// process was handed to a runtime module. # C: O(1)
    pub fn nt_thread_start(&self) -> Option<pe::nt_context::RuntimeThreadStart> { *self.nt_thread_start.lock() }
    /// Record (or clear, for an image without a runtime module) the entries
    /// at process commit. # C: O(1)
    pub fn set_nt_thread_start(&self, start: Option<pe::nt_context::RuntimeThreadStart>) { *self.nt_thread_start.lock() = start; }
}
