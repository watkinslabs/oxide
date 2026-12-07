//! Production WinEvent callback record; the synchronous client call is instrumented.
extern crate alloc;
mod nt_window {
    pub mod client_ids {
        pub(crate) fn client_tid(tid:u64)->u64{tid}
    }
}
#[path = "../src/nt_window/families/hook_event.rs"]
mod hook_event;
#[path = "../src/nt_window/tests/hook_event.rs"]
mod cases;
mod nt_user_callback {
    /// The client callback-table id the record is issued through.
    pub(crate) const NT_USER_CALL_WIN_EVENT_HOOK: u32 = 3;
    pub mod sync {
        use std::cell::RefCell;
        pub enum Entry { Dispatcher { id: u32 } }
        pub struct Reply;
        thread_local! { pub static CALL: RefCell<Option<(u32, Vec<u8>)>> = const { RefCell::new(None) }; }
        /// The synchronous client call: record the id and payload, answer.
        pub fn call(entry: Entry, payload: &[u8]) -> Result<Reply, u64> {
            let Entry::Dispatcher { id } = entry;
            CALL.with(|call| { let mut call = call.borrow_mut(); assert!(call.is_none(), "one client call per event"); *call = Some((id, payload.to_vec())); });
            Ok(Reply)
        }
    }
}
