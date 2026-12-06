//! NT client ids: the one process/thread id owner (`31f§4`).
//!
//! Module manifest:
//! - `table`: pure id allocator (granule, first id, FIFO reuse threshold).
//! - `owner`: global table, `ClientId` slots on `Task`/`ThreadGroup`,
//!   reservation, lazy assignment, typed lookup, final-release free.

mod owner;
mod table;

pub use owner::{allocated, assign_thread, lookup_process, lookup_thread, live_ids, process_id, process_id_of_tgid, reserve,
    tgid_of, thread_id, thread_id_of_tid, tid_of, ClientId, Reservation};
pub use table::{CidTable, CID_GRANULE, FIRST_INDEX, REUSE_THRESHOLD};

#[cfg(test)]
#[path = "nt_cid/tests/table.rs"]
mod table_tests;
#[cfg(test)]
#[path = "nt_cid/tests/owner.rs"]
mod owner_tests;
