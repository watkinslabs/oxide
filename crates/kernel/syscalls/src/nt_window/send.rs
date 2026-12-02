// Module manifest: bounded sent work/replies (`work.rs`, `reply.rs`); synchronous
// delivery, owner-thread servicing and cancellation (`live.rs`).
#[path="send/work.rs"] mod work;
#[path="send/live.rs"] mod live;
pub(crate) use work::{Queue,Reply,RECORD_BYTES};
#[cfg(test)]
pub(crate) use live::{context_current,has_current,wait_reply};
pub(crate) use live::{post_event,notify_any,notify_current,notify_record_current,send_for_current,send_current,send_record_current,pump_current,cancel_thread,cancel_window};
