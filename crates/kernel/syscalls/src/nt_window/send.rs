// Module manifest: bounded sent work/replies (`work.rs`, `reply.rs`); synchronous
// delivery, owner-thread servicing and cancellation (`live.rs`).
#[path="send/work.rs"] mod work;
#[path="send/live.rs"] mod live;
pub(crate) use work::{Queue,Reply};
#[cfg(test)]
pub(crate) use live::{context_current,has_current};
pub(crate) use live::{post_event,notify_current,send_for_current,send_current,pump_current,wait_reply,cancel_thread,cancel_window};
