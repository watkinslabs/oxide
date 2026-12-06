// Module manifest: bounded sent work/replies (`work.rs`, `reply.rs`); synchronous
// delivery, owner-thread servicing and cancellation (`live.rs`); the client
// send flavours' decisions (`policy.rs`) and their message-call entry (`entry.rs`).
#[path="send/work.rs"] mod work;
#[path="send/live.rs"] mod live;
#[path="send/policy.rs"] pub(crate) mod policy;
#[cfg(target_os = "oxide-kernel")]
#[path="send/entry.rs"] mod entry;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use entry::{broadcast_list_current, message_call};
pub(crate) use work::{Queue,Reply,RECORD_BYTES};
#[cfg(test)]
pub(crate) use live::{context_current,wait_reply};
pub(crate) use live::{post_event,notify_any,notify_current,notify_record_current,send_for_current,send_current,send_record_current,send_message_current,send_timeout_current,Failed,has_current,pump_current,cancel_thread,cancel_window};
