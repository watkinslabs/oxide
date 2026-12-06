//! Live message-queue ordinals: quit, thread posts, replies and waits.
//! Module manifest: live routes ordinals; wait_live owns object/queue waiting;
//! ready applies the same message-class predicate before and during parking;
//! modal_live is the one nested retrieval kernel-side modal loops use; modal
//! holds its ungated message-filter step.
//! Ordinal numbers and result encoding live with the win32u decoder.

#[cfg(target_os = "oxide-kernel")]
#[path = "message_queue/live.rs"]
mod live;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use live::{post_message_current, route, PostError};
#[cfg(target_os = "oxide-kernel")]
#[path = "message_queue/wait_live.rs"]
mod wait_live;
#[path = "message_queue/modal.rs"]
pub(crate) mod modal;
#[cfg(target_os = "oxide-kernel")]
#[path = "message_queue/modal_live.rs"]
pub(crate) mod modal_live;
#[cfg(target_os = "oxide-kernel")]
#[path = "message_queue/ready.rs"]
mod ready;
