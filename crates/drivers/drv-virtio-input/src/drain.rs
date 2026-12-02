// Module manifest: `key_event` owns the shared keyboard pipeline; `irq`
// owns the eventq/statusq interrupt callbacks; `queue` owns queue-context
// install/remove; `ring` owns eventq retire/repost; `status` owns q1
// submission/reuse.

#![cfg(any(target_os = "oxide-kernel", test))]

mod irq;
mod key_event;
mod queue;
mod ring;
mod status;

pub use key_event::{handle_key_event, handle_key_event_value, DRAINED_KEYS};
pub use irq::{recv_events, recv_status};
pub use queue::{install_eventq, shutdown_eventq, uninstall_eventq};
pub use ring::DRAINED_EVENTS;
pub use status::{send_output_batch, StatusError};

#[cfg(test)]
use queue::{owned_frames, take_eventq, QueueCtx, CTXS};

#[cfg(test)]
mod tests;
