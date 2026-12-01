// Module manifest: record layout, the synchronous transaction (`live.rs`),
// queued owner-thread work (`remote.rs`, `work.rs`, `compositor.rs`), the
// scroll-bar frame seam's outcome (`continuation.rs`) and diagnostics.
use crate::nt_wine_window::position::{Order,Request};
#[path="position/layout.rs"] mod layout;
#[path="position/live.rs"] mod live;
#[path="position/trace.rs"] mod trace;
#[path="position/remote.rs"] mod remote;
#[path="position/work.rs"] mod work;
#[path="position/continuation.rs"] mod continuation;
pub(crate) use continuation::{Continuation,Outcome};
pub(crate) use work::RemotePosition;
pub(crate) use remote::{queue_position_for_current,pump_position_current,pump_for_reply,has_remote_for_current,cancel_position_thread,cancel_position_window};
pub(crate) use live::{InFlight,position_context_for_current,position_apply_for_current,position_apply_resumable_for_current};

#[path="position/compositor.rs"] mod compositor;
pub(crate) use compositor::queue_compositor;
