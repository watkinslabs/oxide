// Module manifest: record layout, the synchronous transaction (`live.rs`),
// another thread's window reached through the send owner (`route.rs`),
// display geometry queued for the window's thread (`compositor.rs`) and
// diagnostics (`trace.rs`, drop-down keyboard/show path `dropdown_trace.rs`).
use crate::nt_wine_window::position::{Order,Request};
#[path="position/layout.rs"] mod layout;
#[path="position/live.rs"] mod live;
#[path="position/trace.rs"] mod trace;
#[path="position/dropdown_trace.rs"] pub(crate) mod dropdown_trace;
#[path="position/route.rs"] mod route;
pub(crate) use route::route_for_current;
pub(crate) use live::{InFlight,position_context_for_current,position_apply_for_current,apply_display_for_current};

#[path="position/compositor.rs"] mod compositor;
pub(crate) use compositor::queue_compositor;
