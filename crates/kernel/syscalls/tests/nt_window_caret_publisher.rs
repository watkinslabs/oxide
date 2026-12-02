//! Production caret state, live publication and wire snapshots; scheduler and transport are instrumented.
#![allow(dead_code)]
extern crate alloc;
extern crate self as sched;
#[path="../src/nt_wine_window/caret_raw.rs"]mod caret_raw;
#[path="../src/nt_window/tests/caret_publisher/environment.rs"]mod environment;
mod nt_window {
    include!("../src/nt_window/tests/caret_publisher/window.rs");
    /// Hosted seam for the canonical caret-blink-interval setting `live.rs`
    /// reads via `super::super::settings`; no case here asserts on the
    /// interval value, so a fixed Win32-default seam is sufficient.
    pub(crate) mod settings {
        pub(crate) fn get_caret_blink_time()->u64 { panic!("blink-setting query belongs to its owner fixture") }
        pub(crate) fn set_caret_blink_time(_:u32)->bool { panic!("blink-setting update belongs to its owner fixture") }
        pub(crate) fn snapshot_caret_blink_time() -> u32 { ipc::win32_window::DEFAULT_CARET_BLINK_MS }
    }
}
pub use environment::{live,thread_group};
mod nt_compositor {pub mod caret {pub(crate) use crate::environment::publish_current;}}
/// Hosted seam for the process GDI owner: the canonical `caret_image` copy
/// runs against the fixture's `GdiManager`, as the kernel adapter does under its lock.
mod nt_gdi {
    pub(crate) fn caret_image_for_current(handle:u32,max_pixels:usize)->Option<(i32,i32,Vec<u32>)>{
        crate::environment::ENV.with(|e|e.borrow().gdi.caret_image(handle,max_pixels).ok())
    }
}
