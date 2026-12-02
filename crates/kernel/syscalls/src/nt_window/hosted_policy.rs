// Module manifest: nt_window's target-independent policy children, mirrored so `cargo test`
// compiles them and their contracts are runnable; kernel builds reach the same files through
// nt_window.rs. Only ungated decision modules belong here — live glue stays gated (docs/53).
#![allow(unused_imports)] // Kernel-only consumers of the mirrored manifests re-exports are gated out here.
#[path = "create_lifecycle.rs"]
pub(crate) mod create_lifecycle;
#[path = "desktop/geometry.rs"]
pub(crate) mod desktop_geometry;
#[path = "erase_background.rs"]
pub(crate) mod erase_background;
#[path = "paint_prepare.rs"]
pub(crate) mod paint_prepare;
/// `paint_callbacks::work` names erase preparation through this parent.
pub(crate) use crate::nt_redraw_contract as redraw;
#[path = "paint_callbacks.rs"]
pub(crate) mod paint_callbacks;
/// The display queues its geometry through the send owner's queue.
pub(crate) use crate::nt_window_send_contract as send;
#[path = "position/hosted_policy.rs"]
pub(crate) mod position;
#[path = "show_window.rs"]
pub(crate) mod show_window;
#[path = "enable_window.rs"]
pub(crate) mod enable_window;
#[path = "internal_message.rs"]
pub(crate) mod internal_message;
#[path = "style_long.rs"]
pub(crate) mod style_long;
#[path = "activation.rs"]
pub(crate) mod activation;
/// Activation offers its CBT codes through the window-procedure owner.
pub(crate) use crate::nt_window_winproc_contract as winproc;
