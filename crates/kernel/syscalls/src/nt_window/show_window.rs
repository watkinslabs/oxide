// Module manifest: the one ShowWindow owner (`31fd`).
// `show_window/minmax.rs` — MINMAXINFO default, monitor adaptation, tracking
// clamp, the minimized slot; `show_window/policy.rs` — ShowWindow and the
// minimize/maximize/restore transition against `ShowHost`;
// `show_window/kernel.rs` — the live host and every show, MINMAXINFO and
// default WM_WINDOWPOSCHANGING entry point.
#[path = "show_window/minmax.rs"]
pub(crate) mod minmax;
#[path = "show_window/policy.rs"]
pub(crate) mod policy;
#[cfg(target_os = "oxide-kernel")]
#[path = "show_window/kernel.rs"]
mod kernel;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use kernel::{show_for_current, create_min_max_for_current, show_async_for_current, set_style_bits_for_current, min_max_info_for_current,
    window_pos_changing_for_current, show_owned_popups_for_current, owned_popup_default_for_current,
    refreshed_placement, load_startup_info_for_current, store_placement_for_current, set_restore_max_for_current};
#[cfg(test)]
#[path = "show_window/tests/minmax.rs"]
mod minmax_tests;
#[cfg(test)]
#[path = "show_window/tests/show.rs"]
mod show_tests;
#[cfg(test)]
#[path = "show_window/tests/commit.rs"]
pub(crate) mod commit;
