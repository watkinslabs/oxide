#[path="../../src/nt_window/families/tree_api.rs"]
mod actual;
pub(crate) use actual::{ancestor_for_current, child_from_point_for_current, find_window_for_current,
    hwnd_list_for_current, iconic_children_for_current, internal_window_text_for_current,
    owned_popups_for_current, property_list_for_current, set_parent_for_current,
    window_from_dc_for_current, window_from_point_for_current};
