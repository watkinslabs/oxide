//! The tracked chain of menus resolved against geometry: which menu a screen
//! point falls on, which item's submenu is about to open, and which submenus
//! are open under an item. The driver owns the windows; every decision about
//! them is here, where it can be tested without one.
use alloc::vec::Vec;
use super::bar_hit::bar_hit_test;
use super::popup::{hit_test, PopupHit, PopupLayout, NO_SELECTED_ITEM};
use super::track::MF_MOUSESELECT;
use super::{MenuId, MenuManager, MenuMetrics, MenuRect, MF_BYPOSITION};

/// One menu of the chain that has a window of its own: where that window sits
/// on screen, and the layout its items were measured with.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenMenu { pub menu: u32, pub rect: MenuRect, pub layout: PopupLayout }

/// The top menu drawn as a bar on its owner's window rather than in a popup
/// window: the owner's rectangle, and the cell metrics the bar was measured
/// and drawn with.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BarChain { pub menu: u32, pub bounds: MenuRect, pub metrics: MenuMetrics }

/// Which menu of the tracked chain a screen point falls on, and where in it.
/// The innermost popup wins, as the chain is walked from the open submenu
/// outwards; only once no open popup claims the point does the top menu get
/// its turn, as a bar drawn on the owner's own window. # C: O(N_open * N_items)
pub fn menu_from_point(menus: &MenuManager, open: &[OpenMenu], bar: Option<&BarChain>, point: (i32, i32)) -> (Option<u32>, PopupHit) {
    for entry in open {
        let hit = hit_test(&entry.layout, entry.rect, point);
        if hit != PopupHit::Nowhere { return (Some(entry.menu), hit); }
    }
    let Some(bar) = bar else { return (None, PopupHit::Nowhere); };
    let Some(menu) = MenuId::from_raw(bar.menu) else { return (None, PopupHit::Nowhere); };
    if menus.is_popup(menu).unwrap_or(true) { return (None, PopupHit::Nowhere); }
    let hit = bar_hit_test(menus, menu, bar.bounds, point, &bar.metrics);
    if hit == PopupHit::Nowhere { (None, hit) } else { (Some(bar.menu), hit) }
}

/// The item of one menu whose submenu the loop is about to open. # C: O(N_items)
pub fn submenu_target(menus: &MenuManager, menu: u32) -> Option<(u32, u32)> {
    let id = MenuId::from_raw(menu)?;
    let focused = menus.focused_item(id);
    if focused == NO_SELECTED_ITEM { return None; }
    Some((focused, menus.item(id, focused, MF_BYPOSITION).ok()?.submenu?))
}

/// The submenus open under one menu's focused item, innermost first, with
/// their mouse-select marks and highlights cleared. Every mark is cleared as
/// it is followed and each submenu's highlight only once the whole chain is
/// known, so the walk reaches every nested level and a malformed cycle ends
/// at the first menu it reaches twice. # C: O(N_open * N_items)
pub fn sub_popup_chain(menus: &mut MenuManager, menu: u32) -> Vec<u32> {
    let mut chain = Vec::new();
    let mut current = menu;
    loop {
        let Some(id) = MenuId::from_raw(current) else { break; };
        let focused = menus.focused_item(id);
        if focused == NO_SELECTED_ITEM { break; }
        let Ok(item) = menus.item(id, focused, MF_BYPOSITION) else { break; };
        if item.state & MF_MOUSESELECT == 0 { break; }
        let Some(submenu) = item.submenu else { break; };
        if let Ok(item) = menus.item_mut_by_position(id, focused as usize) { item.state &= !MF_MOUSESELECT; }
        chain.push(submenu);
        current = submenu;
    }
    for submenu in &chain { if let Some(id) = MenuId::from_raw(*submenu) { let _ = menus.set_focused_item(id, NO_SELECTED_ITEM); } }
    chain.reverse();
    chain
}

/// Mark one item as the one whose submenu is open under the pointer, which is
/// what the chain walk reads back. # C: O(N_items)
pub fn mark_mouse_select(menus: &mut MenuManager, menu: u32, position: u32) {
    let Some(id) = MenuId::from_raw(menu) else { return; };
    if let Ok(item) = menus.item_mut_by_position(id, position as usize) { item.state |= MF_MOUSESELECT; }
}

/// The menu a submenu is opening from: a popup shown in a window of its own,
/// or the bar drawn on its owner's window, which has none.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ParentMenu {
    /// The bar's item rectangles are already in the owner's own space.
    Bar,
    /// A popup's are relative to its window, which sits here.
    Popup { window: MenuRect },
}

/// Where the submenu of one item opens, and the anchor size a popup that will
/// not fit is pushed past rather than over. A popup's submenu opens at the
/// right edge of the item, level with it; a bar's drops below the item.
/// # C: O(1)
pub fn submenu_origin(parent: ParentMenu, item: MenuRect) -> ((i32, i32), (i32, i32)) {
    let origin = match parent {
        ParentMenu::Bar => (item.left, item.bottom),
        ParentMenu::Popup { window } => (window.left.saturating_add(item.right), window.top.saturating_add(item.top)),
    };
    (origin, (item.right.saturating_sub(item.left), item.bottom.saturating_sub(item.top)))
}

#[cfg(test)]
#[path = "tests/chain.rs"]
mod tests;
