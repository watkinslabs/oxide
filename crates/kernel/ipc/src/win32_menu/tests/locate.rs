//! Item lookup across the menu tree: what a by-command call on a menu bar
//! reaches, which holder a popup's own identifier answers from, and where an
//! insertion that names no item lands.
use super::super::*;

fn item(id: u32) -> MenuItem { MenuItem { id, state: 0, text: alloc::vec::Vec::new(), submenu: None } }
fn popup(id: u32, submenu: MenuId) -> MenuItem { MenuItem { submenu: Some(submenu.raw()), ..item(id) } }

/// A bar holding two popups, the second of which holds a nested popup:
/// `bar = [File(sub file: 100, 101), View(sub view: 200, Zoom(sub zoom: 300))]`.
fn tree() -> (MenuManager, MenuId, MenuId, MenuId, MenuId) {
    let mut menus = MenuManager::new();
    let bar = menus.create().unwrap();
    let file = menus.create_popup().unwrap();
    let view = menus.create_popup().unwrap();
    let zoom = menus.create_popup().unwrap();
    menus.insert(file, 0, item(100)).unwrap();
    menus.insert(file, 1, item(101)).unwrap();
    menus.insert(zoom, 0, item(300)).unwrap();
    menus.insert(view, 0, item(200)).unwrap();
    menus.insert(view, 1, popup(zoom.raw(), zoom)).unwrap();
    menus.insert(bar, 0, popup(file.raw(), file)).unwrap();
    menus.insert(bar, 1, popup(view.raw(), view)).unwrap();
    (menus, bar, file, view, zoom)
}

#[test]
fn a_command_search_on_the_bar_reaches_nested_items() {
    let (mut menus, bar, file, view, zoom) = tree();
    assert_eq!(menus.locate(bar, 101, 0), Ok((file, 1)));
    assert_eq!(menus.locate(bar, 200, 0), Ok((view, 0)));
    assert_eq!(menus.locate(bar, 300, 0), Ok((zoom, 0)));
    assert_eq!(menus.locate(bar, 999, 0), Err(MenuError::NoSuchItem));
    assert_eq!(menus.check(bar, 300, MF_CHECKED), Ok(0));
    assert_eq!(menus.item(zoom, 0, MF_BYPOSITION).unwrap().state & MF_CHECKED, MF_CHECKED);
    assert_eq!(menus.enable(bar, 100, MF_GRAYED), Ok(0));
    assert_eq!(menus.item_state(bar, 100, 0) & MF_GRAYED, MF_GRAYED);
    assert_eq!(menus.remove(bar, 101, 0).map(|removed| removed.id), Ok(101));
    assert_eq!(menus.count(file), Ok(1));
}

#[test]
fn a_position_search_never_leaves_the_named_menu() {
    let (menus, bar, ..) = tree();
    assert_eq!(menus.locate(bar, 1, MF_BYPOSITION), Ok((bar, 1)));
    assert_eq!(menus.locate(bar, 2, MF_BYPOSITION), Err(MenuError::NoSuchItem));
}

#[test]
fn a_popup_answers_its_own_identifier_only_after_its_submenu() {
    let (mut menus, bar, _, view, zoom) = tree();
    // The popup's identifier is its submenu handle; nothing below carries it.
    assert_eq!(menus.locate(bar, zoom.raw(), 0), Ok((view, 1)));
    // An item below that carries the same identifier wins over the popup.
    menus.insert(zoom, 1, item(zoom.raw())).unwrap();
    assert_eq!(menus.locate(bar, zoom.raw(), 0), Ok((zoom, 1)));
}

#[test]
fn an_insertion_lands_in_the_holder_or_appends_to_the_named_menu() {
    let (mut menus, bar, _, view, zoom) = tree();
    assert_eq!(menus.insert_before(bar, 300, 0, item(299)), Ok((zoom, 0)));
    assert_eq!(menus.item(zoom, 1, MF_BYPOSITION).unwrap().id, 300);
    assert_eq!(menus.insert_before(bar, 777, 0, item(778)), Ok((bar, 2)));
    assert_eq!(menus.insert_before(view, 9, MF_BYPOSITION, item(10)), Ok((view, 2)));
    assert_eq!(menus.insert_before(view, u32::MAX, MF_BYPOSITION, item(11)), Ok((view, 3)));
    assert_eq!(menus.insert_before(view, 0, MF_BYPOSITION, item(12)), Ok((view, 0)));
}

#[test]
fn a_cyclic_tree_ends_the_search() {
    let mut menus = MenuManager::new();
    let a = menus.create().unwrap();
    let b = menus.create_popup().unwrap();
    menus.insert(a, 0, popup(b.raw(), b)).unwrap();
    menus.insert(b, 0, popup(a.raw(), a)).unwrap();
    menus.insert(b, 1, item(5)).unwrap();
    assert_eq!(menus.locate(a, 5, 0), Ok((b, 1)));
    assert_eq!(menus.locate(a, 6, 0), Err(MenuError::NoSuchItem));
}

#[test]
fn a_radio_range_stays_in_the_first_members_menu() {
    let (mut menus, bar, file, view, _) = tree();
    menus.insert(view, 2, item(102)).unwrap();
    assert!(menus.check_radio_item(bar, 100, 102, 101, 0));
    assert_eq!(menus.item(file, 1, MF_BYPOSITION).unwrap().state & MF_CHECKED, MF_CHECKED);
    menus.check(view, 2, MF_BYPOSITION | MF_CHECKED).unwrap();
    assert!(!menus.check_radio_item(bar, 100, 102, 102, 0), "102 lives in another menu than 100");
    assert_eq!(menus.item(view, 2, MF_BYPOSITION).unwrap().state & MF_CHECKED, MF_CHECKED);
}
