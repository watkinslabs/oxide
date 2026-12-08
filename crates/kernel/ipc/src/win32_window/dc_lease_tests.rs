use super::*;
use crate::win32_gdi::{DCX_CLIPCHILDREN, DCX_CLIPSIBLINGS, DCX_WINDOW};

fn rect(left: i32, top: i32, right: i32, bottom: i32) -> WindowRect { WindowRect { left, top, right, bottom } }

#[test]
fn client_context_reports_backing_origin_dimensions_and_exact_region() {
    let mut manager = WindowManager::new();
    let parent = manager.create(1, None, 0).unwrap();
    let child = manager.create(1, Some(parent), 0).unwrap();
    manager.set_window_styles(parent, 0x1000_0000, 0).unwrap();
    manager.set_window_styles(child, 0x1000_0000, 0).unwrap();
    manager.set_rect(parent, rect(10, 20, 110, 120)).unwrap();
    manager.set_rect(child, rect(5, 6, 45, 36)).unwrap();
    manager.show(1, parent, true).unwrap();
    manager.show(1, child, true).unwrap();
    manager.windows.iter_mut().find(|(id, _)| *id == parent).unwrap().1.record.client_rect = Some(rect(10, 20, 100, 120));
    manager.windows.iter_mut().find(|(id, _)| *id == child).unwrap().1.record.client_rect = Some(rect(7, 9, 43, 33));
    let context = manager.dc_lease_context(child, 0).unwrap();
    assert_eq!(context.backing_hwnd, parent.raw());
    assert_eq!(context.screen_origin, (17, 29));
    assert_eq!((context.logical_width, context.logical_height), (36, 24));
    assert_eq!(context.origin, (7, 9));
    assert_eq!(context.visible, PaintRegion::from_rect(rect(0, 0, 36, 24)).unwrap());
}

#[test]
fn default_lease_is_cached_and_class_style_selects_own_or_class_owner() {
    let mut manager = WindowManager::new();
    let cached = manager.create(1, None, 0).unwrap();
    manager.set_window_styles(cached, 0x1000_0000, 0).unwrap();
    assert_eq!(manager.dc_lease_context(cached, 0).unwrap().owner, crate::win32_gdi::LeaseOwner::Cached);
    let own_atom = manager.register_class_with_style(&[1], 0, 0, true, 0x20).unwrap();
    let class_atom = manager.register_class_with_style(&[2], 0, 0, true, 0x40).unwrap();
    let window = manager.create(1, None, 0).unwrap();
    manager.windows.iter_mut().find(|(id, _)| *id == window).unwrap().1.record.class_atom = Some(own_atom);
    manager.set_window_styles(window, 0x1000_0000, 0).unwrap();
    assert_eq!(manager.dc_lease_context(window, 0).unwrap().owner, crate::win32_gdi::LeaseOwner::Window(window.raw()));
    manager.windows.iter_mut().find(|(id, _)| *id == window).unwrap().1.record.class_atom = Some(class_atom);
    assert_eq!(manager.dc_lease_context(window, 0).unwrap().owner, crate::win32_gdi::LeaseOwner::Class(class_atom));
}

#[test]
fn window_lease_clips_visible_children_and_later_siblings_exactly() {
    let mut manager = WindowManager::new();
    let parent = manager.create(1, None, 0).unwrap();
    let target = manager.create(1, Some(parent), 0).unwrap();
    let child = manager.create(1, Some(target), 0).unwrap();
    let sibling = manager.create(1, Some(parent), 0).unwrap();
    manager.set_window_styles(parent, 0x1000_0000, 0).unwrap();
    manager.set_window_styles(target, 0x1400_0000, 0).unwrap();
    manager.set_window_styles(child, 0x1000_0000, 0).unwrap();
    manager.set_window_styles(sibling, 0x1000_0000, 0).unwrap();
    manager.set_rect(parent, rect(0, 0, 100, 100)).unwrap();
    manager.set_rect(target, rect(10, 10, 90, 90)).unwrap();
    manager.set_rect(child, rect(20, 20, 40, 40)).unwrap();
    manager.set_rect(sibling, rect(60, 0, 100, 100)).unwrap();
    for id in [parent, target, child, sibling] { manager.show(1, id, true).unwrap(); }
    let window_context = manager.dc_lease_context(target, DCX_WINDOW | DCX_CLIPCHILDREN | DCX_CLIPSIBLINGS).unwrap();
    assert!(window_context.visible.rects().iter().any(|r| r.left <= 25 && r.right > 25 && r.top <= 25 && r.bottom > 25));
    assert!(!window_context.visible.rects().iter().any(|r| r.left < 50 && r.right > 50));
    let client_context = manager.dc_lease_context(target, DCX_CLIPCHILDREN).unwrap();
    assert!(!client_context.visible.rects().iter().any(|r| r.left < 30 && r.right > 30 && r.top < 30 && r.bottom > 30));
    assert!(!client_context.visible.rects().iter().any(|r| r.left >= 50));
}

/// A desktop device context is available to every process on the desktop.
/// Before this, the desktop was one process's own window and every other
/// process — a second instance of the same application included — got a null
/// device context from `GetDC(NULL)`.
#[test]
fn a_desktop_lease_needs_no_window_record_and_covers_the_whole_desktop() {
    let rect = WindowRect { left: 0, top: 0, right: 1280, bottom: 1024 };
    let lease = DcLeaseContext::desktop(4, rect).unwrap();
    assert_eq!(lease.hwnd, 4);
    assert_eq!(lease.backing_hwnd, 4);
    assert_eq!((lease.logical_width, lease.logical_height), (1280, 1024));
    assert_eq!(lease.origin, (0, 0));
    assert_eq!(lease.screen_origin, (0, 0));
    assert_eq!(lease.visible.bounds(), Some(rect));
    assert_eq!(lease.owner, LeaseOwner::Cached);
}

#[test]
fn a_desktop_lease_on_an_offset_desktop_keeps_its_screen_origin() {
    let rect = WindowRect { left: -1920, top: 40, right: 0, bottom: 1120 };
    let lease = DcLeaseContext::desktop(9, rect).unwrap();
    assert_eq!(lease.screen_origin, (-1920, 40));
    assert_eq!((lease.logical_width, lease.logical_height), (1920, 1080));
}

/// The desktop has no parent, so its lease never clips against one.
#[test]
fn a_desktop_lease_clips_siblings_and_never_its_parent() {
    let lease = DcLeaseContext::desktop(4, WindowRect { left: 0, top: 0, right: 8, bottom: 8 }).unwrap();
    assert_eq!(lease.flags & crate::win32_gdi::DCX_PARENTCLIP, 0);
    assert_ne!(lease.flags & crate::win32_gdi::DCX_CLIPSIBLINGS, 0);
}

/// A desktop with no extent leases nothing visible; drawing through it
/// reaches no pixel rather than reaching a stale rectangle.
#[test]
fn an_empty_desktop_rectangle_leases_nothing_visible() {
    let lease = DcLeaseContext::desktop(4, WindowRect { left: 5, top: 0, right: 5, bottom: 8 }).unwrap();
    assert_eq!(lease.logical_width, 0);
    assert_eq!(lease.visible.bounds(), None);
}

/// `GetDC(NULL)` end to end against the GDI owner: the backing is acquired at
/// the extent the lease context names, the lease comes out of it, and the
/// resulting DC answers text metrics. Re-deriving the extent from a window
/// record failed here, because the asking process's window manager need not
/// hold the desktop: the call returned NULL, and a caller measuring text through it (a combo
/// sizing its edit from the screen DC) read an uninitialised extent.
#[test]
fn a_desktop_get_dc_is_backed_at_the_desktop_extent_and_measures_text() {
    let screen = rect(0, 0, 1024, 768);
    let desktop = crate::win32_window::handle_space::server_window_handle(0);
    let context = DcLeaseContext::desktop(desktop, screen).unwrap();
    // The old source of truth: a window record in the asking process.
    let manager = WindowManager::new();
    assert!(WindowId::from_raw(desktop).and_then(|id| manager.rect(id)).is_none());

    let (hwnd, width, height) = context.backing_surface();
    assert_eq!((hwnd, width, height), (desktop, 1024, 768));
    let mut gdi = crate::win32_gdi::GdiManager::new();
    let backing = gdi.acquire_window_dc(hwnd, width, height).unwrap();
    assert_eq!(gdi.surface(backing).map(|(w, h, _)| (w, h)), Some((1024, 768)));
    let dc = gdi.acquire_dc_lease(crate::win32_gdi::DcLeaseRequest { hwnd: context.hwnd, backing_hwnd: hwnd, backing,
        origin: context.origin, screen_origin: context.screen_origin, width: context.logical_width,
        height: context.logical_height, visible: context.visible.clone(), flags: context.flags, owner: context.owner,
        clip_handle: 0 }).unwrap();
    assert!(gdi.selected_font(dc).unwrap().height != 0);
    assert!(gdi.text_state(dc).is_ok());
}
