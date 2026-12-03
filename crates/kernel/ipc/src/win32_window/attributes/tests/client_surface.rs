//! Client surfaces bound beside the window record.
use super::*;

fn window(windows: &mut WindowManager) -> WindowId {
    let id = windows.create(1, None, 0).unwrap();
    windows.set_rect(id, WindowRect { left: 100, top: 50, right: 740, bottom: 530 }).unwrap();
    id
}

#[test]
fn a_surface_binds_to_one_window_once_and_unbinds_by_its_xid() {
    let mut windows = WindowManager::new();
    let (a, b) = (window(&mut windows), window(&mut windows));
    assert_eq!(windows.client_surfaces(a), &[] as &[u32]);
    assert_eq!(windows.bind_client_surface(a, 0), Err(ClientSurfaceError::NullSurface));
    windows.bind_client_surface(a, 0x260_0002).unwrap();
    windows.bind_client_surface(a, 0x260_0004).unwrap();
    assert_eq!(windows.bind_client_surface(a, 0x260_0002), Err(ClientSurfaceError::InUse));
    assert_eq!(windows.bind_client_surface(b, 0x260_0002), Err(ClientSurfaceError::InUse));
    assert_eq!(windows.client_surfaces(a), &[0x260_0002, 0x260_0004]);
    assert_eq!(windows.unbind_client_surface(b, 0x260_0002), Err(ClientSurfaceError::Unbound));
    windows.unbind_client_surface(a, 0x260_0002).unwrap();
    assert_eq!(windows.unbind_client_surface(a, 0x260_0002), Err(ClientSurfaceError::Unbound));
    assert_eq!(windows.client_surfaces(a), &[0x260_0004]);
    windows.bind_client_surface(b, 0x260_0002).unwrap();
    assert_eq!(windows.client_surfaces(b), &[0x260_0002]);
}

#[test]
fn a_window_holds_a_bounded_number_and_its_surfaces_die_with_it() {
    let mut windows = WindowManager::new();
    let id = window(&mut windows);
    for xid in 1..=MAX_CLIENT_SURFACES as u32 { windows.bind_client_surface(id, xid).unwrap(); }
    assert_eq!(windows.bind_client_surface(id, 99), Err(ClientSurfaceError::Limit));
    windows.destroy(id).unwrap();
    assert_eq!(windows.bind_client_surface(id, 99), Err(ClientSurfaceError::NoSuchWindow));
    assert_eq!(windows.unbind_client_surface(id, 1), Err(ClientSurfaceError::NoSuchWindow));
    assert!(windows.attributes.iter().all(|(window, _)| *window != id));
    let other = window(&mut windows);
    windows.bind_client_surface(other, 1).unwrap();
}

#[test]
fn the_surface_covers_the_client_area_in_the_window_own_coordinates() {
    let mut windows = WindowManager::new();
    let id = window(&mut windows);
    assert_eq!(windows.client_surface_rect(id), Some(WindowRect { left: 0, top: 0, right: 640, bottom: 480 }));
    windows.set_client_rect(id, WindowRect { left: 108, top: 81, right: 732, bottom: 522 }).unwrap();
    assert_eq!(windows.client_surface_rect(id), Some(WindowRect { left: 8, top: 31, right: 632, bottom: 472 }));
    windows.set_client_rect(id, WindowRect { left: 108, top: 81, right: 100, bottom: 60 }).unwrap();
    assert_eq!(windows.client_surface_rect(id), Some(WindowRect { left: 8, top: 31, right: 8, bottom: 31 }));
}
