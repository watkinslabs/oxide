use super::*;
use alloc::vec::Vec;

fn hits(b: &[u8]) -> Vec<Hit> { let mut v = Vec::new(); scan(b, |h| v.push(h)); v }

fn wl(obj: u32, op: u16, args: &[u32]) -> Vec<u8> {
    let size = (8 + 4 * args.len()) as u32;
    let mut v = Vec::new();
    v.extend_from_slice(&obj.to_le_bytes());
    v.extend_from_slice(&((size << 16) | op as u32).to_le_bytes());
    for a in args { v.extend_from_slice(&a.to_le_bytes()); }
    v
}

#[test]
fn wayland_key_and_commit_are_found_among_other_messages() {
    let mut b = wl(7, 0, &[1, 2]);                 // unrelated event
    b.extend(wl(12, 3, &[99, 123456, 105, 1]));    // wl_keyboard.key(left, pressed)
    b.extend(wl(20, 6, &[]));                      // wl_surface.commit
    assert_eq!(hits(&b), [Hit::WlKey { key: 105, state: 1 }, Hit::WlCommit { obj: 20 }]);
}

/// A pointer button has the same shape as a key; its code is out of key range.
#[test]
fn pointer_button_is_not_a_key() {
    assert!(hits(&wl(12, 3, &[99, 123456, 0x110, 1])).is_empty());
}

#[test]
fn truncated_wayland_buffer_reports_nothing() {
    let b = wl(12, 3, &[99, 123456, 105, 1]);
    assert!(hits(&b[..20]).is_empty());
}

fn x_event(kind: u8, code: u8) -> [u8; 32] { let mut e = [0u8; 32]; e[0] = kind; e[1] = code; e }

#[test]
fn x_key_events_and_xi2_key_detail() {
    let mut b = Vec::new();
    b.extend_from_slice(&x_event(12, 0));          // Expose
    b.extend_from_slice(&x_event(2, 113));         // KeyPress keycode 113 (evdev 105 + 8)
    b.extend_from_slice(&x_event(3 | 0x80, 113));  // synthetic KeyRelease
    let mut ge = [0u8; 64];                        // XI2 KeyPress, length 8 units
    ge[0] = 35; ge[1] = 131; ge[4..8].copy_from_slice(&8u32.to_le_bytes());
    ge[8..10].copy_from_slice(&2u16.to_le_bytes()); ge[16..20].copy_from_slice(&113u32.to_le_bytes());
    b.extend_from_slice(&ge);
    let h = hits(&b);
    assert!(h.contains(&Hit::XKey { code: 113, kind: 2 }));
    assert!(h.contains(&Hit::XKey { code: 113, kind: 3 }));
    assert!(h.contains(&Hit::XGeneric { ext: 131, evtype: 2, detail: 113 }));
}

#[test]
fn x_requests_put_image_present_pixmap_and_big_requests() {
    let mut b = Vec::new();
    b.extend_from_slice(&[72, 2, 6, 0]); b.extend_from_slice(&[0u8; 20]);           // PutImage, 24 bytes
    b.extend_from_slice(&[147, 1, 18, 0]); b.extend_from_slice(&[0u8; 68]);         // PresentPixmap, 72 bytes
    b.extend_from_slice(&[72, 2, 0, 0]); b.extend_from_slice(&4u32.to_le_bytes());  // BIG-REQUESTS PutImage, 16 bytes
    b.extend_from_slice(&[0u8; 8]);
    b.extend_from_slice(&[147, 2, 1, 0]);                                           // other minor: no hit
    assert_eq!(hits(&b), [Hit::XReq { major: 72, minor: 2, len: 24 }, Hit::XReq { major: 147, minor: 1, len: 72 },
                          Hit::XReq { major: 72, minor: 2, len: 16 }]);
}

/// Present notifies are generic events too; only key-shaped ones are traced.
#[test]
fn only_key_generic_events_are_emitted() {
    assert!(keyish_generic(2, 113));
    assert!(keyish_generic(13, 113));
    assert!(!keyish_generic(2, 12582914), "PresentIdleNotify carries a serial, not a keycode");
    assert!(!keyish_generic(1, 5));
}

#[test]
fn held_list_keeps_hits_without_allocating_past_capacity() {
    let mut h = Held::default();
    for _ in 0..(MAX_HELD_HITS + 3) { h.scan(&wl(20, 6, &[])); }
    assert_eq!(h.hits().count(), MAX_HELD_HITS);
}
