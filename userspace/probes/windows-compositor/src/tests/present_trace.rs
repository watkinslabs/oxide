use super::describe;
use crate::ffi;

const ROOT: u32 = 0x100;

fn event(kind: u8, xid: u32, word12: u32) -> [u8; 32] {
    let mut raw = [0u8; 32];
    raw[0] = kind; raw[8..12].copy_from_slice(&xid.to_ne_bytes()); raw[12..16].copy_from_slice(&word12.to_ne_bytes());
    raw
}

#[test]
fn reparent_names_frame_parent_and_whether_it_is_root() {
    let framed = describe(&event(ffi::REPARENT_NOTIFY, 0x80_0000, 0x40_0001), ROOT, |_| Some(0x10_0001)).unwrap();
    assert!(framed.contains("op=reparent-notify parent=0x400001 to_root=0"), "{framed}");
    assert!(framed.contains("hwnd=0x100001 xid=0x800000"), "{framed}");
    let lost = describe(&event(ffi::REPARENT_NOTIFY, 0x80_0000, ROOT), ROOT, |_| Some(0x10_0001)).unwrap();
    assert!(lost.contains("to_root=1"), "{lost}");
}

#[test]
fn map_unmap_destroy_are_named_and_input_is_not() {
    assert!(describe(&event(ffi::MAP_NOTIFY, 7, 1), ROOT, |_| None).unwrap().contains("op=map-notify override=1 hwnd=0x0 xid=0x7"));
    assert!(describe(&event(ffi::UNMAP_NOTIFY, 7, 0), ROOT, |_| None).unwrap().contains("op=unmap-notify"));
    assert!(describe(&event(ffi::DESTROY_NOTIFY, 7, 0), ROOT, |_| None).unwrap().contains("op=destroy-notify"));
    assert!(describe(&event(ffi::MOTION_NOTIFY, 7, 0), ROOT, |_| None).is_none());
    assert!(describe(&event(ffi::EXPOSE, 7, 0), ROOT, |_| None).is_none());
}

#[test]
fn configure_notify_reports_position_size_and_synthetic() {
    let mut raw = event(ffi::CONFIGURE_NOTIFY | 0x80, 9, 0);
    raw[16..18].copy_from_slice(&233i16.to_ne_bytes()); raw[18..20].copy_from_slice(&284i16.to_ne_bytes());
    raw[20..22].copy_from_slice(&558u16.to_ne_bytes()); raw[22..24].copy_from_slice(&130u16.to_ne_bytes());
    let line = describe(&raw, ROOT, |_| Some(0x10_0004)).unwrap();
    assert!(line.contains("at=233,284 size=558x130 override=0 synthetic=1 hwnd=0x100004 xid=0x9"), "{line}");
}
