// Provenance: ALSA user control elements. ELEM_ADD creates `owner` elements
// (default 1) of `count` values each, READWRITE when no access is given and
// always USER; TLV_WRITE access adds a TLV callback, and the container
// becomes readable (TLV_READ, an INFO event) once first written. A new
// element is locked to the creating descriptor: other descriptors get EPERM
// on value and TLV writes until it closes, and ELEM_INFO reports LOCK (OWNER
// to the holder) and the holder's pid, -1 when unlocked. Validation: empty
// or unterminated names, unknown types, zero values, more than 128 values
// (512 bytes, 64 64-bit), zero enumerated items and malformed name lists are
// EINVAL; a taken id is EBUSY. ELEM_REMOVE is ENOENT for no element, EINVAL
// for a driver element, EBUSY while another descriptor holds it. TLV ioctls
// with numid 0 or a container under 8 bytes are EINVAL; reading a user
// container before one exists is ENXIO, into too little room ENOSPC.
// ELEM_LOCK on a held element is EBUSY; UNLOCK of an unlocked one EINVAL, of
// another's EPERM. Numids are never reused.

use super::*;
use crate::control::control_elem as ce;

const A: usize = 0xA000;
const B: usize = 0xB000;

fn key(raw: u32) -> crate::SoundOwnerKey { crate::SoundOwnerKey::from_raw(raw).unwrap() }
fn rv(e: Errno) -> i64 { -(e.as_i32() as i64) }

fn set_id(buf: &mut [u8], numid: u32, name: &[u8]) {
    buf[CEI_NUMID..CEI_NUMID + 4].copy_from_slice(&numid.to_le_bytes());
    buf[CEI_IFACE..CEI_IFACE + 4].copy_from_slice(&CTL_ELEM_IFACE_MIXER.to_le_bytes());
    buf[CEI_NAME..CEI_NAME + CEI_NAME_LEN].fill(0);
    buf[CEI_NAME..CEI_NAME + name.len()].copy_from_slice(name);
}
fn put32(buf: &mut [u8], off: usize, v: u32) { buf[off..off + 4].copy_from_slice(&v.to_le_bytes()); }
fn put64(buf: &mut [u8], off: usize, v: u64) { buf[off..off + 8].copy_from_slice(&v.to_le_bytes()); }
fn get32(buf: &[u8], off: usize) -> u32 { u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) }
fn get64(buf: &[u8], off: usize) -> u64 { u64::from_le_bytes(buf[off..off + 8].try_into().unwrap()) }

/// The software-volume shape: two integer channels 0..255, TLV writable.
fn volume_info(name: &[u8]) -> [u8; CTL_ELEM_INFO_SIZE] {
    let mut info = [0u8; CTL_ELEM_INFO_SIZE];
    set_id(&mut info, 0, name);
    put32(&mut info, CEINFO_TYPE, CTL_ELEM_TYPE_INTEGER);
    put32(&mut info, CEINFO_ACCESS, CTL_ELEM_ACCESS_READWRITE | CTL_ELEM_ACCESS_TLV_READ | CTL_ELEM_ACCESS_TLV_WRITE);
    put32(&mut info, CEINFO_COUNT, 2);
    put64(&mut info, CEINFO_INTEGER_MAX, 255);
    info
}

fn add(owner: crate::SoundOwnerKey, info: &mut [u8], file: usize) -> i64 { ce::add(owner, info.as_mut_ptr() as u64, file, false) }

fn write_values(owner: crate::SoundOwnerKey, numid: u32, vals: &[u64], file: usize) -> i64 {
    let mut v = [0u8; CTL_ELEM_VALUE_SIZE];
    set_id(&mut v, numid, b"");
    for (i, x) in vals.iter().enumerate() { put64(&mut v, CEV_VALUE + i * 8, *x); }
    ce::write(owner, v.as_mut_ptr() as u64, Some(file))
}

fn tlv_io(owner: crate::SoundOwnerKey, numid: u32, words: &mut [u32], file: usize, write: bool) -> i64 {
    let mut buf = alloc::vec![0u8; CTL_TLV_DATA + words.len() * 4];
    put32(&mut buf, CTL_TLV_NUMID, numid);
    put32(&mut buf, CTL_TLV_LENGTH, (words.len() * 4) as u32);
    for (i, w) in words.iter().enumerate() { put32(&mut buf, CTL_TLV_DATA + i * 4, *w); }
    let r = ce::tlv(owner, buf.as_mut_ptr() as u64, Some(file), write);
    for (i, w) in words.iter_mut().enumerate() { *w = get32(&buf, CTL_TLV_DATA + i * 4); }
    r
}

fn info_of(owner: crate::SoundOwnerKey, numid: u32, file: usize) -> [u8; CTL_ELEM_INFO_SIZE] {
    let mut info = [0u8; CTL_ELEM_INFO_SIZE];
    set_id(&mut info, numid, b"");
    assert_eq!(ce::info(owner, info.as_mut_ptr() as u64, Some(file)), 0);
    info
}

fn fresh(raw: u32) -> crate::SoundOwnerKey { let o = key(raw); elem::unregister_card(o); o }

#[test]
fn a_software_volume_is_added_locked_to_its_creator_with_a_writable_tlv() {
    let _guard = crate::tests::test_guard();
    let owner = fresh(0x7301);
    let mut info = volume_info(b"PCM Playback Volume");
    assert_eq!(add(owner, &mut info, A), 0);
    let numid = get32(&info, CEI_NUMID);
    assert_ne!(numid, 0, "the id written back carries the numid");
    assert!(crate::control::events::next_after(owner, 0).is_some_and(|e| e.mask == CTL_EVENT_MASK_ADD && e.numid == numid));

    let mine = info_of(owner, numid, A);
    let access = get32(&mine, CEINFO_ACCESS);
    for bit in [CTL_ELEM_ACCESS_USER, CTL_ELEM_ACCESS_TLV_WRITE, CTL_ELEM_ACCESS_TLV_CALLBACK, CTL_ELEM_ACCESS_LOCK, CTL_ELEM_ACCESS_OWNER] {
        assert_ne!(access & bit, 0, "bit {bit:#x}");
    }
    assert_eq!(access & CTL_ELEM_ACCESS_TLV_READ, 0, "nothing to read until a container is written");
    assert_eq!(get32(&info_of(owner, numid, B), CEINFO_ACCESS) & CTL_ELEM_ACCESS_OWNER, 0);

    let mut scale = [CTL_TLVT_DB_SCALE, 8, (-5100i32) as u32, 20];
    assert_eq!(tlv_io(owner, numid, &mut [0u32; 4], A, false), rv(Errno::Enxio));
    assert_eq!(tlv_io(owner, numid, &mut scale, B, true), rv(Errno::Eperm), "locked to the creator");
    assert_eq!(tlv_io(owner, numid, &mut scale, A, true), 1);
    assert_eq!(tlv_io(owner, numid, &mut scale, A, true), 0, "an identical container is no change");
    let mut back = [0u32; 4];
    assert_eq!(tlv_io(owner, numid, &mut back, B, false), 0);
    assert_eq!(back, scale);
    assert_eq!(tlv_io(owner, numid, &mut [0u32; 2], B, false), rv(Errno::Enospc));
    assert_ne!(get32(&info_of(owner, numid, B), CEINFO_ACCESS) & CTL_ELEM_ACCESS_TLV_READ, 0);

    assert_eq!(write_values(owner, numid, &[255, 255], B), rv(Errno::Eperm));
    assert_eq!(write_values(owner, numid, &[255, 256], A), rv(Errno::Einval), "range checked");
    assert_eq!(write_values(owner, numid, &[255, 128], A), 1);
    assert_eq!(write_values(owner, numid, &[255, 128], A), 0);
    let mut v = [0u8; CTL_ELEM_VALUE_SIZE];
    set_id(&mut v, numid, b"");
    assert_eq!(ce::read(owner, v.as_mut_ptr() as u64), 0);
    assert_eq!((get64(&v, CEV_VALUE), get64(&v, CEV_VALUE + 8)), (255, 128));

    release(owner, A);
    assert_eq!(get32(&info_of(owner, numid, B), CEINFO_OWNER), u32::MAX, "unlocked reports pid -1");
    assert_eq!(write_values(owner, numid, &[1, 1], B), 1, "the creator closed: anyone may write");

    assert_eq!(add(owner, &mut volume_info(b"PCM Playback Volume"), B), rv(Errno::Ebusy));
    let mut id = [0u8; CTL_ELEM_ID_SIZE];
    set_id(&mut id, numid, b"");
    assert_eq!(ce::id_op(owner, id.as_mut_ptr() as u64, B, CTL_ELEM_REMOVE), 0);
    assert_eq!(ce::id_op(owner, id.as_mut_ptr() as u64, B, CTL_ELEM_REMOVE), rv(Errno::Enoent));
    let mut again = volume_info(b"PCM Playback Volume");
    assert_eq!(add(owner, &mut again, B), 0);
    assert!(get32(&again, CEI_NUMID) > numid, "numids are not reused");
    elem::unregister_card(owner);
}

#[test]
fn add_validates_the_element_info() {
    let _guard = crate::tests::test_guard();
    let owner = fresh(0x7302);
    assert_eq!(add(owner, &mut volume_info(b""), A), rv(Errno::Einval), "empty name");
    let mut bad = volume_info(b"X");
    put32(&mut bad, CEINFO_TYPE, 7);
    assert_eq!(add(owner, &mut bad, A), rv(Errno::Einval), "unknown type");
    let mut bad = volume_info(b"X");
    put32(&mut bad, CEINFO_COUNT, 0);
    assert_eq!(add(owner, &mut bad, A), rv(Errno::Einval), "zero values");
    let mut bad = volume_info(b"X");
    put32(&mut bad, CEINFO_COUNT, 129);
    assert_eq!(add(owner, &mut bad, A), rv(Errno::Einval), "too many integer values");
    let mut bad = volume_info(b"X");
    put32(&mut bad, CEINFO_TYPE, CTL_ELEM_TYPE_ENUMERATED);
    assert_eq!(add(owner, &mut bad, A), rv(Errno::Einval), "zero items");
    let names = b"Off\0On\0";
    let mut e = volume_info(b"Mode");
    put32(&mut e, CEINFO_TYPE, CTL_ELEM_TYPE_ENUMERATED);
    put32(&mut e, CEINFO_COUNT, 1);
    put32(&mut e, CEINFO_ENUM_ITEMS, 3);
    put64(&mut e, CEINFO_ENUM_NAMES_PTR, names.as_ptr() as u64);
    put32(&mut e, CEINFO_ENUM_NAMES_LENGTH, names.len() as u32);
    assert_eq!(add(owner, &mut e, A), rv(Errno::Einval), "fewer names than items");
    put32(&mut e, CEINFO_ENUM_ITEMS, 2);
    assert_eq!(add(owner, &mut e, A), 0);
    let numid = get32(&e, CEI_NUMID);
    let mut info = [0u8; CTL_ELEM_INFO_SIZE];
    set_id(&mut info, numid, b"");
    put32(&mut info, CEINFO_ENUM_ITEM, 9);
    assert_eq!(ce::info(owner, info.as_mut_ptr() as u64, Some(A)), 0);
    assert_eq!(get32(&info, CEINFO_ENUM_ITEM), 1, "an item past the end names the last");
    assert_eq!(&info[CEINFO_ENUM_NAME..CEINFO_ENUM_NAME + 3], b"On\0");
    elem::unregister_card(owner);
}

fn noop_get(_o: crate::SoundOwnerKey, _p: u32, _v: &mut elem::ElemValues) -> bool { true }
fn noop_put(_o: crate::SoundOwnerKey, _p: u32, _v: &elem::ElemValues) -> bool { true }
fn noop_name(_o: crate::SoundOwnerKey, _p: u32, _i: u32, _n: &mut [u8; ENUM_NAME_WIDTH]) -> bool { false }
static DRIVER_OPS: ElemOps = ElemOps { get: noop_get, put: noop_put, enum_name: noop_name };

#[test]
fn locks_and_removal_follow_the_holder() {
    let _guard = crate::tests::test_guard();
    let owner = fresh(0x7303);
    let driver = elem::register(owner, ElemDesc {
        id: ElemId::mixer(b"Master Playback Volume", 0), etype: CTL_ELEM_TYPE_INTEGER,
        access: CTL_ELEM_ACCESS_READWRITE, count: 2, min: 0, max: 31, step: 0, items: 0, tlv: None, private: 0, ops: &DRIVER_OPS,
    });
    let mut id = [0u8; CTL_ELEM_ID_SIZE];
    set_id(&mut id, driver, b"");
    assert_eq!(ce::id_op(owner, id.as_mut_ptr() as u64, A, CTL_ELEM_REMOVE), rv(Errno::Einval), "a driver element");
    assert_eq!(ce::id_op(owner, id.as_mut_ptr() as u64, A, CTL_ELEM_UNLOCK), rv(Errno::Einval), "not locked");
    assert_eq!(ce::id_op(owner, id.as_mut_ptr() as u64, A, CTL_ELEM_LOCK), 0);
    assert_eq!(ce::id_op(owner, id.as_mut_ptr() as u64, B, CTL_ELEM_LOCK), rv(Errno::Ebusy));
    assert_eq!(write_values(owner, driver, &[1, 1], B), rv(Errno::Eperm));
    assert_eq!(ce::id_op(owner, id.as_mut_ptr() as u64, B, CTL_ELEM_UNLOCK), rv(Errno::Eperm));
    assert_eq!(ce::id_op(owner, id.as_mut_ptr() as u64, A, CTL_ELEM_UNLOCK), 0);
    assert_eq!(write_values(owner, driver, &[1, 1], B), 1);

    let mut info = volume_info(b"Two");
    put32(&mut info, CEINFO_OWNER, 2);
    assert_eq!(add(owner, &mut info, A), 0);
    let first = get32(&info, CEI_NUMID);
    set_id(&mut id, first + 1, b"");
    assert_eq!(ce::id_op(owner, id.as_mut_ptr() as u64, B, CTL_ELEM_REMOVE), rv(Errno::Ebusy), "held by its creator");
    assert_eq!(ce::id_op(owner, id.as_mut_ptr() as u64, A, CTL_ELEM_REMOVE), 0, "removes the whole set");
    assert!(elem::with_id(owner, first, &ElemId::mixer(b"", 0), |_, _| ()).is_none());

    let mut tlv = [0u8; CTL_TLV_HEADER_SIZE];
    assert_eq!(ce::tlv(owner, tlv.as_mut_ptr() as u64, Some(A), false), rv(Errno::Einval), "numid 0");
    put32(&mut tlv, CTL_TLV_NUMID, driver);
    put32(&mut tlv, CTL_TLV_LENGTH, 4);
    assert_eq!(ce::tlv(owner, tlv.as_mut_ptr() as u64, Some(A), false), rv(Errno::Einval), "shorter than type and length");
    elem::unregister_card(owner);
}
