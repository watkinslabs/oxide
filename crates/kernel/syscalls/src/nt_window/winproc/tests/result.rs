use super::support::*;
use super::super::memory::View;
use super::super::{LParam, KERNEL_LPARAM};
use super::super::result::copy_result;

const LP: u64 = 0x10_0000;
const WP: u64 = 0x50_0000;
const POS: u64 = 0x60_0000;

#[test]
fn create_reply_keeps_the_callers_name_and_class() {
    let mut mem = Fake::default().with(LP, &[0u8; 80]);
    let mut reply = vec![0x11u8; 80];
    assert!(copy_result(&mut mem, &mut reply, 1, 0x0001, 0, LP, false));
    let out = mem.bytes(LP);
    assert_eq!(&out[..52], &[0x11; 52][..]);
    assert_eq!(&out[52..72], &[0; 20][..], "padding, name and class untouched");
    assert_eq!(&out[72..76], &[0x11; 4][..]);
    assert_eq!(&out[76..], &[0; 4][..]);
    let mut short = vec![0x22u8; 79];
    let mut mem = Fake::default().with(LP, &[0u8; 80]);
    assert!(copy_result(&mut mem, &mut short, 1, 0x0081, 0, LP, false));
    assert_eq!(mem.bytes(LP), &[0u8; 80][..], "a short reply copies nothing");
}

#[test]
fn nccalcsize_reply_writes_rectangles_and_the_position_it_points_at() {
    let mut record = vec![0u8; 56];
    set64(&mut record, 48, POS);
    let mut mem = Fake::default().with(LP, &record).with(POS, &[0u8; 40]);
    let mut reply = vec![3u8; 96];
    set64(&mut reply, 48, 0xdead);
    reply[56..].fill(4);
    assert!(copy_result(&mut mem, &mut reply, 0, 0x0083, 1, LP, false));
    assert_eq!(&mem.bytes(LP)[..48], &[3u8; 48][..]);
    assert_eq!(u64_at(mem.bytes(LP), 48), POS, "the caller's position pointer stays");
    assert_eq!(mem.bytes(POS), &[4u8; 40][..]);
    let mut mem = Fake::default().with(LP, &[0u8; 16]);
    assert!(copy_result(&mut mem, &mut [9u8; 16], 0, 0x0083, 0, LP, false));
    assert_eq!(mem.bytes(LP), &[9u8; 16][..]);
}

#[test]
fn kernel_record_receives_its_reply() {
    let mut record = vec![0u8; 96];
    set64(&mut record, 48, KERNEL_LPARAM + 56);
    {
        let (mut view, lparam) = View::new(Fake::default(), LParam::Kernel(&mut record));
        assert!(copy_result(&mut view, &mut vec![6u8; 96], 0, 0x0083, 1, lparam, false));
    }
    assert_eq!(&record[..48], &[6u8; 48][..]);
    assert_eq!(&record[56..], &[6u8; 40][..]);
}

#[test]
fn gettext_copies_one_terminated_string_and_empties_on_zero() {
    let mut mem = Fake::default().with(LP, &[0xffu8; 16]);
    let mut reply = wide("hi");
    reply.extend_from_slice(&[0x41; 6]);
    assert!(copy_result(&mut mem, &mut reply, 2, 0x000d, 8, LP, false));
    assert_eq!(&mem.bytes(LP)[..6], &wide("hi")[..]);
    assert_eq!(mem.bytes(LP)[6], 0xff, "nothing past the terminator");
    let mut mem = Fake::default().with(LP, &[0xffu8; 16]);
    let mut reply = wide("hi");
    assert!(copy_result(&mut mem, &mut reply, 0, 0x000d, 8, LP, false));
    assert_eq!(&mem.bytes(LP)[..3], &[0, 0, 0xff][..], "a zero result yields an empty string");
}

#[test]
fn selection_getters_write_both_pointers() {
    let mut mem = Fake::default().with(WP, &[0u8; 4]).with(LP, &[0u8; 4]);
    let mut reply = [5, 0, 0, 0, 9, 0, 0, 0];
    assert!(copy_result(&mut mem, &mut reply, 0, 0x00b0, WP, LP, false));
    assert_eq!((u32_at(mem.bytes(WP), 0), u32_at(mem.bytes(LP), 0)), (5, 9));
    let mut mem = Fake::default().with(LP, &[0u8; 4]);
    assert!(copy_result(&mut mem, &mut reply, 0, 0x0140, 0, LP, false), "null start pointer is skipped");
    assert_eq!(u32_at(mem.bytes(LP), 0), 9);
}

#[test]
fn copy_is_bounded_by_the_reply_and_skips_unlisted_messages() {
    let mut mem = Fake::default().with(LP, &[0u8; 40]);
    assert!(copy_result(&mut mem, &mut [7u8; 10], 0, 0x0024, 0, LP, false));
    assert_eq!(&mem.bytes(LP)[..12], &[7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 0, 0][..]);
    let mut mem = Fake::default().with(LP, &[0u8; 40]);
    for message in [0x0047, 0x002b, 0x0010] { assert!(copy_result(&mut mem, &mut [7u8; 40], 0, message, 0, LP, false)); }
    assert_eq!(mem.bytes(LP), &[0u8; 40][..], "inputs and plain messages are not copied back");
    assert!(copy_result(&mut mem, &mut [7u8; 4], 0, 0x0229, 0, 0, false), "null BOOL pointer skipped");
    assert!(!copy_result(&mut Fake::default(), &mut [7u8; 16], 0, 0x0214, 0, LP, false), "a faulting write reports");
}

#[test]
fn list_selection_copies_wparam_entries() {
    let mut mem = Fake::default().with(LP, &[0u8; 12]);
    assert!(copy_result(&mut mem, &mut [1u8; 12], 0, 0x0191, 2, LP, false));
    assert_eq!(mem.bytes(LP), &[1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0][..]);
}
