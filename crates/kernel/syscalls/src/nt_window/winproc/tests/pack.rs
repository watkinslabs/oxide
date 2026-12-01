use super::support::*;
use super::super::memory::View;
use super::super::{LParam, KERNEL_LPARAM};
use super::super::pack::{pack, place_extra, Extra};

const LP: u64 = 0x10_0000;
const NAME: u64 = 0x20_0000;
const DATA: u64 = 0x40_0000;

#[test]
fn create_inlines_strings_and_marks_their_fields() {
    let mut record: Vec<u8> = (0..80u8).collect();
    set64(&mut record, 56, NAME);
    set64(&mut record, 64, 0xc001);
    let mut mem = Fake::default().with(LP, &record).with(NAME, &wide("Ab"));
    let packed = pack(&mut mem, 86, 0x0001, 0, LP, false).unwrap();
    assert_eq!(packed.bytes.len(), 86);
    assert_eq!(&packed.bytes[..56], &record[..56]);
    assert_eq!(u64_at(&packed.bytes, 56), 0xffff_ffff, "name rebound by the receiver");
    assert_eq!(u64_at(&packed.bytes, 64), 0xc001, "class atom kept");
    assert_eq!(&packed.bytes[72..80], &record[72..80]);
    assert_eq!(&packed.bytes[80..], &wide("Ab")[..]);
    assert_eq!(pack(&mut mem, 84, 0x0001, 0, LP, false), None, "a record that grew since sizing is refused");
}

#[test]
fn mdi_create_inlines_class_before_title() {
    let mut record = vec![0u8; 56];
    set64(&mut record, 0, NAME);
    set64(&mut record, 8, DATA);
    let mut mem = Fake::default().with(LP, &record).with(NAME, b"c\0").with(DATA, b"t\0");
    let packed = pack(&mut mem, 60, 0x0220, 0, LP, true).unwrap();
    assert_eq!(&packed.bytes[56..], b"c\0t\0");
    assert_eq!((u64_at(&packed.bytes, 0), u64_at(&packed.bytes, 8)), (0xffff_ffff, 0xffff_ffff));
}

#[test]
fn nccalcsize_carries_the_window_position_after_the_rectangles() {
    let mut record = [7u8; 56];
    set64(&mut record, 48, DATA);
    let winpos = [9u8; 40];
    let mut mem = Fake::default().with(LP, &record).with(DATA, &winpos);
    let packed = pack(&mut mem, 96, 0x0083, 1, LP, false).unwrap();
    assert_eq!(&packed.bytes[..56], &record[..]);
    assert_eq!(&packed.bytes[56..], &winpos[..]);
    let packed = pack(&mut mem, 16, 0x0083, 0, LP, false).unwrap();
    assert_eq!(packed.bytes, vec![7u8; 16], "one rectangle without wParam");
}

#[test]
fn kernel_record_pointers_resolve_into_the_record() {
    let mut record = vec![1u8; 96];
    set64(&mut record, 48, KERNEL_LPARAM + 56);
    record[56..].fill(5);
    let (mut view, lparam) = View::new(Fake::default(), LParam::Kernel(&mut record));
    assert_eq!(lparam, KERNEL_LPARAM);
    let packed = pack(&mut view, 96, 0x0083, 1, lparam, false).unwrap();
    assert_eq!(&packed.bytes[56..], &[5u8; 40][..]);
}

#[test]
fn output_buffers_start_empty() {
    let mut mem = Fake::default().with(LP, &[0xaa; 4096]);
    for message in [0x000d, 0x030c, 0x0148, 0x0189, 0x00b0, 0x00e3, 0x0140, 0x00b2, 0x0152] {
        let packed = pack(&mut mem, 16, message, 4, LP, false).unwrap();
        assert_eq!(packed.bytes, vec![0u8; 16], "message {message:#x}");
    }
}

#[test]
fn getline_carries_only_its_capacity_word() {
    let mut mem = Fake::default().with(LP, &[3, 0, 0xaa, 0xaa, 0xaa, 0xaa]);
    assert_eq!(pack(&mut mem, 6, 0x00c4, 0, LP, false).unwrap().bytes, vec![3, 0, 0, 0, 0, 0]);
}

#[test]
fn plain_records_copy_whole() {
    let record: Vec<u8> = (0..40u8).collect();
    let mut mem = Fake::default().with(LP, &record);
    assert_eq!(pack(&mut mem, 40, 0x0046, 0, LP, false).unwrap().bytes, record);
    assert_eq!(pack(&mut Fake::default(), 40, 0x0046, 0, LP, false), None, "unreadable record faults");
    assert!(pack(&mut Fake::default(), 0, 0x0010, 0, LP, false).unwrap().bytes.is_empty());
}

#[test]
fn copydata_inline_null_and_extra() {
    let mut record = vec![0u8; 24];
    set64(&mut record, 0, 0x1234);
    set32(&mut record, 8, 3);
    set64(&mut record, 16, DATA);
    let mut mem = Fake::default().with(LP, &record).with(DATA, b"xyz");
    let packed = pack(&mut mem, 27, 0x004a, 0, LP, false).unwrap();
    assert_eq!(&packed.bytes[..24], &record[..]);
    assert_eq!(&packed.bytes[24..], b"xyz");
    assert_eq!(packed.extra, None);

    set64(&mut record, 16, 0);
    let mut mem = Fake::default().with(LP, &record);
    let packed = pack(&mut mem, 27, 0x004a, 0, LP, false).unwrap();
    assert_eq!(&packed.bytes[24..], &[0, 0, 0], "null data carries nothing");

    set64(&mut record, 16, DATA);
    set32(&mut record, 8, 4096);
    let mut mem = Fake::default().with(LP, &record);
    let mut packed = pack(&mut mem, 24, 0x004a, 0, LP, false).unwrap();
    assert_eq!(packed.extra, Some(Extra { source: DATA, len: 4096 }));
    place_extra(&mut packed, Some(0x7000_0000));
    assert_eq!(u64_at(&packed.bytes, 16), 0x7000_0000);
    place_extra(&mut packed, None);
    assert_eq!((u64_at(&packed.bytes, 16), u32_at(&packed.bytes, 8)), (0, 0), "a failed copy carries no data");
}
