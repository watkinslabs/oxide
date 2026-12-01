use super::support::*;
use super::super::size::{message_size, Sizes, MAX_PACKED_BYTES};

const LP: u64 = 0x10_0000;
const NAME: u64 = 0x20_0000;
const CLASS: u64 = 0x30_0000;

fn size(mem: &mut Fake, message: u32, wparam: u64, lparam: u64, other: bool, ansi: bool) -> Option<Sizes> {
    message_size(mem, message, wparam, lparam, other, ansi, |_| panic!("no measuring message expected"))
}
fn same(bytes: usize) -> Option<Sizes> { Some(Sizes { packed: bytes, reply: bytes }) }

#[test]
fn fixed_records_have_their_64_bit_sizes() {
    let mut mem = Fake::default();
    for (message, bytes) in [(0x0024, 40), (0x002b, 64), (0x002c, 32), (0x002d, 32), (0x0039, 56), (0x0046, 40),
        (0x0047, 40), (0x0053, 40), (0x007c, 8), (0x007d, 8), (0x00e9, 28), (0x00ea, 28), (0x00eb, 60),
        (0x00b0, 8), (0x00e3, 8), (0x0140, 8), (0x0214, 16), (0x0216, 16), (0x00b2, 16), (0x0198, 16),
        (0x0152, 16), (0x00b3, 16), (0x00b4, 16), (0x0213, 24), (0x0164, 64)] {
        assert_eq!(size(&mut mem, message, 0, LP, false, false), same(bytes), "message {message:#x}");
    }
    assert_eq!(size(&mut mem, 0x0010, 0, LP, false, false), same(0), "plain message packs nothing");
}

#[test]
fn create_counts_string_fields_but_not_ordinals() {
    let mut record = vec![0u8; 80];
    set64(&mut record, 56, NAME);
    set64(&mut record, 64, CLASS);
    let mut mem = Fake::default().with(LP, &record).with(NAME, &wide("Title")).with(CLASS, b"cls\0");
    assert_eq!(size(&mut mem, 0x0001, 0, LP, false, false), None, "unterminated wide class faults");
    let mut mem = Fake::default().with(LP, &record).with(NAME, &wide("Title")).with(CLASS, &wide("cls"));
    assert_eq!(size(&mut mem, 0x0081, 0, LP, false, false), same(80 + 12 + 8));
    set64(&mut record, 64, 0xc001);
    let mut mem = Fake::default().with(LP, &record).with(NAME, b"Title\0");
    assert_eq!(size(&mut mem, 0x0001, 0, LP, false, true), same(80 + 6), "ANSI name, atom class");
}

#[test]
fn mdi_create_counts_class_then_title() {
    let mut record = vec![0u8; 56];
    set64(&mut record, 0, CLASS);
    set64(&mut record, 8, NAME);
    let mut mem = Fake::default().with(LP, &record).with(CLASS, &wide("c")).with(NAME, &wide("tt"));
    assert_eq!(size(&mut mem, 0x0220, 0, LP, false, false), same(56 + 4 + 6));
}

#[test]
fn nccalcsize_depends_on_wparam() {
    let mut mem = Fake::default();
    assert_eq!(size(&mut mem, 0x0083, 1, LP, false, false), same(96));
    assert_eq!(size(&mut mem, 0x0083, 0, LP, false, false), same(16));
}

#[test]
fn text_getters_reply_what_was_asked_in_a_buffer_of_at_least_2048() {
    let mut mem = Fake::default();
    assert_eq!(size(&mut mem, 0x000d, 10, LP, false, false), Some(Sizes { packed: 2048, reply: 20 }));
    assert_eq!(size(&mut mem, 0x000d, 10, LP, false, true), Some(Sizes { packed: 2048, reply: 10 }));
    assert_eq!(size(&mut mem, 0x030c, 3000, LP, false, false), Some(Sizes { packed: 6000, reply: 6000 }));
    assert_eq!(size(&mut mem, 0x000d, MAX_PACKED_BYTES as u64, LP, false, false), None, "oversized request refused");
}

#[test]
fn string_inputs_travel_only_to_another_process() {
    let mut mem = Fake::default().with(LP, &wide("abc"));
    for message in [0x001a, 0x000c, 0x001b, 0x0145, 0x018d, 0x0196, 0x00c2, 0x0143, 0x014a, 0x014c, 0x0158,
        0x014d, 0x0180, 0x0181, 0x018f, 0x01a2, 0x018c] {
        assert_eq!(size(&mut mem, message, 0, LP, false, false), same(0), "{message:#x} same process");
        assert_eq!(size(&mut mem, message, 0, LP, true, false), same(8), "{message:#x} other process");
        assert_eq!(size(&mut mem, message, 0, 0, true, false), same(0), "{message:#x} null string");
    }
}

#[test]
fn copydata_inlines_up_to_2048_bytes() {
    let mut record = vec![0u8; 24];
    for (data, bytes) in [(0u32, 24), (2048, 24 + 2048), (2049, 24)] {
        set32(&mut record, 8, data);
        let mut mem = Fake::default().with(LP, &record);
        assert_eq!(size(&mut mem, 0x004a, 0, LP, false, false), same(bytes), "cbData {data}");
    }
    assert_eq!(size(&mut Fake::default(), 0x004a, 0, LP, false, false), None, "unreadable record faults");
}

#[test]
fn optional_records_follow_lparam() {
    let mut mem = Fake::default();
    assert_eq!(size(&mut mem, 0x0087, 0, LP, false, false), same(48));
    assert_eq!(size(&mut mem, 0x0087, 0, 0, false, false), same(0));
    assert_eq!(size(&mut mem, 0x0229, 0, LP, false, false), same(4));
    assert_eq!(size(&mut mem, 0x0229, 0, 0, false, false), same(0));
}

#[test]
fn getline_capacity_word_sets_the_buffer() {
    let mut mem = Fake::default().with(LP, &7u16.to_le_bytes());
    assert_eq!(size(&mut mem, 0x00c4, 0, LP, false, false), same(14));
    assert_eq!(size(&mut mem, 0x00c4, 0, LP, false, true), same(7));
    let mut mem = Fake::default().with(LP, &0u16.to_le_bytes());
    assert_eq!(size(&mut mem, 0x00c4, 0, LP, false, false), same(2), "at least the capacity word");
}

#[test]
fn uint_arrays_scale_with_wparam() {
    let mut mem = Fake::default();
    for message in [0x00cb, 0x0192, 0x0191] { assert_eq!(size(&mut mem, message, 5, LP, false, false), same(20)); }
}

#[test]
fn device_broadcast_uses_its_header_size() {
    let mut mem = Fake::default().with(LP, &[0x20, 0, 0, 0]);
    assert_eq!(size(&mut mem, 0x0219, 0x8000, LP, false, false), same(0x20));
    assert_eq!(size(&mut mem, 0x0219, 0x0007, LP, false, false), same(0), "no header without the flag");
}

#[test]
fn list_text_measures_through_the_length_message() {
    let mut mem = Fake::default();
    for (message, measure) in [(0x0148u32, 0x0149u32), (0x0189, 0x018a)] {
        let mut asked = None;
        let got = message_size(&mut mem, message, 3, LP, false, false, |len| { asked = Some(len); 4000 });
        assert_eq!(asked, Some(measure));
        assert_eq!(got, Some(Sizes { packed: 8002, reply: 8002 }));
        let got = message_size(&mut mem, message, 3, LP, false, true, |_| 5);
        assert_eq!(got, Some(Sizes { packed: 2048, reply: 6 }));
        let got = message_size(&mut mem, message, 3, LP, false, false, |_| u64::MAX);
        assert_eq!(got, Some(Sizes { packed: 2048, reply: 0 }), "an error length leaves an empty reply");
    }
}
