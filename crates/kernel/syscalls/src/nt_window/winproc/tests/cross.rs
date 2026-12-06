use super::support::*;
use super::super::cross::{marshal, refused, unmarshal, Marshal};
use super::super::uapi::*;

const LP: u64 = 0x10_0000;
const DATA: u64 = 0x20_0000;

#[test]
fn a_value_message_travels_unpacked() {
    let mut mem = Fake::default();
    // A registered message (and any WM_USER-range one) carries values only.
    assert_eq!(marshal(&mut mem, 0xc123, 7, 0xdead_beef, false, |_| 0), Ok(Marshal::Plain));
}

#[test]
fn a_text_getter_carries_an_empty_buffer_and_copies_the_reply_back() {
    let mut mem = Fake::default().with(LP, &[0xffu8; 64]);
    let Ok(Marshal::Packed(packed)) = marshal(&mut mem, WM_GETTEXT, 32, LP, false, |_| 0) else { panic!("getter packs") };
    assert_eq!(packed.reply, 64, "wParam characters of two bytes");
    assert!(packed.bytes.len() >= 64 && packed.bytes.iter().all(|byte| *byte == 0), "nothing of the sender travels");
    // The receiver wrote its text into its copy; the sender's buffer gets it, terminator included.
    let mut reply = packed.bytes.clone();
    let text = wide("hello pad");
    reply[..text.len()].copy_from_slice(&text);
    assert!(unmarshal(&mut mem, &packed, &mut reply, 9, WM_GETTEXT, 32, LP));
    assert_eq!(&mem.bytes(LP)[..text.len()], &text[..]);
    assert_eq!(mem.bytes(LP)[text.len()], 0xff, "only the string travels back");
}

#[test]
fn a_string_input_travels_inline_for_another_process() {
    let text = wide("title");
    let mut mem = Fake::default().with(LP, &text);
    let Ok(Marshal::Packed(packed)) = marshal(&mut mem, WM_SETTEXT, 0, LP, false, |_| 0) else { panic!("string packs") };
    assert_eq!(packed.bytes, text);
}

#[test]
fn copydata_carries_small_data_inline_and_large_data_apart() {
    let mut record = vec![0u8; COPYDATASTRUCT_BYTES];
    set32(&mut record, COPYDATA_CB_DATA, 4);
    set64(&mut record, COPYDATA_LP_DATA, DATA);
    let mut mem = Fake::default().with(LP, &record).with(DATA, &[1, 2, 3, 4]);
    let Ok(Marshal::Packed(packed)) = marshal(&mut mem, WM_COPYDATA, 0, LP, false, |_| 0) else { panic!("copydata packs") };
    assert_eq!(&packed.bytes[COPYDATASTRUCT_BYTES..], &[1, 2, 3, 4]);
    assert_eq!(packed.extra, None);
    let big = vec![7u8; COPYDATA_INLINE_MAX as usize + 1];
    set32(&mut record, COPYDATA_CB_DATA, big.len() as u32);
    let mut mem = Fake::default().with(LP, &record).with(DATA, &big);
    let Ok(Marshal::Packed(packed)) = marshal(&mut mem, WM_COPYDATA, 0, LP, false, |_| 0) else { panic!("copydata packs") };
    assert_eq!(packed.extra.as_deref(), Some(&big[..]), "the payload is read from the sender, not addressed in it");
}

#[test]
fn handle_and_pointer_messages_are_refused() {
    for (message, wparam) in [(WM_NOTIFY, 0), (WM_SETFONT, 0), (WM_GETICON, 0), (WM_CTLCOLOREDIT_FOR_TEST, 0), (WM_PRINTCLIENT, 0),
        (WM_NCPAINT, 2), (WM_PAINT, 1)] {
        assert!(refused(message, wparam), "message {message:#x}");
        assert_eq!(marshal(&mut Fake::default(), message, wparam, 0, false, |_| 0), Err(()));
    }
    assert!(!refused(WM_NCPAINT, 1) && !refused(WM_PAINT, 0));
}
const WM_CTLCOLOREDIT_FOR_TEST: u32 = 0x0133;

#[test]
fn a_record_the_sender_cannot_read_refuses_the_send() {
    assert_eq!(marshal(&mut Fake::default(), WM_SETTEXT, 0, LP, false, |_| 0), Err(()));
}
