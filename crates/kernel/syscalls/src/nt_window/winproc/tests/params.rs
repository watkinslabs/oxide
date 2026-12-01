use super::support::*;
use super::super::params::*;
use super::super::{CallKind, CharMapping, MessageType};

fn base(ansi: bool, ansi_dst: bool) -> Params { Params { func: 0x1000, ansi, ansi_dst, ..Params::default() } }

#[test]
fn header_matches_the_64_bit_layout() {
    let params = Params { func: 1, hwnd: 2, msg: 3, wparam: 4, lparam: 5, ansi: true, ansi_dst: false,
        mapping: CharMapping::RecvMessage as u32, dpi_context: 0x6010, proc_a: 6, proc_w: 7 };
    let bytes = encode(&params);
    assert_eq!(bytes.len(), 72);
    for (at, value) in [(0, 1), (8, 2), (24, 4), (32, 5), (56, 6), (64, 7)] { assert_eq!(u64_at(&bytes, at), value); }
    for (at, value) in [(16, 3), (40, 1), (44, 0), (48, 3), (52, 0x6010)] { assert_eq!(u32_at(&bytes, at), value); }
}

#[test]
fn packed_data_follows_at_the_next_16_byte_offset() {
    let params = base(false, false);
    assert_eq!(payload(&params, &[]).unwrap().len(), 72);
    let bytes = payload(&params, &[0xee; 5]).unwrap();
    assert_eq!(bytes.len(), 85);
    assert_eq!(&bytes[72..80], &[0; 8]);
    assert_eq!(&bytes[80..], &[0xee; 5]);
}

#[test]
fn address_procedures_call_the_word_itself() {
    let mut params = base(true, false);
    resolve_procs(&mut params, Proc::Address, true);
    assert_eq!((params.proc_a, params.proc_w, params.ansi_dst), (0x1000, 0x1000, false));
}

#[test]
fn table_entries_choose_the_callers_flavour_when_fixed_up() {
    for (ansi, entry, fixup, dst_in, expect) in [
        (true, (0xa, 0xb), true, false, (0xa, 0xb, true)),
        (false, (0xa, 0xb), true, true, (0xa, 0xb, false)),
        (true, (0, 0xb), true, true, (0x1000, 0xb, false)),
        (false, (0xa, 0), true, false, (0xa, 0x1000, true)),
        (true, (0xa, 0xb), false, false, (0xa, 0xb, false)),
    ] {
        let mut params = base(ansi, dst_in);
        resolve_procs(&mut params, Proc::Entry { ansi: entry.0, unicode: entry.1 }, fixup);
        assert_eq!((params.proc_a, params.proc_w, params.ansi_dst), expect, "ansi {ansi} entry {entry:?} fixup {fixup}");
    }
    let mut params = base(false, false);
    resolve_procs(&mut params, Proc::Proc16, true);
    assert_eq!((params.proc_a, params.proc_w), (ipc::win32_window::WINPROC_PROC16, ipc::win32_window::WINPROC_PROC16));
}

#[test]
fn reply_splits_the_result_from_the_record() {
    let mut reply = 0x55u64.to_le_bytes().to_vec();
    reply.extend_from_slice(&[1, 2, 3]);
    assert_eq!(split_reply(0, &reply), (0x55, &[1u8, 2, 3][..]));
    assert_eq!(split_reply(0xc000_0001, &reply), (0, &[][..]), "a failed callback answers 0");
    assert_eq!(split_reply(0, &reply[..7]), (0, &[][..]), "a short reply answers 0");
}

#[test]
fn recursion_admits_64_nested_levels_past_the_first() {
    assert!(admit_winproc(0));
    assert!(admit_winproc(64));
    assert!(!admit_winproc(65));
}

#[test]
fn records_pack_ansi_only_for_ansi_sends_to_ansi_windows() {
    let kind = |message, ansi_dst| CallKind { message, same_thread: true, mapping: CharMapping::SendMessage, ansi_dst };
    assert!(pack_ansi(&kind(MessageType::Ascii, true)));
    assert!(!pack_ansi(&kind(MessageType::Unicode, true)));
    assert!(!pack_ansi(&kind(MessageType::Ascii, false)));
    assert!(!pack_ansi(&kind(MessageType::OtherProcess, true)));
}

#[test]
fn call_window_proc_resolves_a_handle_and_carries_the_window_context() {
    // A table handle hands the client both flavours and the caller's flavour
    // as destination; the context is the window's, not the calling thread's.
    let handle = ipc::win32_window::make_winproc(20);
    let params = call_window_proc_header(handle, 7, 0x0f, 1, 2, true, Proc::Entry { ansi: 0xa, unicode: 0xb }, 0x12).unwrap();
    assert_eq!((params.proc_a, params.proc_w, params.ansi, params.ansi_dst), (0xa, 0xb, true, true));
    assert_eq!((params.mapping, params.dpi_context), (CharMapping::CallWindowProc as u32, 0x12));
    let unicode_only = call_window_proc_header(handle, 7, 0x0f, 1, 2, true, Proc::Entry { ansi: 0, unicode: 0xb }, 0).unwrap();
    assert_eq!((unicode_only.proc_a, unicode_only.proc_w, unicode_only.ansi_dst), (handle, 0xb, false));
    let address = call_window_proc_header(0x1000, 7, 0x0f, 1, 2, false, Proc::Address, 0x6010).unwrap();
    assert_eq!((address.proc_a, address.proc_w), (0x1000, 0x1000));
    assert_eq!(call_window_proc_header(0, 7, 0x0f, 1, 2, false, Proc::Address, 0x6010), None, "a null procedure fills nothing");
}
