//! Packed-message sizing: how many lParam bytes travel with a procedure call
//! and how many reply bytes may be copied back.
use super::memory::{char_size, is_int_resource, read_string, read_u16, read_u32, read_u64, Memory};
use super::uapi::*;

/// Largest packed lParam one call carries; a larger request is refused, as
/// an allocation of that size would be. The payload lands on the client's
/// stack, whose reservation is far smaller.
pub(crate) const MAX_PACKED_BYTES: usize = 16 << 20;

/// Bytes packed after the call header, and the most reply bytes copied back.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Sizes { pub packed: usize, pub reply: usize }

/// How one message's lParam is sized.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Kind {
    /// lParam is a plain value; nothing travels.
    Plain,
    /// A record of fixed size.
    Fixed(usize),
    /// `CREATESTRUCT` plus its name and class strings.
    Create,
    /// `MDICREATESTRUCT` plus its class and title strings.
    MdiCreate,
    /// `NCCALCSIZE_PARAMS` + `WINDOWPOS` when wParam is set, else one `RECT`.
    NcCalcSize,
    /// A wParam-character output buffer, at least `MIN_STRING_BUFFER` bytes.
    TextGetter,
    /// A string the receiver reads; packed only for another process.
    StringIn,
    /// `COPYDATASTRUCT`, with its data inline when small.
    CopyData,
    /// A `MSG` when lParam is non-null.
    OptionalMsg,
    /// `EM_GETLINE`: the buffer whose first WORD is its capacity.
    GetLine,
    /// wParam UINTs.
    UintArray,
    /// One list item's text; `len` is the message that measures it.
    ListText { len: u32 },
    /// A BOOL when lParam is non-null.
    OptionalBool,
    /// A device broadcast whose header names its size.
    DeviceBroadcast,
}

/// The sizing class of one message. # C: O(1)
pub(crate) const fn kind(message: u32) -> Kind {
    match message {
        WM_NCCREATE | WM_CREATE => Kind::Create,
        WM_NCCALCSIZE => Kind::NcCalcSize,
        WM_GETTEXT | WM_ASKCBFORMATNAME => Kind::TextGetter,
        WM_WININICHANGE | WM_SETTEXT | WM_DEVMODECHANGE | CB_DIR | LB_DIR | LB_ADDFILE | EM_REPLACESEL |
        CB_ADDSTRING | CB_INSERTSTRING | CB_FINDSTRING | CB_FINDSTRINGEXACT | CB_SELECTSTRING |
        LB_ADDSTRING | LB_INSERTSTRING | LB_FINDSTRING | LB_FINDSTRINGEXACT | LB_SELECTSTRING => Kind::StringIn,
        WM_GETMINMAXINFO => Kind::Fixed(MINMAXINFO_BYTES),
        WM_DRAWITEM => Kind::Fixed(DRAWITEMSTRUCT_BYTES),
        WM_MEASUREITEM => Kind::Fixed(MEASUREITEMSTRUCT_BYTES),
        WM_DELETEITEM => Kind::Fixed(DELETEITEMSTRUCT_BYTES),
        WM_COMPAREITEM => Kind::Fixed(COMPAREITEMSTRUCT_BYTES),
        WM_WINDOWPOSCHANGING | WM_WINDOWPOSCHANGED => Kind::Fixed(WINDOWPOS_BYTES),
        WM_COPYDATA => Kind::CopyData,
        WM_HELP => Kind::Fixed(HELPINFO_BYTES),
        WM_STYLECHANGING | WM_STYLECHANGED => Kind::Fixed(STYLESTRUCT_BYTES),
        WM_GETDLGCODE => Kind::OptionalMsg,
        SBM_SETSCROLLINFO | SBM_GETSCROLLINFO => Kind::Fixed(SCROLLINFO_BYTES),
        SBM_GETSCROLLBARINFO => Kind::Fixed(SCROLLBARINFO_BYTES),
        EM_GETSEL | SBM_GETRANGE | CB_GETEDITSEL => Kind::Fixed(SELECTION_BYTES),
        WM_SIZING | WM_MOVING | EM_GETRECT | LB_GETITEMRECT | CB_GETDROPPEDCONTROLRECT | EM_SETRECT | EM_SETRECTNP => Kind::Fixed(RECT_BYTES),
        EM_GETLINE => Kind::GetLine,
        EM_SETTABSTOPS | LB_SETTABSTOPS | LB_GETSELITEMS => Kind::UintArray,
        CB_GETLBTEXT => Kind::ListText { len: CB_GETLBTEXTLEN },
        LB_GETTEXT => Kind::ListText { len: LB_GETTEXTLEN },
        WM_NEXTMENU => Kind::Fixed(MDINEXTMENU_BYTES),
        WM_MDICREATE => Kind::MdiCreate,
        CB_GETCOMBOBOXINFO => Kind::Fixed(COMBOBOXINFO_BYTES),
        WM_MDIGETACTIVE => Kind::OptionalBool,
        WM_DEVICECHANGE => Kind::DeviceBroadcast,
        _ => Kind::Plain,
    }
}

fn string_bytes(mem: &mut impl Memory, pointer: u64, ansi: bool) -> Option<usize> {
    if is_int_resource(pointer) { return Some(0); }
    read_string(mem, pointer, ansi).map(|bytes| bytes.len())
}

/// Two string fields of a record at `lparam`, each counted unless it holds a
/// resource ordinal. # C: O(strings)
fn record_strings(mem: &mut impl Memory, lparam: u64, fields: [usize; 2], ansi: bool) -> Option<usize> {
    let mut total = 0usize;
    for field in fields {
        let pointer = read_u64(mem, lparam.checked_add(field as u64)?)?;
        total = total.checked_add(string_bytes(mem, pointer, ansi)?)?;
    }
    Some(total)
}

/// Getter buffer: reply is what the caller asked for, the packed buffer at
/// least `MIN_STRING_BUFFER`. # C: O(1)
fn getter(reply: usize) -> Sizes { Sizes { packed: reply.max(MIN_STRING_BUFFER), reply } }

/// Size one message's lParam. `list_len` sends the measuring message of a
/// list-text getter to the same window and answers its result. `None` is a
/// fault reading the record, or a size past `MAX_PACKED_BYTES`.
/// # C: O(strings in the record)
pub(crate) fn message_size(mem: &mut impl Memory, message: u32, wparam: u64, lparam: u64, other_process: bool,
    ansi: bool, list_len: impl FnOnce(u32) -> u64) -> Option<Sizes> {
    let cs = char_size(ansi);
    let sizes = match kind(message) {
        Kind::Plain => Sizes::default(),
        Kind::Fixed(bytes) => Sizes { packed: bytes, reply: bytes },
        Kind::Create => {
            let bytes = CREATESTRUCT_BYTES.checked_add(record_strings(mem, lparam, [CREATESTRUCT_NAME, CREATESTRUCT_CLASS], ansi)?)?;
            Sizes { packed: bytes, reply: bytes }
        }
        Kind::MdiCreate => {
            let bytes = MDICREATESTRUCT_BYTES.checked_add(record_strings(mem, lparam, [MDICREATESTRUCT_CLASS, MDICREATESTRUCT_TITLE], ansi)?)?;
            Sizes { packed: bytes, reply: bytes }
        }
        Kind::NcCalcSize => {
            let bytes = if wparam != 0 { NCCALCSIZE_BYTES + WINDOWPOS_BYTES } else { RECT_BYTES };
            Sizes { packed: bytes, reply: bytes }
        }
        Kind::TextGetter => getter(wparam.wrapping_mul(cs as u64) as usize),
        Kind::StringIn => {
            let bytes = if other_process && lparam != 0 { read_string(mem, lparam, ansi)?.len() } else { 0 };
            Sizes { packed: bytes, reply: bytes }
        }
        Kind::CopyData => {
            let data = read_u32(mem, lparam.checked_add(COPYDATA_CB_DATA as u64)?)? as u64;
            let bytes = if data <= COPYDATA_INLINE_MAX { COPYDATASTRUCT_BYTES + data as usize } else { COPYDATASTRUCT_BYTES };
            Sizes { packed: bytes, reply: bytes }
        }
        Kind::OptionalMsg => { let bytes = if lparam != 0 { MSG_BYTES } else { 0 }; Sizes { packed: bytes, reply: bytes } }
        Kind::GetLine => {
            let bytes = (read_u16(mem, lparam)? as usize * cs).max(WORD_BYTES);
            Sizes { packed: bytes, reply: bytes }
        }
        Kind::UintArray => {
            let bytes = wparam.wrapping_mul(DWORD_BYTES as u64) as usize;
            Sizes { packed: bytes, reply: bytes }
        }
        // Counts multiply in the word size and wrap; the measured length is
        // a signed result, so an error (-1) yields an empty reply.
        Kind::ListText { len } => getter(list_len(len).wrapping_add(1).wrapping_mul(cs as u64) as usize),
        Kind::OptionalBool => { let bytes = if lparam != 0 { BOOL_BYTES } else { 0 }; Sizes { packed: bytes, reply: bytes } }
        Kind::DeviceBroadcast => {
            let bytes = if wparam & DEVICECHANGE_HAS_HEADER != 0 && lparam != 0 { read_u32(mem, lparam)? as usize } else { 0 };
            Sizes { packed: bytes, reply: bytes }
        }
    };
    (sizes.packed <= MAX_PACKED_BYTES).then_some(sizes)
}
