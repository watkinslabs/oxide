//! Cross-process send marshalling: a message sent to another process's
//! window travels as the packed record the receiver's procedure callback
//! takes, built from the sender's memory; the reply comes back as the
//! callback's copy of that record and is copied into the sender's lParam.
use alloc::vec::Vec;
use super::memory::Memory;
use super::pack;
use super::size::message_size;
use super::uapi::*;

/// One message packed for another process.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Marshalled {
    /// The packed record, in the sender's encoding.
    pub bytes: Vec<u8>,
    /// Most reply bytes copied back.
    pub reply: usize,
    /// A large `WM_COPYDATA` payload the receiver places in its own memory.
    pub extra: Option<Vec<u8>>,
    /// The sender's encoding: the receiver's client converts as it does for
    /// an ANSI caller of its own.
    pub ansi: bool,
}

/// How one send reaches another process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Marshal {
    /// wParam and lParam are values; they travel as they are.
    Plain,
    /// lParam names a record; the record travels.
    Packed(Marshalled),
}

/// Messages whose parameters are handles or pointers only the sending
/// process can use: a send of one to another process fails. # C: O(1)
pub(crate) const fn refused(message: u32, wparam: u64) -> bool {
    match message {
        WM_NOTIFY => true,
        WM_NCPAINT => wparam > 1,
        WM_PAINT => wparam != 0,
        WM_SETFONT | WM_GETFONT | WM_ERASEBKGND | WM_ICONERASEBKGND | WM_PRINT | WM_PRINTCLIENT |
        WM_CTLCOLORMSGBOX..=WM_CTLCOLORSTATIC | WM_PAINTCLIPBOARD | WM_SIZECLIPBOARD |
        WM_GETICON | WM_SETICON | WM_QUERYDRAGICON | WM_QUERYPARKICON |
        WM_DROPOBJECT | WM_QUERYDROPOBJECT | WM_DRAGLOOP | WM_DRAGSELECT | WM_DRAGMOVE => true,
        _ => false,
    }
}

/// Pack one send for another process from the sender's memory. `list_len`
/// measures a list-text getter by sending its length message to the same
/// window. `Err` is a refused message or a fault reading the record.
/// # C: O(record)
pub(crate) fn marshal(mem: &mut impl Memory, message: u32, wparam: u64, lparam: u64, ansi: bool,
    list_len: impl FnOnce(u32) -> u64) -> Result<Marshal, ()> {
    if refused(message, wparam) { return Err(()); }
    let sizes = message_size(mem, message, wparam, lparam, true, ansi, list_len).ok_or(())?;
    if sizes.packed == 0 && sizes.reply == 0 { return Ok(Marshal::Plain); }
    let mut packed = pack::pack(mem, sizes.packed, message, wparam, lparam, ansi).ok_or(())?;
    let extra = match packed.extra.take() {
        None => None,
        Some(extra) => {
            let mut data = Vec::new();
            data.try_reserve_exact(extra.len).map_err(|_| ())?;
            data.resize(extra.len, 0);
            if !mem.read(extra.source, &mut data) { return Err(()); }
            Some(data)
        }
    };
    Ok(Marshal::Packed(Marshalled { bytes: packed.bytes, reply: sizes.reply, extra, ansi }))
}

/// Copy the receiver's reply back into the sender's lParam. `reply` is the
/// receiver's copy of the packed record. `false` reports a write that faulted.
/// # C: O(reply)
pub(crate) fn unmarshal(mem: &mut impl Memory, packed: &Marshalled, reply: &mut [u8], result: u64,
    message: u32, wparam: u64, lparam: u64) -> bool {
    let len = reply.len().min(packed.reply);
    super::result::copy_result(mem, &mut reply[..len], result, message, wparam, lparam, packed.ansi)
}
