//! `win_proc_params`: the call header the client's window-procedure callback
//! receives, the procedure flavours it chooses between, and its reply.
use alloc::vec::Vec;
use super::memory::put;
use super::uapi::*;

/// What a window's procedure word names in the process procedure table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Proc {
    /// A procedure address, not a table handle.
    Address,
    /// A 16-bit procedure the client thunks.
    Proc16,
    /// A table entry with its ANSI and Unicode procedures; zero is absent.
    Entry { ansi: u64, unicode: u64 },
}

/// One procedure call's header fields.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Params {
    pub func: u64, pub hwnd: u64, pub msg: u32, pub wparam: u64, pub lparam: u64,
    pub ansi: bool, pub ansi_dst: bool, pub mapping: u32, pub dpi_context: u32,
    pub proc_a: u64, pub proc_w: u64,
}

/// Resolve both flavours of `params.func`. With `fixup`, a table entry also
/// decides whether the destination is ANSI: the flavour matching the
/// caller's own encoding wins, otherwise the one present. A missing flavour
/// falls back to the word itself. # C: O(1)
pub(crate) fn resolve_procs(params: &mut Params, proc: Proc, fixup: bool) {
    let (mut a, mut w) = match proc {
        Proc::Address => (0, 0),
        Proc::Proc16 => (ipc::win32_window::WINPROC_PROC16, ipc::win32_window::WINPROC_PROC16),
        Proc::Entry { ansi, unicode } => {
            if fixup {
                let (mine, other, mine_is_ansi) = if params.ansi { (ansi, unicode, true) } else { (unicode, ansi, false) };
                if mine != 0 { params.ansi_dst = mine_is_ansi; } else if other != 0 { params.ansi_dst = !mine_is_ansi; }
            }
            (ansi, unicode)
        }
    };
    if a == 0 { a = params.func; }
    if w == 0 { w = params.func; }
    (params.proc_a, params.proc_w) = (a, w);
}

/// The header `NtUserCallWindowProc` fills for a procedure word the caller
/// holds: no header for a null procedure; both flavours resolved, with the
/// destination flavour fixed up from the table entry; the DPI context of the
/// window named, zero for none. # C: O(1)
pub(crate) fn call_window_proc_header(func: u64, hwnd: u64, msg: u32, wparam: u64, lparam: u64, ansi: bool,
    proc: Proc, dpi_context: u32) -> Option<Params> {
    if func == 0 { return None; }
    let mut params = Params { func, hwnd, msg, wparam, lparam, ansi, ansi_dst: ansi,
        mapping: CharMapping::CallWindowProc as u32, dpi_context, ..Params::default() };
    resolve_procs(&mut params, proc, true);
    Some(params)
}

/// The 64-bit header image. # C: O(1)
pub(crate) fn encode(params: &Params) -> [u8; WIN_PROC_BYTES] {
    let mut bytes = [0u8; WIN_PROC_BYTES];
    for (at, value) in [(WIN_PROC_FUNC, params.func), (WIN_PROC_HWND, params.hwnd), (WIN_PROC_WPARAM, params.wparam),
        (WIN_PROC_LPARAM, params.lparam), (WIN_PROC_PROCA, params.proc_a), (WIN_PROC_PROCW, params.proc_w)] {
        put(&mut bytes, at, &value.to_le_bytes());
    }
    for (at, value) in [(WIN_PROC_MSG, params.msg), (WIN_PROC_ANSI, params.ansi as u32),
        (WIN_PROC_ANSI_DST, params.ansi_dst as u32), (WIN_PROC_MAPPING, params.mapping),
        (WIN_PROC_DPI_CONTEXT, params.dpi_context)] {
        put(&mut bytes, at, &value.to_le_bytes());
    }
    bytes
}

/// Round up to the packed-data alignment. # C: O(1)
pub(crate) const fn align(offset: usize) -> usize { (offset + PACK_ALIGN - 1) & !(PACK_ALIGN - 1) }

/// The callback payload: header alone, or header then the packed record at
/// the next aligned offset — the receiver finds it there by the payload
/// length. # C: O(packed)
pub(crate) fn payload(params: &Params, packed: &[u8]) -> Option<Vec<u8>> {
    let offset = if packed.is_empty() { WIN_PROC_BYTES } else { align(WIN_PROC_BYTES) };
    let len = offset.checked_add(packed.len())?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).ok()?;
    bytes.resize(len, 0);
    bytes[..WIN_PROC_BYTES].copy_from_slice(&encode(params));
    bytes[offset..].copy_from_slice(packed);
    Some(bytes)
}

/// Split one callback reply: the leading LRESULT, then the client's copy of
/// the packed record. A failed callback or a reply shorter than an LRESULT
/// answers 0 with nothing to copy back. # C: O(1)
pub(crate) fn split_reply(status: u32, reply: &[u8]) -> (u64, &[u8]) {
    if status != 0 || reply.len() < LRESULT_BYTES { return (0, &[]); }
    (u64::from_le_bytes(reply[..LRESULT_BYTES].try_into().expect("eight bytes")), &reply[LRESULT_BYTES..])
}

/// Whether one more nested procedure call is admitted at `depth`. # C: O(1)
pub(crate) const fn admit_winproc(depth: u32) -> bool { depth <= MAX_WINPROC_RECURSION }

/// Encoding the record is packed in: ANSI only for an ANSI destination of an
/// ANSI-sent message. # C: O(1)
pub(crate) fn pack_ansi(kind: &super::CallKind) -> bool { kind.ansi_dst && kind.message == MessageType::Ascii }
