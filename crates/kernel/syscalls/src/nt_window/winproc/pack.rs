//! Packing: the lParam record copied after the call header, with string
//! pointers replaced by inline data the receiver rebinds.
use alloc::vec::Vec;
use super::memory::{is_int_resource, put, read_string, read_u64, u32_at, u64_at, Memory};
use super::uapi::*;

/// Data too large to travel inline, copied to a client allocation whose
/// address the packed record then names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Extra { pub source: u64, pub len: usize }

/// One packed lParam. `extra` asks the caller for a client copy of a large
/// `WM_COPYDATA` payload; `place_extra` records where it went.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Packed { pub bytes: Vec<u8>, pub extra: Option<Extra> }

fn zeroed(len: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).ok()?;
    bytes.resize(len, 0);
    Some(bytes)
}

/// Copy `len` record bytes from `lparam` to the front of `out`. # C: O(len)
fn copy_front(mem: &mut impl Memory, out: &mut [u8], lparam: u64, len: usize) -> Option<()> {
    mem.read(lparam, out.get_mut(..len)?).then_some(())
}

/// Append each named string field's text after the record, rewriting the
/// field to the inline marker. Resource ordinals stay as they are.
/// # C: O(strings)
fn inline_strings(mem: &mut impl Memory, out: &mut [u8], record: usize, fields: [usize; 2], ansi: bool) -> Option<()> {
    let mut at = record;
    for field in fields {
        let pointer = u64_at(out, field);
        if is_int_resource(pointer) { continue; }
        let text = read_string(mem, pointer, ansi)?;
        out.get_mut(at..at.checked_add(text.len())?)?.copy_from_slice(&text);
        at += text.len();
        put(out, field, &INLINE_POINTER.to_le_bytes());
    }
    Some(())
}

/// Pack one message's lParam into `size` bytes (from `message_size`).
/// Bytes the reference leaves unwritten are zero. `None` is a fault reading
/// the record, or a record that grew since it was sized.
/// # C: O(size)
pub(crate) fn pack(mem: &mut impl Memory, size: usize, message: u32, wparam: u64, lparam: u64, ansi: bool) -> Option<Packed> {
    let mut out = zeroed(size)?;
    if size == 0 { return Some(Packed { bytes: out, extra: None }); }
    let mut extra = None;
    let copy = match message {
        WM_NCCREATE | WM_CREATE => {
            copy_front(mem, &mut out, lparam, CREATESTRUCT_BYTES)?;
            inline_strings(mem, &mut out, CREATESTRUCT_BYTES, [CREATESTRUCT_NAME, CREATESTRUCT_CLASS], ansi)?;
            0
        }
        WM_MDICREATE => {
            copy_front(mem, &mut out, lparam, MDICREATESTRUCT_BYTES)?;
            inline_strings(mem, &mut out, MDICREATESTRUCT_BYTES, [MDICREATESTRUCT_CLASS, MDICREATESTRUCT_TITLE], ansi)?;
            0
        }
        WM_NCCALCSIZE if wparam != 0 => {
            let lppos = read_u64(mem, lparam.checked_add(NCCALCSIZE_LPPOS as u64)?)?;
            let pos = out.get_mut(NCCALCSIZE_BYTES..NCCALCSIZE_BYTES + WINDOWPOS_BYTES)?;
            if !mem.read(lppos, pos) { return None; }
            NCCALCSIZE_BYTES
        }
        // The output buffer starts empty; nothing of the caller's travels.
        WM_GETTEXT | WM_ASKCBFORMATNAME | CB_GETLBTEXT | LB_GETTEXT => 0,
        EM_GETSEL | SBM_GETRANGE | CB_GETEDITSEL | EM_GETRECT | CB_GETDROPPEDCONTROLRECT => 0,
        WM_COPYDATA => {
            copy_front(mem, &mut out, lparam, COPYDATASTRUCT_BYTES)?;
            let (data, len) = (u64_at(&out, COPYDATA_LP_DATA), u32_at(&out, COPYDATA_CB_DATA) as usize);
            if data != 0 && len as u64 <= COPYDATA_INLINE_MAX {
                let inline = out.get_mut(COPYDATASTRUCT_BYTES..COPYDATASTRUCT_BYTES.checked_add(len)?)?;
                if !mem.read(data, inline) { return None; }
            } else if data != 0 {
                extra = Some(Extra { source: data, len });
            }
            0
        }
        // Only the capacity WORD travels; the line comes back in the reply.
        EM_GETLINE => WORD_BYTES,
        _ => size,
    };
    if copy != 0 { copy_front(mem, &mut out, lparam, copy)?; }
    Some(Packed { bytes: out, extra })
}

/// Record where a large `WM_COPYDATA` payload was copied; `None` (the copy
/// could not be made) carries no data at all. # C: O(1)
pub(crate) fn place_extra(packed: &mut Packed, address: Option<u64>) {
    if packed.bytes.len() < COPYDATASTRUCT_BYTES { return; }
    match address {
        Some(address) => put(&mut packed.bytes, COPYDATA_LP_DATA, &address.to_le_bytes()),
        None => {
            put(&mut packed.bytes, COPYDATA_LP_DATA, &0u64.to_le_bytes());
            put(&mut packed.bytes, COPYDATA_CB_DATA, &0u32.to_le_bytes());
        }
    }
}
