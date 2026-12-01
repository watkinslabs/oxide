//! The advances of the menu face, fetched once from the font backend and kept
//! in kernel state.
//!
//! The face is measured once, before the first bar is laid out, and every
//! later measurement sums the stored advances without leaving the kernel.
use syscall::nt_native_gdi as abi;

/// Ask the font backend for the advances of one face; the answer is written
/// into kernel state, not into any caller buffer. `None` when the backend
/// could not be entered.
/// # C: O(1), fixed answer
pub(crate) fn begin_menu_cells(font: ipc::win32_gdi::Font) -> Option<u64> {
    let request = abi::QueryRequest { version: abi::VERSION, size: core::mem::size_of::<abi::QueryRequest>() as u32,
        dc: 0, kind: abi::QUERY_MENU_CELLS, flags: 0, height: font.height, width: font.width,
        weight: font.weight, italic: font.italic as u32, first: 0, count: 0, input: 0, output: 0,
        table: 0, offset: 0, capacity: abi::MENU_CELL_BYTES, reserved: 0, aux: 0, value: 0, aux_bytes: 0, reserved2: 0 };
    super::query::begin_query_checked(request)
}

/// Take one answer into the layout's own table. The face is the one the
/// request named, so an answer for a face nothing measures any more is kept
/// against that face and not against the live one. # C: O(N_cells)
pub(crate) fn publish(request: &abi::QueryRequest, bytes: &[u8]) -> bool {
    let font = ipc::win32_gdi::Font { height: request.height, width: request.width,
        weight: request.weight, italic: request.italic != 0 };
    let Some(cells) = ipc::win32_gdi::cells_from_answer(bytes) else { return false; };
    ipc::win32_gdi::publish_measured_cells(font, cells);
    true
}
