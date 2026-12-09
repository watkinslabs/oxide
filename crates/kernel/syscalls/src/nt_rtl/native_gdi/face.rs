//! Realization of one face through the font backend: the one way a kernel
//! reader obtains a face's text metrics and advances. A face is realized
//! before any of its metrics are read; a face the backend cannot realize has
//! none, and its reader fails the way a call fails on an unrealizable font.
use syscall::nt_native_gdi as abi;

/// The realization of one face: the kept one, or else the backend's answer,
/// kept for every later reader. `None` when the backend could not realize it.
/// # C: O(REALIZED_FACES), plus one backend round trip on first use
/// # Sleeps: yes, on first use; # Ctx: NT syscall work fn, no lock held
pub(crate) fn realize_face(font: ipc::win32_gdi::Font) -> Option<ipc::win32_gdi::FaceCells> {
    if let Some(cells) = ipc::win32_gdi::realized_face(font) { return Some(cells); }
    let request = abi::QueryRequest { version: abi::VERSION, size: core::mem::size_of::<abi::QueryRequest>() as u32,
        dc: 0, kind: abi::QUERY_FACE_CELLS, flags: 0, height: font.height, width: font.width,
        weight: font.weight, italic: font.italic as u32, first: 0, count: 0, input: 0, output: 0,
        table: 0, offset: 0, capacity: abi::FACE_CELL_BYTES, reserved: 0, aux: 0, value: 0, aux_bytes: 0, reserved2: 0,
        face: font.face };
    super::query::begin_query_checked(request)?;
    ipc::win32_gdi::realized_face(font)
}

/// Cells the profile's menu face measures every menu with, realized first.
/// # C: O(N_cells), plus one backend round trip on first use
/// # Sleeps: yes, on first use; # Ctx: NT syscall work fn, no lock held
pub(crate) fn menu_metrics_for_current() -> Option<ipc::win32_gdi::MenuMetrics> {
    realize_face(ipc::win32_gdi::menu_font()?).map(ipc::win32_gdi::MenuMetrics::from_face)
}

/// Dialog base units at the default density: the character size of the face
/// a screen device context selects, realized first. # C: O(N_cells), plus one
/// backend round trip on first use
/// # Sleeps: yes, on first use; # Ctx: NT syscall work fn, no lock held
pub(crate) fn dialog_char_size() -> Option<(i32, i32)> {
    realize_face(ipc::win32_gdi::screen_dc_font()?).map(|cells| cells.char_size())
}

/// Take one answer into the realized-face table. The face is the one the
/// request named, so an answer is kept against that face and no other.
/// # C: O(N_cells)
pub(crate) fn publish(request: &abi::QueryRequest, bytes: &[u8]) -> bool {
    let font = ipc::win32_gdi::Font { height: request.height, width: request.width,
        weight: request.weight, italic: request.italic != 0, face: request.face };
    let Some(cells) = ipc::win32_gdi::cells_from_answer(bytes) else { return false; };
    ipc::win32_gdi::publish_realized_face(font, cells);
    true
}
