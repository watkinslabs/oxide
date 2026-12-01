//! Native user32 dispatch header publication: hwnd is written last, so a
//! client that sees a nonzero hwnd sees the whole header. The header itself
//! comes from the window-procedure header owner (`nt_window::winproc`).
pub(crate) const BYTES: usize = 72;
const HWND_OFFSET: usize = 8;
const HWND_END: usize = 16;
pub(crate) const SEND_MESSAGE: u64 = 0x02b1;
pub(crate) const GET_DISPATCH_PARAMS: u64 = 0x3001;

/// Publish one encoded header; `false` leaves hwnd zero. # C: O(1)
pub(crate) fn publish(pointer: u64, header: &[u8; BYTES], mut write: impl FnMut(u64, &[u8]) -> bool) -> bool {
    if pointer == 0 || pointer.checked_add(BYTES as u64).is_none() { return false; }
    write(pointer + HWND_OFFSET as u64, &[0; 8]) && write(pointer, &header[..HWND_OFFSET]) &&
        write(pointer + HWND_END as u64, &header[HWND_END..]) && write(pointer + HWND_OFFSET as u64, &header[HWND_OFFSET..HWND_END])
}

#[cfg(test)]
#[path = "tests/message_params.rs"]
mod tests;
