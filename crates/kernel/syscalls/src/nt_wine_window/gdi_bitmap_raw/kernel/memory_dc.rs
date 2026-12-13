//! Native 64-bit D3DKMT create/destroy descriptors from d3dkmthk.h.
use alloc::vec::Vec;
use ipc::win32_gdi::{CallerPixels, GdiError, MemoryDcLayout, Rgb};

const INVALID_PARAMETER: u64 = 0xc000_000d;
const NO_MEMORY: u64 = 0xc000_0017;
const SUCCESS: u64 = 0;
const CREATE_INPUT: usize = 40;
const HANDLE_PAIR: usize = 16;
const ENTRY: usize = 4;

fn status(error: GdiError) -> u64 {
    if error == GdiError::HandleLimit { NO_MEMORY } else { INVALID_PARAMETER }
}

/// Read PALETTEENTRY values, ignoring flags. A null table requests the
/// default P8 palette. Direct formats never access the palette. # C: O(entries)
fn colors(address: u64, entries: usize) -> Result<Vec<Rgb>,GdiError> {
    let mut table = Vec::new();
    if address == 0 || entries == 0 { return Ok(table); }
    let mut bytes = [0u8;256 * ENTRY];
    let input = bytes.get_mut(..entries * ENTRY).ok_or(GdiError::InvalidDimensions)?;
    uaccess::copy_from_user(input,address).map_err(|_| GdiError::InvalidDimensions)?;
    table.try_reserve_exact(entries).map_err(|_| GdiError::HandleLimit)?;
    for color in input.chunks_exact(ENTRY) { table.push(Rgb { red: color[0], green: color[1], blue: color[2] }); }
    Ok(table)
}

pub(super) fn create(address: u64) -> u64 {
    let mut bytes = [0u8;CREATE_INPUT];
    let Some(out) = address.checked_add(CREATE_INPUT as u64) else { return INVALID_PARAMETER; };
    if address == 0 || uaccess::copy_from_user(&mut bytes,address).is_err() { return INVALID_PARAMETER; }
    let dword = |at: usize| u32::from_le_bytes([bytes[at],bytes[at+1],bytes[at+2],bytes[at+3]]);
    let pointer = |at: usize| u64::from(dword(at)) | (u64::from(dword(at+4)) << 32);
    let Some(layout) = MemoryDcLayout::new(dword(8),dword(12),dword(16),dword(20)) else { return INVALID_PARAMETER; };
    let Ok(device) = u32::try_from(pointer(24)) else { return INVALID_PARAMETER; };
    if device == 0 || pointer(0) == 0 { return INVALID_PARAMETER; }
    let table = match colors(pointer(32),layout.palette_entries()) { Ok(t) => t, Err(e) => return status(e) };
    let pixels = match CallerPixels::pin(pointer(0),layout.byte_len()) { Ok(p) => p, Err(e) => return status(e) };
    let result = crate::nt_gdi::create_memory_dc_for_current(device,layout,pixels,table,|dc,bitmap| {
        let mut pair = [0u8;HANDLE_PAIR];
        pair[..8].copy_from_slice(&u64::from(dc).to_le_bytes());
        pair[8..].copy_from_slice(&u64::from(bitmap).to_le_bytes());
        uaccess::copy_to_user(out,&pair).is_ok()
    });
    match result { Ok(()) => SUCCESS, Err(e) => status(e) }
}

pub(super) fn destroy(address: u64) -> u64 {
    let mut pair = [0u8;HANDLE_PAIR];
    if address == 0 || uaccess::copy_from_user(&mut pair,address).is_err() { return INVALID_PARAMETER; }
    let handle = |at: usize| u32::try_from(u64::from_le_bytes(pair[at..at+8].try_into().ok()?)).ok();
    let (Some(dc),Some(bitmap)) = (handle(0),handle(8)) else { return INVALID_PARAMETER; };
    match crate::nt_gdi::delete_with_for_current(|state| state.destroy_memory_dc(dc,bitmap)) {
        Ok(()) => SUCCESS, Err(_) => INVALID_PARAMETER,
    }
}
