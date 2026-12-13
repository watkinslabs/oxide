//! GetDIBits writes only the requested header, color information and row band.
use super::*;

pub(super) fn get_dibits(dc: u64, bitmap: u64, start: u32, lines: u32, bits: u64, info: u64, usage: u32) -> u64 {
    let Ok(bitmap) = u32::try_from(bitmap) else { return 0; };
    if usage > ipc::win32_gdi::DIB_PAL_COLORS { return 0; }
    let Some(request) = read_info_block(info, None, true) else { return 0; };
    if !request.header.accepts_readback_buffer(bits != 0) { return 0; }
    let Some(palette) = u32::try_from(dc).ok().and_then(|dc| crate::nt_gdi::with_gdi(|state| state.dc_palette(dc)).ok()) else {
        const ERROR_INVALID_PARAMETER: u64 = 87;
        crate::nt_rtl::set_last_win32_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let size_image = match ipc::win32_gdi::dib_readback(&request.header, start, lines, bits != 0) {
        None => return 0,
        // No depth and no destination: the bitmap's own shape.
        Some(ipc::win32_gdi::DibReadback::Shape) => {
            let Ok(header) = crate::nt_gdi::with_gdi(|state| state.dib_query_header(bitmap)) else { return 0; };
            let mut bytes = [0u8; INFO_HEADER_BYTES as usize];
            let Some(len) = header.write_query(request.size, &mut bytes) else { return 0; };
            if uaccess::copy_to_user(info, &bytes[..len]).is_err() { return 0; }
            return header.height.unsigned_abs() as u64;
        }
        Some(ipc::win32_gdi::DibReadback::Size { size_image }) => Err(size_image),
        Some(ipc::win32_gdi::DibReadback::Rows { size_image }) => Ok(size_image),
    };
    // The object's own colour information, never the caller's, converts the
    // rows; it reaches the caller's block with or without a destination.
    let Ok(colors) = crate::nt_gdi::with_gdi(|state| state.dib_readback_colors(bitmap, &request.header, usage, palette)) else { return 0; };
    let size_image = match size_image {
        Err(size_image) => return u64::from(write_colors(info, &request, &colors, usage) && write_size(info, request.size, size_image)),
        Ok(size_image) => size_image,
    };
    let table = colors.table.as_deref().unwrap_or(&request.table);
    let masks = colors.masks.unwrap_or_else(|| ipc::win32_gdi::default_masks(u32::from(request.header.bit_count)));
    let requested = request.header.readback_lines(start, lines);
    let Some(len) = ipc::win32_gdi::dib_band_bytes(&request.header, requested) else { return 0; };
    if len > ipc::win32_gdi::MAX_BITMAP_BYTES as usize { return 0; }
    let mut out = Vec::new();
    if out.try_reserve(len).is_err() { return 0; }
    out.resize(len, 0);
    let Ok(rows) = crate::nt_gdi::with_gdi(|state| state.take_dib_rows(bitmap, &request.header, table,
        masks, &mut out, start, lines)) else { return 0; };
    // The band includes padding even when no source rows intersect it.
    if uaccess::copy_to_user(bits, &out).is_err() { return 0; }
    if !write_colors(info, &request, &colors, usage) || !write_size(info, request.size, size_image) { return 0; }
    u64::from(rows)
}

/// Hand the read-back colour information to the caller's block: a table after
/// the header, in the entry width the header shape uses, or three channel
/// masks at the info header's end, which a core header has no room for.
/// # C: O(table)
fn write_colors(info: u64, request: &Info, colors: &ipc::win32_gdi::ReadbackColors, usage: u32) -> bool {
    if let Some(table) = &colors.table {
        let core = request.size == CORE_HEADER_BYTES;
        let width = if usage == DIB_PAL_COLORS { PALETTE_INDEX_BYTES } else if core { RGBTRIPLE_BYTES } else { RGBQUAD_BYTES };
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(table.len() * width).is_err() { return false; }
        for (index, entry) in table.iter().enumerate() {
            if usage == DIB_PAL_COLORS {
                bytes.extend_from_slice(&(index as u16).to_le_bytes());
                continue;
            }
            bytes.extend_from_slice(&[entry.blue, entry.green, entry.red]);
            if !core { bytes.push(0); }
        }
        let at = request.header.info_layout(request.size, usage).table as u64;
        let Some(address) = info.checked_add(at) else { return false; };
        if uaccess::copy_to_user(address, &bytes).is_err() { return false; }
    }
    if let Some(masks) = colors.masks {
        if request.size == CORE_HEADER_BYTES { return true; }
        let mut bytes = [0u8; BITFIELD_BYTES];
        for (index, mask) in masks.iter().enumerate() { bytes[index * 4..index * 4 + 4].copy_from_slice(&mask.to_le_bytes()); }
        let Some(address) = info.checked_add(INFO_HEADER_BYTES as u64) else { return false; };
        if uaccess::copy_to_user(address, &bytes).is_err() { return false; }
    }
    true
}

/// A read-back with a depth rewrites the caller header's colour count and image
/// size; a core header has neither field. # C: O(1)
fn write_size(address: u64, header_size: u32, size_image: u32) -> bool {
    if header_size == CORE_HEADER_BYTES { return true; }
    uaccess::put_user_u32(address + INFO_CLR_USED_OFFSET, 0).is_ok()
        && uaccess::put_user_u32(address + INFO_SIZE_IMAGE_OFFSET, size_image).is_ok()
}
