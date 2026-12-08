//! Shared brush field codec; emits only the owned four bytes, never a DC mirror.
use syscall::nt_gdi_client as abi;

pub(crate) fn snapshot(bytes: &[u8; abi::DC_ATTR_SIZE]) -> Result<(u32, u32), abi::Error> {
    let offset = abi::dc::BRUSH_COLOR;
    let raw = u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]]);
    Ok((raw, abi::colorref_to_xrgb(raw)?))
}

/// Colours and MM_TEXT translation of one pattern fill; the record decode owns
/// which transforms are admitted. # C: O(1)
pub(crate) fn fill(bytes: &[u8; abi::DC_ATTR_SIZE], dc: u32) -> Result<(ipc::win32_gdi::SharedDcColors, (i64, i64)), abi::Error> {
    let (text, brush, origin) = abi::decode_fill(bytes, dc)?;
    Ok((ipc::win32_gdi::SharedDcColors { brush, text: text.foreground, background: text.background,
        background_mode: text.background_mode, brush_origin: abi::brush_origin(bytes) }, origin))
}

pub(crate) fn replacement(bytes: &[u8; abi::DC_ATTR_SIZE], color: u32) -> Result<(u32, [u8; 4]), abi::Error> {
    let (old, _) = snapshot(bytes)?;
    abi::colorref_to_xrgb(color)?;
    Ok((old, color.to_le_bytes()))
}

#[cfg(test)]
#[path = "tests/shared.rs"]
mod tests;
