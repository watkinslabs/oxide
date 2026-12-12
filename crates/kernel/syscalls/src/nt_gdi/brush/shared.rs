//! Shared brush field codec; emits only the owned four bytes, never a DC mirror.
use syscall::nt_gdi_client as abi;

/// Read and replace only the COLORREF. The destination DC owns resolution.
pub(crate) fn replacement(bytes: &[u8; abi::DC_ATTR_SIZE], color: u32) -> (u32, [u8; 4]) {
    let offset = abi::dc::BRUSH_COLOR;
    let raw = u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]]);
    (raw, color.to_le_bytes())
}

#[cfg(test)]
#[path = "tests/shared.rs"]
mod tests;
