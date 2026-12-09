//! Queries inspect the exact cached static resource used by RasterFont.
use super::native::font_height::{table, word};

pub(super) fn font_data(bytes: &[u8], tag: u32, offset: u32, capacity: u32, copy: bool) -> Option<(u32, Vec<u8>)> {
    let bytes = if tag == 0 { bytes } else { table(bytes, &tag.to_le_bytes())? };
    if bytes.is_empty() { return None; }
    let size = u32::try_from(bytes.len()).ok()?;
    if !copy || capacity == 0 { return Some((size, Vec::new())); }
    let count = capacity.min(size);
    let start = offset as usize;
    Some((count, bytes.get(start..start.checked_add(count as usize)?)?.to_vec()))
}

pub(super) fn default_character(bytes: &[u8]) -> Option<u16> {
    let os2 = table(bytes, b"OS/2")?;
    if word(os2, 0)? < 2 { Some(0) } else { word(os2, 90) }
}
