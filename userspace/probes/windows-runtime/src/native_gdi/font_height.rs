//! Big-endian SFNT table directory reads for the face tables the queries
//! serialize; size selection belongs to the outline realization.

pub(crate) fn word(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?))
}
pub(crate) fn table<'a>(bytes: &'a [u8], tag: &[u8; 4]) -> Option<&'a [u8]> {
    let count = word(bytes, 4)? as usize;
    let directory = bytes.get(12..12usize.checked_add(count.checked_mul(16)?)?)?;
    for entry in directory.chunks_exact(16) {
        if &entry[..4] != tag { continue; }
        let offset = u32::from_be_bytes(entry[8..12].try_into().ok()?) as usize;
        let len = u32::from_be_bytes(entry[12..16].try_into().ok()?) as usize;
        return bytes.get(offset..offset.checked_add(len)?);
    }
    None
}

