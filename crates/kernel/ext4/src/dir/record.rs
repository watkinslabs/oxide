// ext4 directory entry parser (on-disk `ext4_dir_entry_2` layout).
// Entries are variable-length; each
// header is 8 bytes followed by the name (no terminator),
// padded to a 4-byte boundary. The entire entry MUST fit
// inside one filesystem block — rec_len bridges to the next
// entry. The last entry's rec_len consumes the rest of the
// block.

/// Errors decoded from `next_entry` / `insert` / `remove`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum DirError {
    /// Buffer ran out before a full 8-byte header was available.
    Short,
    /// `rec_len` was less than 8 (header) or not 4-byte aligned.
    BadRecLen,
    /// `rec_len` would run past `buf.len()`.
    Overrun,
    /// `name_len` exceeds `rec_len - 8`.
    BadNameLen,
    /// `insert`: no entry had enough trailing slack to fit a new
    /// entry of the requested size; caller must allocate a new
    /// directory data block.
    Full,
    /// `insert`: an active entry already has the requested name.
    Exists,
    /// `remove`: target name was not in the block.
    NotFound,
}

/// One directory entry decoded from a 4 KiB-or-larger block buffer.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DirEntry<'a> {
    pub inode:     u32,
    pub rec_len:   u16,
    pub name_len:  u8,
    pub file_type: u8,
    pub name:      &'a [u8],
}

/// Parse one entry at `buf[off..]`. Returns the decoded entry
/// and the offset of the next entry (`off + rec_len`). The
/// caller stops walking when `next_off == buf.len()` (block
/// boundary) or when `inode == 0` (deleted entry — present in
/// ext4, name still valid but should be skipped).
/// # C: O(1) per entry
pub fn next_entry<'a>(buf: &'a [u8], off: usize) -> Result<(DirEntry<'a>, usize), DirError> {
    if off + 8 > buf.len() {
        return Err(DirError::Short);
    }
    let inode    = u32::from_le_bytes([buf[off],   buf[off+1], buf[off+2], buf[off+3]]);
    let rec_len  = u16::from_le_bytes([buf[off+4], buf[off+5]]) as usize;
    let name_len = buf[off+6];
    let ftype    = buf[off+7];
    if rec_len < 8 || (rec_len & 3) != 0 {
        return Err(DirError::BadRecLen);
    }
    if off + rec_len > buf.len() {
        return Err(DirError::Overrun);
    }
    if (name_len as usize) > rec_len - 8 {
        return Err(DirError::BadNameLen);
    }
    let name_end = off + 8 + name_len as usize;
    let name = &buf[off + 8 .. name_end];
    Ok((
        DirEntry {
            inode,
            rec_len:  rec_len as u16,
            name_len,
            file_type: ftype,
            name,
        },
        off + rec_len,
    ))
}

/// Iterator-shape helper: yield every active entry (inode != 0)
/// in `buf` until the buffer ends. Skips deleted entries
/// silently. Returns the first decode error.
/// # C: O(N entries)
pub fn iter_active<'a, F>(buf: &'a [u8], mut f: F) -> Result<(), DirError>
where F: FnMut(&DirEntry<'a>) -> bool
{
    let mut off = 0usize;
    while off < buf.len() {
        let (e, next) = next_entry(buf, off)?;
        if e.inode != 0 {
            if !f(&e) { return Ok(()); }  // caller asked to stop
        }
        off = next;
    }
    Ok(())
}

/// Bytes consumed by an entry whose name has `name_len` bytes,
/// rounded up to 4-byte alignment per ext4 spec.
/// # C: O(1)
#[inline] pub fn entry_actual_len(name_len: u8) -> usize {
    (8 + name_len as usize + 3) & !3
}
