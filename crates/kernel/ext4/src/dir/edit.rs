use super::record::{entry_actual_len, DirError};

/// In-place insert a directory entry into a dir-block buffer.
/// Walks entries, finds the first whose trailing slack
/// (`rec_len - actual_len`) fits a new entry of size `need`, and
/// splits it: existing entry's rec_len shrinks to actual_len,
/// new entry takes the rest. Returns `DirError::Full` if no slot
/// has enough slack.
///
/// `name.len()` must be ≤ 255. Caller is responsible for
/// matching `file_type` to the child inode's mode.
/// # C: O(N entries)
pub fn insert(buf: &mut [u8], inode: u32, file_type: u8, name: &[u8])
    -> Result<(), DirError>
{
    insert_matching(buf, inode, file_type, name, |entry| entry == name)
}

/// Insert after rejecting any active entry accepted by `matches`. # C: O(N entries)
pub(crate) fn insert_matching<F>(buf: &mut [u8], inode: u32, file_type: u8, name: &[u8], mut matches: F)
    -> Result<(), DirError>
where F: FnMut(&[u8]) -> bool {
    if name.is_empty() || name.len() > 255 { return Err(DirError::BadNameLen); }
    let need = entry_actual_len(name.len() as u8);
    let mut off = 0usize;
    while off < buf.len() {
        let inode_e = u32::from_le_bytes([buf[off],   buf[off+1], buf[off+2], buf[off+3]]);
        let rec_len = u16::from_le_bytes([buf[off+4], buf[off+5]]) as usize;
        let name_len = buf[off+6];
        if rec_len < 8 || (rec_len & 3) != 0 || off + rec_len > buf.len() {
            return Err(DirError::BadRecLen);
        }
        if usize::from(name_len) > rec_len - 8 { return Err(DirError::BadNameLen); }
        if inode_e != 0 && matches(&buf[off + 8..off + 8 + usize::from(name_len)]) {
            return Err(DirError::Exists);
        }
        // Slack = portion of this entry's rec_len beyond what its
        // name actually needs (or the whole rec_len if deleted).
        let used = if inode_e == 0 { 0 } else { entry_actual_len(name_len) };
        let slack = rec_len - used;
        if slack >= need {
            // Shrink predecessor; place new entry in the tail.
            let new_rec = slack;
            let pred_rec = used;
            // For deleted entry (inode==0), used==0 → predecessor
            // rec_len shrinks to 0 which is invalid; in that case
            // overwrite the slot entirely.
            if used == 0 {
                write_entry(&mut buf[off..off+rec_len], inode, rec_len as u16, file_type, name);
            } else {
                buf[off+4..off+6].copy_from_slice(&(pred_rec as u16).to_le_bytes());
                let new_off = off + pred_rec;
                write_entry(&mut buf[new_off..new_off + new_rec], inode, new_rec as u16, file_type, name);
            }
            return Ok(());
        }
        off += rec_len;
    }
    Err(DirError::Full)
}

/// Remove the entry named `name` from the dir-block buffer by
/// coalescing it into its predecessor's `rec_len`. Returns the
/// inode number of the removed entry; `NotFound` if absent.
/// The first entry in a block has no predecessor — we mark it
/// deleted (inode=0) but keep its slot so the block stays
/// well-formed.
/// # C: O(N entries)
pub fn remove(buf: &mut [u8], name: &[u8]) -> Result<u32, DirError> {
    remove_matching(buf, |entry| entry == name)
}

/// Remove the first active entry accepted by `matches`. Native filesystems
/// use this shared record-rewrite owner for both byte-exact and casefolded
/// names, so deletion cannot disagree with lookup.
/// # C: O(N entries)
pub fn remove_matching<F>(buf: &mut [u8], mut matches: F) -> Result<u32, DirError>
where F: FnMut(&[u8]) -> bool {
    let mut off = 0usize;
    let mut prev_off: Option<usize> = None;
    while off < buf.len() {
        let inode_e  = u32::from_le_bytes([buf[off],   buf[off+1], buf[off+2], buf[off+3]]);
        let rec_len  = u16::from_le_bytes([buf[off+4], buf[off+5]]) as usize;
        let name_len = buf[off+6];
        if rec_len < 8 || (rec_len & 3) != 0 || off + rec_len > buf.len() {
            return Err(DirError::BadRecLen);
        }
        let entry_name = &buf[off+8 .. off+8+name_len as usize];
        if inode_e != 0 && matches(entry_name) {
            remove_slot(buf, off, prev_off, rec_len);
            return Ok(inode_e);
        }
        prev_off = Some(off);
        off += rec_len;
    }
    Err(DirError::NotFound)
}

/// Replace one existing name without changing record geometry. The expected
/// inode prevents a stale namespace observation from replacing another entry.
/// A zero replacement removes the entry through the canonical record owner.
/// # C: O(entries)
pub fn replace_matching<F>(buf: &mut [u8], expected: u32, inode: u32, file_type: u8,
                          mut matches: F) -> Result<(), DirError>
where F: FnMut(&[u8]) -> bool {
    let mut off = 0;
    let mut previous = None;
    while off < buf.len() {
        let (entry, next) = super::record::next_entry(buf, off)?;
        if entry.inode != 0 && matches(entry.name) {
            if entry.inode != expected { return Err(DirError::NotFound); }
            if inode == 0 {
                let len = entry.rec_len as usize;
                remove_slot(buf, off, previous, len);
                return Ok(());
            }
            buf[off..off + 4].copy_from_slice(&inode.to_le_bytes());
            buf[off + 7] = file_type;
            return Ok(());
        }
        previous = Some(off);
        off = next;
    }
    Err(DirError::NotFound)
}

fn remove_slot(buf: &mut [u8], off: usize, previous: Option<usize>, len: usize) {
    if let Some(prev) = previous {
        let old = u16::from_le_bytes([buf[prev + 4], buf[prev + 5]]) as usize;
        buf[prev + 4..prev + 6].copy_from_slice(&((old + len) as u16).to_le_bytes());
    } else { buf[off..off + 4].fill(0); }
}

#[inline]
fn write_entry(slot: &mut [u8], inode: u32, rec_len: u16, file_type: u8, name: &[u8]) {
    slot[0..4].copy_from_slice(&inode.to_le_bytes());
    slot[4..6].copy_from_slice(&rec_len.to_le_bytes());
    slot[6] = name.len() as u8;
    slot[7] = file_type;
    slot[8 .. 8 + name.len()].copy_from_slice(name);
    for b in &mut slot[8 + name.len() .. rec_len as usize] { *b = 0; }
}
