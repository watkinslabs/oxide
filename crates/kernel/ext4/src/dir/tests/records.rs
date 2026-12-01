use super::*;

/// Append one ext4_dir_entry_2 to `out`. `rec_len_override`
/// pads to the requested record length; `0` picks the
/// minimum (8 + name_len rounded to 4).
fn put(out: &mut std::vec::Vec<u8>, inode: u32, ftype: u8, name: &[u8], rec_len_override: u16) {
    let nlen = name.len() as u8;
    let min_rec = (8 + nlen as usize + 3) & !3;
    let rec = if rec_len_override == 0 { min_rec } else { rec_len_override as usize };
    let pad = rec - 8 - nlen as usize;
    out.extend_from_slice(&inode.to_le_bytes());
    out.extend_from_slice(&(rec as u16).to_le_bytes());
    out.push(nlen);
    out.push(ftype);
    out.extend_from_slice(name);
    for _ in 0..pad { out.push(0); }
}

#[test]
fn empty_buffer_iter_ok() {
    let buf = std::vec::Vec::<u8>::new();
    let mut hits = 0;
    iter_active(&buf, |_| { hits += 1; true }).unwrap();
    assert_eq!(hits, 0);
}

#[test]
fn parse_single_entry() {
    let mut b = std::vec::Vec::new();
    put(&mut b, 12, DT_REG, b"hello", 0);
    let (e, next) = next_entry(&b, 0).unwrap();
    assert_eq!(e.inode,     12);
    assert_eq!(e.name_len,  5);
    assert_eq!(e.file_type, DT_REG);
    assert_eq!(e.name,      b"hello");
    assert_eq!(next,        b.len());
}

#[test]
fn parse_multiple_entries() {
    let mut b = std::vec::Vec::new();
    put(&mut b, 11, DT_DIR, b".",      0);
    put(&mut b, 1,  DT_DIR, b"..",     0);
    put(&mut b, 12, DT_REG, b"hello",  0);
    put(&mut b, 13, DT_LNK, b"link",   0);
    let mut names = std::vec::Vec::<&[u8]>::new();
    iter_active(&b, |e| { names.push(e.name); true }).unwrap();
    assert_eq!(names, std::vec![&b"."[..], &b".."[..], &b"hello"[..], &b"link"[..]]);
}

#[test]
fn iter_skips_deleted_entries() {
    let mut b = std::vec::Vec::new();
    put(&mut b, 0,  DT_REG, b"deleted", 0);  // inode 0 ⇒ deleted
    put(&mut b, 12, DT_REG, b"alive",   0);
    let mut names = std::vec::Vec::<&[u8]>::new();
    iter_active(&b, |e| { names.push(e.name); true }).unwrap();
    assert_eq!(names, std::vec![&b"alive"[..]]);
}

#[test]
fn lookup_finds_existing() {
    let mut b = std::vec::Vec::new();
    put(&mut b, 11, DT_DIR, b".",   0);
    put(&mut b, 12, DT_REG, b"foo", 0);
    let e = lookup(&b, b"foo").unwrap().expect("hit");
    assert_eq!(e.inode, 12);
}

#[test]
fn lookup_misses_nonexistent() {
    let mut b = std::vec::Vec::new();
    put(&mut b, 12, DT_REG, b"foo", 0);
    assert!(lookup(&b, b"bar").unwrap().is_none());
}

#[test]
fn lookup_bytes_matches_existing_and_skips_deleted() {
    let mut b = std::vec::Vec::new();
    put(&mut b, 0, DT_REG, b"gone", 0);
    put(&mut b, 12, DT_REG, b"foo", 0);
    assert_eq!(lookup_bytes(&b, b"foo"), Ok(Some(12)));
    assert_eq!(lookup_bytes(&b, b"gone"), Ok(None));
    assert_eq!(lookup_bytes(&b, b"bar"), Ok(None));
}

#[test]
fn rejects_short_buffer() {
    let b = std::vec![0u8; 4];
    assert_eq!(next_entry(&b, 0), Err(DirError::Short));
}

#[test]
fn rejects_bad_rec_len() {
    // rec_len=4 would mean header overlapping — must be ≥8
    let mut b = std::vec::Vec::<u8>::new();
    b.extend_from_slice(&12u32.to_le_bytes());
    b.extend_from_slice(&4u16.to_le_bytes());   // rec_len=4
    b.push(0); b.push(DT_REG);
    assert_eq!(next_entry(&b, 0), Err(DirError::BadRecLen));
}

#[test]
fn rejects_overrun_rec_len() {
    // rec_len claims 24 bytes but buffer is only 16.
    let mut b = std::vec![0u8; 16];
    b[0..4].copy_from_slice(&12u32.to_le_bytes());
    b[4..6].copy_from_slice(&24u16.to_le_bytes());
    assert_eq!(next_entry(&b, 0), Err(DirError::Overrun));
}

#[test]
fn rejects_bad_name_len() {
    // rec_len=12 (header + 4-byte slot) but name_len=99 claims more.
    let mut b = std::vec![0u8; 12];
    b[0..4].copy_from_slice(&12u32.to_le_bytes());
    b[4..6].copy_from_slice(&12u16.to_le_bytes());
    b[6] = 99;
    b[7] = DT_REG;
    assert_eq!(next_entry(&b, 0), Err(DirError::BadNameLen));
}

#[test]
fn last_entry_consumes_block_tail() {
    // ext4 dirs pad the last entry's rec_len out to the
    // block boundary. Validate the parser stops cleanly.
    let mut b = std::vec::Vec::new();
    put(&mut b, 12, DT_REG, b"a",   16);     // 16 bytes
    put(&mut b, 13, DT_REG, b"b",   240);    // pads to 240, total 256
    let mut names = std::vec::Vec::<&[u8]>::new();
    iter_active(&b, |e| { names.push(e.name); true }).unwrap();
    assert_eq!(names, std::vec![&b"a"[..], &b"b"[..]]);
}

#[test]
fn insert_uses_trailing_slack_of_last_entry() {
    // 256-byte block. Last entry pads to fill remainder.
    let mut b = std::vec::Vec::new();
    put(&mut b, 11, DT_DIR, b".",  0);                 // 12
    put(&mut b, 1,  DT_DIR, b"..", 0);                 // 12
    put(&mut b, 12, DT_REG, b"keep", 256 - 12 - 12);   // soak
    assert_eq!(b.len(), 256);
    insert(&mut b, 99, DT_REG, b"new").unwrap();
    let names: std::vec::Vec<&[u8]> = {
        let mut v = std::vec::Vec::new();
        iter_active(&b, |e| { v.push(e.name); true }).unwrap();
        v
    };
    assert!(names.contains(&&b"keep"[..]));
    assert!(names.contains(&&b"new"[..]));
    let e = lookup(&b, b"new").unwrap().unwrap();
    assert_eq!(e.inode, 99);
}

#[test]
fn insert_full_when_no_slack() {
    // Single entry that exactly fits its actual_len → no slack.
    let mut b = std::vec::Vec::new();
    put(&mut b, 12, DT_REG, b"foo", 0);  // 12 bytes, no padding
    assert_eq!(insert(&mut b, 99, DT_REG, b"bar"), Err(DirError::Full));
}

#[test]
fn insert_refuses_an_existing_name_before_using_slack() {
    let mut b = std::vec::Vec::new();
    put(&mut b, 11, DT_DIR, b".", 0);
    put(&mut b, 2, DT_DIR, b"..", 0);
    put(&mut b, 12, DT_REG, b"fontconfig", 256 - 12 - 12);
    assert_eq!(insert(&mut b, 13, DT_DIR, b"fontconfig"), Err(DirError::Exists));
}

#[test]
fn insert_into_deleted_slot() {
    // Delete-marker entry (inode=0) with a wide rec_len that
    // suffices for the new entry verbatim.
    let mut b = std::vec::Vec::new();
    put(&mut b, 0,  DT_REG, b"x", 32);
    put(&mut b, 12, DT_REG, b"keep", 32);
    insert(&mut b, 77, DT_REG, b"new").unwrap();
    let e = lookup(&b, b"new").unwrap().unwrap();
    assert_eq!(e.inode, 77);
}

#[test]
fn remove_coalesces_into_predecessor() {
    let mut b = std::vec::Vec::new();
    put(&mut b, 11, DT_DIR, b".",  0);
    put(&mut b, 1,  DT_DIR, b"..", 0);
    put(&mut b, 12, DT_REG, b"foo", 0);
    put(&mut b, 13, DT_REG, b"bar", 32);  // padded
    let pre_len = b.len();
    let n = remove(&mut b, b"foo").unwrap();
    assert_eq!(n, 12);
    assert_eq!(b.len(), pre_len, "coalesce in-place; buffer length unchanged");
    assert!(lookup(&b, b"foo").unwrap().is_none());
    assert!(lookup(&b, b"bar").unwrap().is_some());
}

#[test]
fn remove_first_entry_marks_deleted() {
    let mut b = std::vec::Vec::new();
    put(&mut b, 12, DT_REG, b"foo", 0);
    put(&mut b, 13, DT_REG, b"bar", 0);
    let n = remove(&mut b, b"foo").unwrap();
    assert_eq!(n, 12);
    assert!(lookup(&b, b"foo").unwrap().is_none());
}

#[test]
fn remove_not_found() {
    let mut b = std::vec::Vec::new();
    put(&mut b, 12, DT_REG, b"foo", 0);
    assert_eq!(remove(&mut b, b"nope"), Err(DirError::NotFound));
}

#[test]
fn dt_constants_pinned() {
    assert_eq!(DT_REG,  1);
    assert_eq!(DT_DIR,  2);
    assert_eq!(DT_LNK,  7);
}
