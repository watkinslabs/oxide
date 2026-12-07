// Name of the shmem file a segment is built on. Fixed at creation from the
// `shmget` key (`IPC_PRIVATE` included) and never renamed: `IPC_RMID` makes the
// segment's key private but leaves the file name alone. Userspace sees it as
// the pathname column of every attachment in `/proc/<pid>/maps`
// (`/SYSV<key> (deleted)`) and in a core dump's file table.

use alloc::string::String;

/// `SYSV` + the key as eight lowercase hex digits (the key's two's-complement
/// bits, so a negative key renders as its 32-bit pattern).
/// # C: O(1)
pub fn segment_file_name(key: i32) -> String {
    let mut s = String::with_capacity(12);
    s.push_str("SYSV");
    let k = key as u32;
    for sh in (0..8).rev() {
        let nib = ((k >> (sh * 4)) & 0xf) as u8;
        s.push(if nib < 10 { (b'0' + nib) as char } else { (b'a' + nib - 10) as char });
    }
    s
}
