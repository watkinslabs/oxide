// Writing a dump to the file the pattern named.
//
// The dump opens its target the way anything else opens a file: through the
// kernel's own open path, in the namespace the crashing process sees, with the
// crashing process's ownership. It then checks what it actually opened against
// the admission ladder before a byte is written, and writes through the open
// description.
//
// It does NOT create through the directory inode. Doing that leaves the name
// unpublished in the dentry cache, so the dump is written and then unreachable:
// the file sits in the directory, a directory listing shows it, and every
// lookup of its path reports ENOENT.

#![cfg(target_os = "oxide-kernel")]

use alloc::sync::Arc;
use super::file::{admit_opened, OpenedTarget};
use super::stream::{Chunk, Delivery, Sink};

/// Admit the newly created description and stream the image. # C: O(emitted bytes)
pub fn write_to_file(file: &Arc<vfs::File>, fsuid: u32, emit: impl FnOnce(&mut dyn Sink) -> Delivery) -> usize {
    let inode = file.inode();
    let target = OpenedTarget {
        file_type: inode.file_type(),
        nlink: inode.nlink(),
        uid: inode.uid().map(|u| vfs::mount::idmap_for(file.mnt_id()).map_out_uid(u)).unwrap_or(u32::MAX),
        perm: inode.perm().unwrap_or(0),
        hashed: file.dentry().is_hashed(),
        writable: file.f_mode().contains(vfs::Fmode::WRITE),
    };
    if admit_opened(&target, fsuid).is_err() { return 0 }
    if inode.truncate(0).is_err() { return 0 }

    emit(&mut FileSink(file)).written
}

struct FileSink<'a>(&'a vfs::File);

impl Sink for FileSink<'_> {
    fn write(&mut self, bytes: &[u8]) -> Chunk {
        match self.0.write(bytes) { Ok(n) => Chunk::Took(n), Err(_) => Chunk::Refused }
    }

    fn seek_forward(&mut self, bytes: u64) -> Option<bool> {
        if !self.0.f_mode().contains(vfs::Fmode::LSEEK) { return None }
        Some(i64::try_from(bytes).ok().is_some_and(|n| self.0.seek(vfs::SeekFrom::Current, n).is_ok()))
    }
}
