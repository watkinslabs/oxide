//! The bytes of one font file: mapped read-only from its file, so listing a
//! face reads only the tables it inspects, or owned when the face came from
//! caller memory.

const MAX_FONT_BYTES: u64 = 256 * 1024 * 1024;

pub(super) enum FaceBytes { Owned(Vec<u8>), Mapped { base: *const u8, len: usize } }

// SAFETY: a mapped file is private, read-only and never written through; the
// pointer is valid until `Drop`, which runs once the last owner releases it.
unsafe impl Send for FaceBytes {}
// SAFETY: as above; shared access only ever reads the mapping.
unsafe impl Sync for FaceBytes {}

impl FaceBytes {
    /// Map one regular file read-only; empty, oversized or unreadable files
    /// map nothing. # C: O(1) plus the kernel mapping
    pub fn map(path: &std::path::Path) -> Option<Self> {
        use std::os::fd::AsRawFd;
        let file = std::fs::File::open(path).ok()?;
        let len = file.metadata().ok().filter(|meta| meta.is_file())?.len();
        if len == 0 || len > MAX_FONT_BYTES { return None; }
        // SAFETY: a fresh private read-only mapping of an open regular file of
        // `len` bytes; the descriptor may close once the mapping exists.
        let base = unsafe { libc::mmap(std::ptr::null_mut(), len as usize, libc::PROT_READ, libc::MAP_PRIVATE, file.as_raw_fd(), 0) };
        if base == libc::MAP_FAILED { return None; }
        Some(Self::Mapped { base: base.cast(), len: len as usize })
    }
}

impl std::ops::Deref for FaceBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Owned(bytes) => bytes,
            // SAFETY: the mapping covers `len` readable bytes until `Drop`.
            Self::Mapped { base, len } => unsafe { std::slice::from_raw_parts(*base, *len) },
        }
    }
}

impl Drop for FaceBytes {
    fn drop(&mut self) {
        if let Self::Mapped { base, len } = *self {
            // SAFETY: the region was mapped by `map` with this length and no
            // slice of it outlives the owner being dropped.
            unsafe { libc::munmap(base as *mut libc::c_void, len) };
        }
    }
}
