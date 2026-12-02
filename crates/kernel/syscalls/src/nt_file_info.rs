//! Stat-derived NT file information: ONE owner turns a `Kstat` plus the
//! inode's Windows attribute word into the time/size/attribute fields shared
//! by the per-file classes (Basic, Standard, NetworkOpen, All, EndOfFile) and
//! every directory record class. A directory reports zero EndOfFile and
//! AllocationSize and one link; a non-directory reports `st_size`,
//! `st_blocks * 512` and `st_nlink`.

/// 100-ns FILETIME ticks between 1601-01-01 and 1970-01-01, in seconds.
const NT_FILETIME_EPOCH_SECONDS: i64 = 11_644_473_600;
const FILETIME_TICKS_PER_SECOND: i64 = 10_000_000;
const NANOS_PER_FILETIME_TICK: u32 = 100;
/// `st_blocks` counts 512-byte units regardless of the filesystem block size.
const STAT_BLOCK_BYTES: u64 = 512;
/// `FILE_BASIC_INFORMATION` record size.
pub(crate) const BASIC_SIZE: usize = 40;
/// `FILE_STANDARD_INFORMATION` record size.
pub(crate) const STANDARD_SIZE: usize = 24;
/// `FILE_NETWORK_OPEN_INFORMATION` record size.
pub(crate) const NETWORK_OPEN_SIZE: usize = 56;
/// Directory-record offsets shared by every class except FileNamesInformation.
const DIR_TIMES: usize = 8;
const DIR_END_OF_FILE: usize = 40;
const DIR_ALLOCATION: usize = 48;
const DIR_ATTRIBUTES: usize = 56;

/// Encode a VFS timestamp as a FILETIME. # C: O(1)
pub(crate) const fn filetime(time: vfs::Timespec64) -> i64 {
    let seconds = time.sec.saturating_add(NT_FILETIME_EPOCH_SECONDS);
    seconds.saturating_mul(FILETIME_TICKS_PER_SECOND).saturating_add((time.nsec / NANOS_PER_FILETIME_TICK) as i64)
}

/// Stat-derived fields of one file, in NT units.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct NtFileStat {
    pub(crate) creation: i64,
    pub(crate) last_access: i64,
    pub(crate) last_write: i64,
    pub(crate) change: i64,
    pub(crate) end_of_file: u64,
    pub(crate) allocation: u64,
    pub(crate) links: u32,
    pub(crate) directory: bool,
    pub(crate) attributes: u32,
    pub(crate) index: u64,
}

impl NtFileStat {
    /// Build from `stat` and the inode's Windows attribute word. # C: O(1)
    pub(crate) fn new(stat: &vfs::Kstat, attributes: u32) -> Self {
        let directory = stat.mode & vfs::S_IFMT == vfs::S_IFDIR;
        let (end_of_file, allocation, links) = if directory { (0, 0, 1) }
            else { (stat.size, stat.blocks.saturating_mul(STAT_BLOCK_BYTES), stat.nlink) };
        Self { creation: filetime(crate::nt_file_policy::creation_time(stat)), last_access: filetime(stat.atime),
            last_write: filetime(stat.mtime), change: filetime(stat.ctime), end_of_file, allocation, links,
            directory, attributes, index: stat.ino }
    }

    /// Build a directory entry's fields: an entry on another device than the
    /// directory reports FileId 0, its inode number naming nothing there. # C: O(1)
    pub(crate) fn entry(stat: &vfs::Kstat, attributes: u32, dir_dev: vfs::Devt) -> Self {
        let mut info = Self::new(stat, attributes);
        if stat.dev != dir_dev { info.index = 0; }
        info
    }

    fn put_times(&self, out: &mut [u8], at: usize) {
        put(out, at, &self.creation.to_ne_bytes());
        put(out, at + 8, &self.last_access.to_ne_bytes());
        put(out, at + 16, &self.last_write.to_ne_bytes());
        put(out, at + 24, &self.change.to_ne_bytes());
    }

    /// `FILE_BASIC_INFORMATION` into `out[..BASIC_SIZE]`. # C: O(1)
    pub(crate) fn put_basic(&self, out: &mut [u8]) {
        self.put_times(out, 0);
        put(out, 32, &self.attributes.to_ne_bytes());
    }

    /// `FILE_STANDARD_INFORMATION` into `out[..STANDARD_SIZE]`. # C: O(1)
    pub(crate) fn put_standard(&self, out: &mut [u8]) {
        put(out, 0, &self.allocation.to_ne_bytes());
        put(out, 8, &self.end_of_file.to_ne_bytes());
        put(out, 16, &self.links.to_ne_bytes());
        out[21] = self.directory as u8;
    }

    /// `FILE_NETWORK_OPEN_INFORMATION` into `out[..NETWORK_OPEN_SIZE]`. # C: O(1)
    pub(crate) fn put_network_open(&self, out: &mut [u8]) {
        self.put_times(out, 0);
        put(out, 32, &self.allocation.to_ne_bytes());
        put(out, 40, &self.end_of_file.to_ne_bytes());
        put(out, 48, &self.attributes.to_ne_bytes());
    }

    /// Stat fields of a directory record (`out` starts at the record):
    /// times, EndOfFile, AllocationSize, FileAttributes, and the class's
    /// FileId at `file_id`. # C: O(1)
    pub(crate) fn put_directory(&self, out: &mut [u8], file_id: Option<usize>) {
        self.put_times(out, DIR_TIMES);
        put(out, DIR_END_OF_FILE, &self.end_of_file.to_ne_bytes());
        put(out, DIR_ALLOCATION, &self.allocation.to_ne_bytes());
        put(out, DIR_ATTRIBUTES, &self.attributes.to_ne_bytes());
        if let Some(at) = file_id { put(out, at, &self.index.to_ne_bytes()); }
    }
}

fn put(out: &mut [u8], at: usize, bytes: &[u8]) { out[at..at + bytes.len()].copy_from_slice(bytes); }

// Contract tests: `tests/nt_file_info_hosted.rs` (real tmpfs tree).
