use alloc::vec::Vec;

use vfs::Timespec64;

use crate::inode::InodeError;
use crate::mount::{Mount, MountError};
use crate::superblock::{EXT4_LABEL_MAX, SB_OFF_ENCRYPT_PW_SALT, SB_OFF_UUID, SB_OFF_VOLUME_NAME,
                        SUPERBLOCK_LEN};
use crate::timestamp::{I_ATIME, I_ATIME_EXTRA, I_CTIME, I_CTIME_EXTRA, I_MTIME, I_MTIME_EXTRA,
                       set_crtime, set_xtime};

// ext4 on-disk inode field byte offsets (Linux `struct ext4_inode`). The data
// path owns size/blocks/nlink/extents; this writer touches only the metadata
// the VFS `notify_change` mutates: mode, owner, and the three timestamps. The
// timestamp field offsets + their `(base, extra)` codec are owned by
// `crate::timestamp`.
const OFF_MODE:        usize = 0x00;
const OFF_FLAGS:        usize = 0x20; // i_flags (chattr flag word)
const OFF_GENERATION:   usize = 0x64; // i_generation
const OFF_PROJID:       usize = 0x9C; // i_projid, present in >=160-byte inode

#[derive(Clone, Copy)]
pub(crate) struct InodeMetaUpdate {
    pub(crate) mode: u16,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) atime: Timespec64,
    pub(crate) mtime: Timespec64,
    pub(crate) ctime: Timespec64,
}

impl Mount {
    /// Read the canonical filesystem UUID from the selected superblock copy.
    /// This is the single live owner after `EXT4_IOC_SETFSUUID`; `self.sb.uuid`
    /// remains the immutable mount-time geometry/checksum input. # C: O(SB read)
    pub fn fs_uuid(&self) -> Result<[u8; 16], MountError> {
        let bytes = self.read_meta_byte_range(self.superblock_offset() + SB_OFF_UUID as u64, 16)?;
        bytes.try_into().map_err(|_| MountError::BlockIo)
    }

    /// Read the persisted fscrypt password salt, if initialized. # C: O(SB read)
    pub(crate) fn encryption_pwsalt(&self) -> Result<Option<[u8; 16]>, MountError> {
        let sb = self.read_meta_byte_range(self.superblock_offset(), SUPERBLOCK_LEN)?;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&sb[SB_OFF_ENCRYPT_PW_SALT..SB_OFF_ENCRYPT_PW_SALT + 16]);
        Ok((salt != [0u8; 16]).then_some(salt))
    }

    /// Persist the first fscrypt password salt and return the durable winner. # C: O(SB rw)
    pub(crate) fn initialize_encryption_pwsalt(&self, fresh: [u8; 16])
        -> Result<[u8; 16], MountError> {
        self.run_journaled(crate::JournalCredits::new(1, 0), |m| {
            let offset = m.superblock_offset();
            let mut sb = m.read_meta_byte_range(offset, SUPERBLOCK_LEN)?;
            let slot = &mut sb[SB_OFF_ENCRYPT_PW_SALT..SB_OFF_ENCRYPT_PW_SALT + fresh.len()];
            if slot.iter().any(|byte| *byte != 0) {
                let mut held = [0u8; 16];
                held.copy_from_slice(slot);
                return Ok(held);
            }
            slot.copy_from_slice(&fresh);
            crate::csum::stamp_superblock_csum(&m.sb, &mut sb);
            m.metadata_write(offset, &sb)?;
            Ok(fresh)
        })
    }

    /// Namespace mutation time at the precision this filesystem can store. # C: O(1)
    pub(crate) fn current_time(&self) -> Timespec64 {
        let realtime = vfs::inode_times::realtime_now_ns();
        let now = if realtime == 0 {
            Timespec64::from_secs(i64::from(self.wall_time_floor))
        } else {
            Timespec64::from_clock_ns(realtime)
        };
        let (gran, min, max) = crate::timestamp::time_range_for_inode_size(self.sb.inode_size as usize);
        now.clamp_secs(min, max).floor_gran(gran)
    }

    /// Persist `s_volume_name` through the journal. Linux `FS_IOC_SETFSLABEL`
    /// copies exactly `EXT4_LABEL_MAX` zero-padded bytes. # C: O(SB rw)
    pub fn persist_fs_label(&self, label: &[u8; EXT4_LABEL_MAX]) -> Result<(), MountError> {
        self.update_superblock_copies(|sb| {
            sb[SB_OFF_VOLUME_NAME..SB_OFF_VOLUME_NAME + EXT4_LABEL_MAX].copy_from_slice(label);
        })
    }

    /// Persist `s_uuid` to every valid superblock copy in one transaction.
    /// Feature admission belongs to the ioctl backend. # C: O(SB copies rw)
    pub fn persist_fs_uuid(&self, uuid: &[u8; 16]) -> Result<(), MountError> {
        self.update_superblock_copies(|sb| {
            sb[SB_OFF_UUID..SB_OFF_UUID + uuid.len()].copy_from_slice(uuid);
        })
    }

    /// Prepare and publish one mutation across the selected superblock and all
    /// geometry-defined copies. The canonical metadata writer owns ordering and
    /// publishes the complete valid set in one transaction. A corrupt selected
    /// copy is fatal; a corrupt backup is left for e2fsck, as Linux does.
    /// # C: O(groups × log(groups) + copies × block I/O)
    pub(crate) fn update_superblock_copies(&self, mut update: impl FnMut(&mut [u8]))
        -> Result<(), MountError> {
        let selected = self.superblock_offset();
        let offsets = self.sb.superblock_copy_offsets(selected);
        let ranges: Vec<_> = offsets.iter().map(|offset| (*offset, SUPERBLOCK_LEN)).collect();
        self.metadata_modify_ranges(&ranges, |index, bytes| {
            if !crate::csum::verify_superblock_csum(&self.sb, bytes) {
                return if offsets[index] == selected { Err(MountError::BadChecksum) } else { Ok(()) };
            }
            update(bytes);
            crate::csum::stamp_superblock_csum(&self.sb, bytes);
            Ok(())
        })
    }

    /// Persist `i_flags` (@0x20) plus ctime to `ino`'s on-disk inode, journaled
    /// — the ext4 half of `FS_IOC_SETFLAGS`. # C: O(1) I/O, 1 txn
    pub fn persist_inode_flags(&self, ino: u32, flags: u32, ctime: Timespec64) -> Result<(), MountError> {
        self.run_journaled(crate::JournalCredits::new(1, 0), |m| m.stage_inode_flags(ino, flags, ctime))
    }

    pub(crate) fn stage_inode_flags(&self, ino: u32, flags: u32, ctime: Timespec64) -> Result<(), MountError> {
        let (mut bytes, _) = self.read_inode_bytes(ino)?;
        bytes[OFF_FLAGS..OFF_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
        set_xtime(&mut bytes, self.sb.inode_size as usize, I_CTIME, I_CTIME_EXTRA, ctime);
        self.write_inode_bytes(ino, &bytes)
    }

    /// Persist only `i_flags` to `ino`'s on-disk inode, journaled. ext4 visible
    /// quota-on dirties the inode after setting protection flags without
    /// changing mtime/ctime. # C: O(1) I/O, 1 txn
    pub fn persist_inode_flags_only(&self, ino: u32, flags: u32) -> Result<(), MountError> {
        self.run_journaled(crate::JournalCredits::new(1, 0), |m| {
            let (mut b, _off) = m.read_inode_bytes(ino)?;
            b[OFF_FLAGS..OFF_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
            m.write_inode_bytes(ino, &b)
        })
    }

    /// Persist `i_flags`, `i_mtime`, and `i_ctime` to `ino`'s on-disk inode,
    /// journaled. ext4 visible quota-off uses this after generic quota teardown
    /// clears the quota-file protection flags. # C: O(1) I/O, 1 txn
    pub fn persist_inode_flags_mctime(&self, ino: u32, flags: u32, mtime: Timespec64, ctime: Timespec64) -> Result<(), MountError> {
        let isize = self.sb.inode_size as usize;
        self.run_journaled(crate::JournalCredits::new(1, 0), |m| {
            let (mut b, _off) = m.read_inode_bytes(ino)?;
            b[OFF_FLAGS..OFF_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
            set_xtime(&mut b, isize, I_CTIME, I_CTIME_EXTRA, ctime);
            set_xtime(&mut b, isize, I_MTIME, I_MTIME_EXTRA, mtime);
            m.write_inode_bytes(ino, &b)
        })
    }

    /// `inode_set_mtime_to_ts(dir, inode_set_ctime_current(dir))` — the
    /// mtime+ctime bump every ext4 directory-entry mutation makes to the
    /// directory it edited (Linux `add_dirent_to_buf`, `ext4_rename`).
    /// # C: O(1) I/O, 1 txn
    pub fn touch_inode_mtime_ctime(&self, ino: u32, now: Timespec64) -> Result<(), MountError> {
        self.run_journaled(crate::JournalCredits::new(1, 0), |m| m.touch_inode_mtime_ctime_in_transaction(ino, now))
    }

    /// Stamp directory mtime and ctime inside an existing transaction. # C: O(1) I/O
    pub(crate) fn touch_inode_mtime_ctime_in_transaction(&self, ino: u32, now: Timespec64) -> Result<(), MountError> {
        let isize = self.sb.inode_size as usize;
        let (mut b, _off) = self.read_inode_bytes(ino)?;
        set_xtime(&mut b, isize, I_CTIME, I_CTIME_EXTRA, now);
        set_xtime(&mut b, isize, I_MTIME, I_MTIME_EXTRA, now);
        self.write_inode_bytes(ino, &b)
    }

    /// `inode_set_ctime_current(inode)` — the change-time stamp a renamed or
    /// link-count-adjusted inode gets (Linux `ext4_rename`). # C: O(1) I/O, 1 txn
    pub fn touch_inode_ctime(&self, ino: u32, now: Timespec64) -> Result<(), MountError> {
        self.run_journaled(crate::JournalCredits::new(1, 0), |m| m.touch_inode_ctime_in_transaction(ino, now))
    }

    /// Stamp inode ctime inside an existing transaction. # C: O(1) I/O
    pub(crate) fn touch_inode_ctime_in_transaction(&self, ino: u32, now: Timespec64) -> Result<(), MountError> {
        let isize = self.sb.inode_size as usize;
        let (mut b, _off) = self.read_inode_bytes(ino)?;
        set_xtime(&mut b, isize, I_CTIME, I_CTIME_EXTRA, now);
        self.write_inode_bytes(ino, &b)
    }

    /// Persist `i_projid` (@0x9C) to `ino`'s on-disk inode, journaled. Linux
    /// `ext4_ioctl_setproject` requires the PROJECT feature and enough inode
    /// room for the field; callers enforce feature policy. # C: O(1) I/O, 1 txn
    pub fn persist_inode_project(&self, ino: u32, projid: u32, ctime: Timespec64) -> Result<(), MountError> {
        let isize = self.sb.inode_size as usize;
        self.run_journaled(crate::JournalCredits::new(1, 0), |m| {
            let (mut b, _off) = m.read_inode_bytes(ino)?;
            if b.len() < OFF_PROJID + 4 { return Err(MountError::Inode(InodeError::BadLen)); }
            b[OFF_PROJID..OFF_PROJID + 4].copy_from_slice(&projid.to_le_bytes());
            set_xtime(&mut b, isize, I_CTIME, I_CTIME_EXTRA, ctime);
            m.write_inode_bytes(ino, &b)
        })
    }

    /// Persist `i_generation` plus ctime to `ino`'s on-disk inode, journaled.
    /// Linux `EXT4_IOC_SETVERSION` also bumps `i_version`; VFS owns that.
    /// # C: O(1) I/O, 1 txn
    pub fn persist_inode_generation(&self, ino: u32, gen: u32, ctime: Timespec64) -> Result<(), MountError> {
        let isize = self.sb.inode_size as usize;
        self.run_journaled(crate::JournalCredits::new(1, 0), |m| {
            let (mut b, _off) = m.read_inode_bytes(ino)?;
            b[OFF_GENERATION..OFF_GENERATION + 4].copy_from_slice(&gen.to_le_bytes());
            set_xtime(&mut b, isize, I_CTIME, I_CTIME_EXTRA, ctime);
            m.write_inode_bytes(ino, &b)
        })
    }
}

/// Stamp a freshly-created inode's four timestamps (atime = ctime = mtime =
/// crtime = `now`) into its raw on-disk bytes — the `ext4_new_inode`
/// `current_time(inode)` seeding that keeps a new file off the 1970 epoch.
/// `i_crtime` and the nanosecond/epoch-high extras are written only when the
/// inode's extra region covers them (`EXT4_FITS_IN_INODE`). Caller owns the
/// surrounding inode write. # C: O(1)
pub(crate) fn stamp_new_inode_times(b: &mut [u8], isize: usize, now: Timespec64) {
    set_xtime(b, isize, I_ATIME, I_ATIME_EXTRA, now);
    set_xtime(b, isize, I_CTIME, I_CTIME_EXTRA, now);
    set_xtime(b, isize, I_MTIME, I_MTIME_EXTRA, now);
    set_crtime(b, isize, now);
}

impl Mount {
    pub(crate) fn stamp_inode_meta_fields(&self, b: &mut [u8], meta: InodeMetaUpdate) {
        b[OFF_MODE..OFF_MODE + 2].copy_from_slice(&meta.mode.to_le_bytes());
        crate::inode::stamp_owner(b, meta.uid, meta.gid, self.behaviour().no_uid32);
        let isize = self.sb.inode_size as usize;
        set_xtime(b, isize, I_ATIME, I_ATIME_EXTRA, meta.atime);
        set_xtime(b, isize, I_CTIME, I_CTIME_EXTRA, meta.ctime);
        set_xtime(b, isize, I_MTIME, I_MTIME_EXTRA, meta.mtime);
    }

    /// Persist an inode's mode / owner / timestamps to its on-disk slot
    /// (journaled) — the ext4 half of `notify_change` (Linux `ext4_setattr` →
    /// `__ext4_mark_inode_dirty`). Size/blocks/nlink/extents are owned by the
    /// data path and left untouched, so a concurrent-in-scope truncate is not
    /// clobbered. Owner ids write both the low u16 and the osd2 high u16 so a
    /// uid/gid > 65535 round-trips. # C: O(1) I/O, one journal transaction
    pub fn persist_inode_meta(&self, ino: u32, mode: u16, uid: u32, gid: u32,
        atime: Timespec64, mtime: Timespec64, ctime: Timespec64) -> Result<(), MountError>
    {
        self.run_journaled(crate::JournalCredits::new(1, 0), |m| {
            let (mut b, _off) = match m.read_inode_bytes(ino) {
                Ok(v) => v,
                Err(e) => {
                    #[cfg(feature = "debug-fsync-latency")]
                    { klog::write_raw(b"[EXT4-META] read ino="); klog::write_dec_u64(ino as u64); klog::write_raw(b" err\n"); }
                    return Err(e);
                }
            };
            let previous = b.clone();
            m.stamp_inode_meta_fields(&mut b, InodeMetaUpdate { mode, uid, gid, atime, mtime, ctime });
            // A durability request does not itself dirty metadata. Compare
            // encoded fields before allocating a new transaction generation.
            if b == previous { return Ok(()); }
            let result = m.write_inode_bytes(ino, &b);
            #[cfg(feature = "debug-fsync-latency")]
            if result.is_err() {
                klog::write_raw(b"[EXT4-META] write ino="); klog::write_dec_u64(ino as u64); klog::write_raw(b" err\n");
            }
            result
        })
    }
}
