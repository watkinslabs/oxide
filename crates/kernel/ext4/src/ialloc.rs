// ext4 inode bitmap allocator + create/unlink. Structurally
// parallel to `balloc.rs`: scan group inode-bitmaps for first
// clear bit, set it, persist bitmap + GDT free-inodes counter +
// SB free-inodes counter.
//
// Allocates a 1-indexed inode number. On `free`, also walks the
// target inode's extent tree and frees each data block first
// (caller is `unlink` after nlink → 0).

use alloc::vec::Vec;

use crate::balloc::{find_first_clear, FreeCount};
use crate::gdt;
use crate::inode::{
    self, ExtentHeader, Inode, EXT4_EXT_MAGIC, I_BLOCK_LEN, S_IFDIR, S_IFMT, S_IFREG,
};
use crate::mount::{Mount, MountError};

mod create;
mod create_cleanup;
mod anonymous;
mod orphan;
mod project;

/// On-disk inode byte offset of `i_generation` — the inode's INCARNATION
/// number, bumped every time the number is reallocated to a new object. It is
/// half of an exportable file handle's identity (`vfs::export`): decode
/// compares it and reports `ESTALE` on a mismatch, so a handle minted against
/// a deleted file cannot open the unrelated file that later inherited its
/// number. It is also an input to the metadata-checksum seed.
const I_OFF_GENERATION: usize = 0x64;

/// Odd multiplier (golden-ratio) applied to the allocation sequence. Odd ⇒ the
/// map is a bijection on `u32`, so no two allocations within a boot draw the
/// same generation — the property the stale-handle rejection rests on.
const GENERATION_STRIDE: u32 = 0x9E37_79B9;

/// Allocation sequence behind [`next_inode_generation`], seeded from the
/// realtime clock on first use so the values a fresh boot hands out do not
/// repeat the previous boot's — which would let a file handle survive a
/// reboot and resolve to the wrong object.
static GENERATION_SEQ: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Next `i_generation` for a newly allocated inode.
///
/// Never zero: zero is the "this filesystem does not version its inode
/// numbers" wildcard (`vfs::export::GENERATION_ANY`) that a handle matches
/// unconditionally, so handing it to a real on-disk inode would silently
/// disable that inode's recycle detection.
/// # C: O(1)
fn next_inode_generation() -> u32 {
    use core::sync::atomic::Ordering;
    if GENERATION_SEQ.load(Ordering::Relaxed) == 0 {
        let seed = vfs::inode_times::realtime_now_ns() as u32 | 1;
        let _ = GENERATION_SEQ.compare_exchange(0, seed, Ordering::Relaxed, Ordering::Relaxed);
    }
    let g = GENERATION_SEQ.fetch_add(1, Ordering::Relaxed).wrapping_mul(GENERATION_STRIDE);
    if g == 0 { GENERATION_STRIDE } else { g }
}

/// Stamp a freshly zeroed on-disk inode slot with its generation. Must run
/// BEFORE the slot is written, because the inode checksum is keyed on
/// `(ino, generation)`.
/// # C: O(1)
pub(crate) fn stamp_new_inode_generation(bytes: &mut [u8]) {
    bytes[I_OFF_GENERATION..I_OFF_GENERATION + 4]
        .copy_from_slice(&next_inode_generation().to_le_bytes());
}

extern crate alloc;
use alloc::vec;

/// `i_dtime` stamped on a freed inode. e2fsck requires a deleted
/// (links_count==0) inode to carry a deletion time that looks like a
/// timestamp — specifically `>= s_inodes_count`, otherwise it is
/// mistaken for an orphan-list "next inode" pointer. Without an
/// in-crate wall clock we use a fixed plausible Unix time (2023-11-14);
/// the exact value is immaterial to validity as long as it is large.
const DELETED_DTIME: u32 = 1_700_000_000;

/// What [`Mount::unlink`] did, so the caller can finish the Linux sequence.
/// `links == 0` means the name that just went was the last one and the inode
/// is now on the on-disk orphan list awaiting eviction — NOT that it was
/// freed.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct UnlinkOutcome {
    /// Directory whose entry was removed.
    pub parent: u32,
    /// Timestamp persisted for the directory and the victim.
    pub ctime: vfs::Timespec64,
    /// The inode the removed directory entry pointed at.
    pub ino: u32,
    /// `i_links_count` after the decrement.
    pub links: u16,
}

impl UnlinkOutcome {
    /// True iff this unlink orphaned the inode (last link gone).
    /// # C: O(1)
    pub fn orphaned(&self) -> bool { self.links == 0 }
}

/// Stamp owner ids into a fresh on-disk inode buffer: low u16 into `i_uid`
/// @0x02 / `i_gid` @0x18, high u16 into osd2 `l_i_uid_high` @0x78 /
/// `l_i_gid_high` @0x7A (matching `Inode::parse`). `bytes` must be a full
/// inode (≥128 B; 0x7A..0x7C is in range for every inode size). # C: O(1)
fn stamp_owner(bytes: &mut [u8], uid: u32, gid: u32) {
    bytes[0x02..0x04].copy_from_slice(&((uid & 0xFFFF) as u16).to_le_bytes());
    bytes[0x18..0x1A].copy_from_slice(&((gid & 0xFFFF) as u16).to_le_bytes());
    bytes[0x78..0x7A].copy_from_slice(&((uid >> 16) as u16).to_le_bytes());
    bytes[0x7A..0x7C].copy_from_slice(&((gid >> 16) as u16).to_le_bytes());
}

impl Mount {
    /// Allocate one previously-free inode. Searches groups from
    /// `hint` forward. Returns the 1-indexed inode number with
    /// the on-disk bitmap + counters mutated.
    /// # C: O(N_groups * block_size) worst-case
    pub fn alloc_inode(&self, hint: u32) -> Result<u32, MountError> {
        self.run_journaled(|m| m.alloc_inode_inner(hint, false))
    }

    /// Allocate an inode while the caller owns the journal transaction. # C: O(N_groups * block_size)
    pub(crate) fn alloc_inode_in_transaction(&self, hint: u32) -> Result<u32, MountError> {
        self.alloc_inode_typed_in_transaction(hint, false)
    }

    /// Allocate one typed inode, publishing directory accounting with its bitmap.
    /// # C: O(groups * block_size)
    pub(crate) fn alloc_inode_typed_in_transaction(&self, hint: u32, directory: bool) -> Result<u32, MountError> {
        self.run_journaled_joined(|m| m.alloc_inode_inner(hint, directory))
    }

    fn alloc_inode_inner(&self, hint: u32, directory: bool) -> Result<u32, MountError> {
        let groups = self.sb.group_count();
        if groups == 0 { return Err(MountError::NoSpace); }
        for off in 0..groups {
            let g = (hint + off) % groups;
            if let Some(ino) = self.try_alloc_inode_in_group(g, None, directory)? {
                return Ok(ino);
            }
        }
        Err(MountError::NoSpace)
    }

    /// Read and validate a materialized group inode bitmap.
    fn read_inode_bitmap(&self, descriptors: &[u8], group: u32, off: u64) -> Result<Vec<u8>, MountError> {
        let bitmap = self.read_meta_byte_range(off, self.sb.block_size as usize)?;
        if !crate::csum::verify_inode_bitmap_csum_at(&self.sb, descriptors, group, &bitmap) {
            crate::mount::first_csum_failure(b"inode-bitmap", u64::from(group), off);
            return Err(MountError::BadChecksum);
        }
        Ok(bitmap)
    }

    pub(crate) fn inode_allocated(&self, ino: u32) -> Result<bool, MountError> {
        let (group, index) = gdt::locate_inode(&self.sb, ino)?;
        let descriptors = self.read_gdt_bytes()?;
        if gdt::inode_uninit(&descriptors, group, &self.sb) { return Ok(false); }
        let desc = gdt::parse_descriptor(&descriptors, group, &self.sb)?;
        let bitmap = self.read_inode_bitmap(&descriptors, group, desc.inode_bitmap * u64::from(self.sb.block_size))?;
        let bits = bitmap.get(index as usize / 8).ok_or(MountError::BadBlock)?;
        Ok(bits & (1 << (index % 8)) != 0)
    }

    pub(crate) fn claim_replayed_inode(&self, ino: u32, directory: bool) -> Result<(), MountError> {
        if ino < self.sb.first_ino || ino > self.sb.inodes_count { return Err(MountError::BadBlock); }
        let group = (ino - 1) / self.sb.inodes_per_group;
        let bit = (ino - 1) % self.sb.inodes_per_group;
        self.try_alloc_inode_in_group(group, Some(bit), directory)?;
        Ok(())
    }

    fn try_alloc_inode_in_group(&self, group: u32, exact: Option<u32>, directory: bool) -> Result<Option<u32>, MountError> {
        let group_lock = self.group_lock(group);
        // SAFETY: process context, with no spinlock held.
        let _group_guard = unsafe { group_lock.lock() };
        // SAFETY: the GDT owner is a sleepable leaf and no spinlock is held.
        let _gdt_guard = unsafe { self.gdt_lock.lock() };
        let mut gdt_bytes = self.read_gdt_bytes()?;
        let gd_orig = gdt::parse_descriptor(&gdt_bytes, group, &self.sb)?;
        if exact.is_none() && gd_orig.free_inodes_count == 0 { return Ok(None); }
        let ibm_byte_off = gd_orig.inode_bitmap * (self.sb.block_size as u64);
        // EXT4_BG_INODE_UNINIT groups (mkfs's lazy bitmap init on large images)
        // have no materialized on-disk inode bitmap: it's implicitly all-free.
        // Synthesize a zeroed bitmap instead of reading + csum-verifying the stale
        // block — the alloc below sets the chosen bit, pads the tail, clears the
        // UNINIT flag (on_inode_allocated), and writes a fresh csum. Without this,
        // inode-alloc fallback into an UNINIT high group failed the bitmap csum →
        // MountError::BadChecksum → EIO, which blocked every PrivateTmp service
        // (dbus-broker/logind/…) mkdir once the low groups filled up.
        let uninit = gdt::inode_uninit(&gdt_bytes, group, &self.sb);
        let mut bitmap = if uninit {
            alloc::vec![0u8; self.sb.block_size as usize]
        } else {
            self.read_inode_bitmap(&gdt_bytes, group, ibm_byte_off)?
        };
        let bit = if let Some(bit) = exact {
            let bit = bit as usize;
            if bitmap[bit >> 3] & (1 << (bit & 7)) != 0 { return Ok(None); }
            if gd_orig.free_inodes_count == 0 { return Err(MountError::BadBlock); }
            bit
        } else { match find_first_clear(&bitmap, self.sb.inodes_per_group) {
            Some(b) => b,
            None    => return Ok(None),
        } };
        // Group 0's low inodes are reserved (1..s_first_ino); the first
        // allocatable inode is `s_first_ino` → 0-based bit `s_first_ino - 1`
        // (10 for the stock first_ino=11). Read from the sb, not hardcoded.
        let first_bit = self.sb.first_ino.saturating_sub(1) as usize;
        let final_bit = if group == 0 && bit < first_bit {
            let mut b = first_bit;
            while b < self.sb.inodes_per_group as usize {
                if (bitmap[b >> 3] & (1u8 << (b & 7))) == 0 { break; }
                b += 1;
            }
            if b >= self.sb.inodes_per_group as usize { return Ok(None); }
            b
        } else {
            bit
        };
        bitmap[final_bit >> 3] |= 1u8 << (final_bit & 7);
        // Padding: bits ABOVE `inodes_per_group` (there is no inode for them) must
        // be SET, per Linux/e2fsck (PR_5_INODE_BMAP_PADDING). Critical when
        // materializing a previously-`EXT4_BG_INODE_UNINIT` group's bitmap — a
        // zero-filled tail would be flagged. Set the partial byte's high bits +
        // every following whole byte to 0xFF (idempotent for already-set images).
        let ipg = self.sb.inodes_per_group as usize;
        if ipg % 8 != 0 { bitmap[ipg >> 3] |= 0xFFu8 << (ipg % 8); }
        for byte in bitmap[(ipg + 7) / 8..].iter_mut() { *byte = 0xFF; }
        let mut gd = gd_orig;
        if directory { gd.used_dirs_count = gd.used_dirs_count.checked_add(1).ok_or(MountError::BadBlock)?; }
        gd.free_inodes_count = gd.free_inodes_count.saturating_sub(1);
        gdt::write_descriptor_counters(&mut gdt_bytes, group, &self.sb, &gd)?;
        crate::csum::set_inode_bitmap_csum(&self.sb, &mut gdt_bytes, group, &bitmap);
        // Maintain bg_itable_unused (clamp to the new high-water) and
        // clear EXT4_BG_INODE_UNINIT — exactly as Linux ext4_new_inode.
        gdt::on_inode_allocated(&mut gdt_bytes, group, &self.sb, final_bit as u32);
        crate::csum::stamp_group_desc_csum(&self.sb, &mut gdt_bytes, group);
        self.publish_allocation(group, &gdt_bytes, ibm_byte_off, &bitmap, FreeCount::Inodes(-1), None)?;
        let ino = group * self.sb.inodes_per_group + final_bit as u32 + 1;
        Ok(Some(ino))
    }

    /// Mark `ino` free in its group's inode bitmap. Caller must
    /// already have freed the file's data blocks.
    /// # C: O(1) bitmap I/O
    pub fn free_inode(&self, ino: u32) -> Result<(), MountError> {
        self.free_inode_typed(ino, false)
    }

    /// Free one typed inode and its directory accounting in the same publication.
    /// # C: O(block_size)
    pub(crate) fn free_inode_typed(&self, ino: u32, directory: bool) -> Result<(), MountError> {
        self.free_inode_typed_with_metadata(ino, directory, &[], |_, _| Ok(()))
    }

    /// Free the inode and publish its final owner-specific metadata together.
    /// Caller-owned ranges may share the counter or inode-table blocks.
    /// # C: O(touched metadata blocks * block_size)
    pub(crate) fn free_inode_typed_with_metadata(&self, ino: u32, directory: bool, extra: &[(u64, usize)],
        mut modify: impl FnMut(usize, &mut [u8]) -> Result<(), MountError>) -> Result<(), MountError>
    {
        if ino == 0 || ino > self.sb.inodes_count {
            return Err(MountError::Inode(inode::InodeError::BadLen));
        }
        self.run_journaled(|m| {
            let group = (ino - 1) / m.sb.inodes_per_group;
            let bit   = (ino - 1) % m.sb.inodes_per_group;
            let group_lock = m.group_lock(group);
            // SAFETY: process context, with no spinlock held.
            let _group_guard = unsafe { group_lock.lock() };
            // SAFETY: the GDT owner is a sleepable leaf and no spinlock is held.
            let _gdt_guard = unsafe { m.gdt_lock.lock() };
            let mut gdt_bytes = m.read_gdt_bytes()?;
            let gd_orig = gdt::parse_descriptor(&gdt_bytes, group, &m.sb)?;
            let ibm_byte_off = gd_orig.inode_bitmap * (m.sb.block_size as u64);
            let mut bitmap = m.read_inode_bitmap(&gdt_bytes, group, ibm_byte_off)?;
            let bidx = bit as usize;
            let mask = 1u8 << (bidx & 7);
            if (bitmap[bidx >> 3] & mask) == 0 { return Err(MountError::DoubleFree); }
            bitmap[bidx >> 3] &= !mask;
            let mut gd = gd_orig;
            gd.free_inodes_count = gd.free_inodes_count.saturating_add(1);
            if directory { gd.used_dirs_count = gd.used_dirs_count.checked_sub(1).ok_or(MountError::BadBlock)?; }
            gdt::write_descriptor_counters(&mut gdt_bytes, group, &m.sb, &gd)?;
            crate::csum::set_inode_bitmap_csum(&m.sb, &mut gdt_bytes, group, &bitmap);
            crate::csum::stamp_group_desc_csum(&m.sb, &mut gdt_bytes, group);
            m.publish_allocation_with_ranges(group, &gdt_bytes, ibm_byte_off, &bitmap,
                FreeCount::Inodes(1), extra, &mut modify)?;
            Ok(())
        })
    }

    /// `__ext4_unlink`: drop `name` from `parent_ino` and
    /// decrement the target's link count. **When the last link goes the inode
    /// is put on the on-disk orphan list — its data blocks and inode slot are
    /// NOT freed here.**
    ///
    /// POSIX and Linux both keep an unlinked-but-still-open file fully alive:
    /// `unlink(2)` removes the name, `ext4_orphan_add` records the inode, and
    /// only `ext4_evict_inode` — reached from `iput_final` when the LAST
    /// reference (open fd, dentry alias) goes away — truncates and frees. That
    /// is what makes `open`+`unlink`+keep-using-the-fd (mkstemp, compilers,
    /// shared-memory shims) safe. Freeing at unlink time hands the blocks to
    /// the next allocation while the first reader still holds the fd, which is
    /// silent cross-file data corruption.
    ///
    /// The caller completes the sequence via `RootfsState::after_unlink`; a
    /// crash before eviction is recovered by `orphan_cleanup` at next mount.
    /// # C: O(N parent entries) + 2 inode writes (+1 SB/inode write when orphaned)
    pub fn unlink(&self, parent_ino: u32, name: &[u8]) -> Result<UnlinkOutcome, MountError> {
        self.run_journaled(|m| {
            let now = m.current_time();
            let removed = m.unlink_in_transaction(parent_ino, name, now)?;
            m.touch_inode_mtime_ctime_in_transaction(parent_ino, now)?;
            Ok(removed)
        })
    }

    /// Complete unlink while the caller owns the journal transaction.
    /// # C: O(N parent entries) + 1 inode write (+1 SB/inode write when orphaned)
    pub(crate) fn unlink_in_transaction(&self, parent_ino: u32, name: &[u8], now: vfs::Timespec64)
        -> Result<UnlinkOutcome, MountError>
    {
        let ino = self.dir_unlink_in_transaction(parent_ino, name)?;
        let links = self.adjust_nlink_ctime_in_transaction(ino, -1, Some(now))?;
        // `orphan_add` re-reads the slot, so it must follow the nlink write.
        if links == 0 { self.orphan_add(ino)?; }
        Ok(UnlinkOutcome { parent: parent_ino, ino, links, ctime: now })
    }

    /// Unlink an empty directory. Its blocks, xattrs and inode slot belong to
    /// the orphan until the last VFS reference is released.
    /// # C: O(parent entries + orphan lookup)
    pub fn rmdir(&self, parent: u32, name: &[u8]) -> Result<UnlinkOutcome, MountError> {
        self.run_journaled(|m| {
            let now = m.current_time();
            let out = m.unlink_dir_in_transaction(parent, name, now)?;
            m.touch_inode_mtime_ctime_in_transaction(parent, now)?;
            Ok(out)
        })
    }

    /// Preserve the orphan's disk size and mappings until eviction. Rmdir
    /// clears the live VFS directory size after the namespace update.
    /// # C: O(parent entries + orphan lookup)
    pub(crate) fn unlink_dir_in_transaction(&self, parent: u32, name: &[u8],
        now: vfs::Timespec64) -> Result<UnlinkOutcome, MountError>
    {
        use crate::timestamp::{set_xtime, I_CTIME, I_CTIME_EXTRA};
        let ino = self.dir_unlink_in_transaction(parent, name)?;
        let (mut bytes, _) = self.read_inode_bytes(ino)?;
        bytes[0x1A..0x1C].fill(0);
        set_xtime(&mut bytes, self.sb.inode_size as usize, I_CTIME, I_CTIME_EXTRA, now);
        self.write_inode_bytes(ino, &bytes)?;
        self.orphan_add(ino)?;
        self.adjust_nlink_in_transaction(parent, -1)?;
        Ok(UnlinkOutcome { parent, ino, links: 0, ctime: now })
    }

    /// Write a fresh inode struct (mode + nlink + owner + empty extent
    /// tree, size=0, blocks=0). `uid`/`gid` are the fs-domain owner ids
    /// (Linux `ext4_new_inode` stamps `current_fsuid`/`current_fsgid` mapped
    /// through the mount idmap) — split into the low u16 (0x02/0x18) and the
    /// osd2 high u16 (0x78/0x7A).
    ///
    /// Returns the parsed in-memory `Inode` matching the bytes just written, so
    /// a caller can instantiate the VFS inode from it WITHOUT reading the slot
    /// back off disk — Linux `ext4_new_inode` likewise returns a live
    /// `struct inode` that create hands straight to dentry instantiation;
    /// it never re-reads what it just allocated.
    /// # C: O(1) I/O
    pub fn init_inode(&self, parent_ino: u32, ino: u32, mode: u16, nlink: u16, uid: u32, gid: u32)
        -> Result<Inode, MountError>
    {
        let parent = self.read_inode(parent_ino)?;
        self.init_inode_with_parent(&parent, ino, mode, nlink, uid, gid)
    }

    /// Initialize an inode using the caller's already-resolved parent image.
    /// The VFS create path holds that parent exclusively, matching Linux's
    /// `ext4_new_inode` contract; do not issue a second inode-table read.
    /// # C: O(1) I/O
    pub(crate) fn init_inode_with_parent(
        &self, parent: &Inode, ino: u32, mode: u16, nlink: u16, uid: u32, gid: u32,
    ) -> Result<Inode, MountError> {
        self.init_inode_with_parent_bytes(parent, ino, mode, nlink, uid, gid)
            .map(|(node, _)| node)
    }

    /// Initialize an inode and retain the exact serialized image for callers
    /// that must make one more field update before publishing it. This is the
    /// ext4 equivalent of Linux carrying the live `struct inode` through
    /// `ext4_symlink`; it avoids rereading the inode table just written.
    pub(crate) fn init_inode_with_parent_bytes(
        &self, parent: &Inode, ino: u32, mode: u16, nlink: u16, uid: u32, gid: u32,
    ) -> Result<(Inode, Vec<u8>), MountError> {
        let mut bytes = self.new_inode_bytes(mode, nlink, uid, gid);
        // A legacy filesystem starts with zero block pointers. An extent
        // filesystem gives mapped files a valid empty tree in i_block.
        if self.sb.has_extents() && matches!(mode & S_IFMT, S_IFREG | S_IFDIR | inode::S_IFLNK) {
            bytes[0x20..0x24].copy_from_slice(&inode::EXT4_EXTENTS_FL.to_le_bytes());
            let hdr = ExtentHeader { magic: EXT4_EXT_MAGIC, entries: 0, max: 4, depth: 0, generation: 0 };
            let mut i_block = [0u8; I_BLOCK_LEN];
            inode::write_extent_header(&mut i_block, &hdr);
            bytes[0x28..0x28 + I_BLOCK_LEN].copy_from_slice(&i_block);
        }
        self.inherit_inode_flags_project_from(parent, mode, &mut bytes)?;
        self.write_inode_bytes(ino, &bytes)?;
        let mut node = Inode::parse(&bytes, &self.sb)?;
        node.ino = ino; // stamp so dir/extent-block verify can key the inode seed
        Ok((node, bytes))
    }

    /// Common on-disk state before type-specific data or device numbers are installed.
    fn new_inode_bytes(&self, mode: u16, nlink: u16, uid: u32, gid: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; self.sb.inode_size as usize];
        bytes[0x00..0x02].copy_from_slice(&mode.to_le_bytes());
        bytes[0x1A..0x1C].copy_from_slice(&nlink.to_le_bytes());
        stamp_owner(&mut bytes, uid, gid);
        // i_extra_isize: required when inode_size > 128 (the fs advertises
        // EXTRA_ISIZE). 32 is the universal value for 256-byte inodes and
        // is what mke2fs writes; it also makes i_checksum_hi covered.
        if self.sb.inode_size as usize > crate::csum::EXT4_GOOD_OLD_INODE_SIZE {
            let offset = crate::layout::I_EXTRA_ISIZE;
            let extra = crate::timestamp::EXT4_INODE_EXTRA_ISIZE_DEFAULT as u16;
            bytes[offset..offset + 2].copy_from_slice(&extra.to_le_bytes());
        }
        stamp_new_inode_generation(&mut bytes);
        crate::extent_rw::meta::stamp_new_inode_times(&mut bytes, self.sb.inode_size as usize,
            vfs::Timespec64::from_clock_ns(vfs::inode_times::realtime_now_ns()));
        bytes
    }
}
