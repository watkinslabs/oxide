//! Canonical live owner and durable codec for online superblock tuning.

use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};
use vfs::{Ext4TuneParams, VfsError, EXT4_TUNE_FL_CHECKINTRVAL as TUNE_CHECKINTERVAL,
    EXT4_TUNE_FL_DEFAULT_MNT_OPTS as TUNE_DEFAULT_MNT_OPTS,
    EXT4_TUNE_FL_DEF_HASH_ALG as TUNE_DEF_HASH, EXT4_TUNE_FL_EDIT_FEATURES as TUNE_EDIT_FEATURES,
    EXT4_TUNE_FL_ENCODING as TUNE_ENCODING, EXT4_TUNE_FL_ENCODING_FLAGS as TUNE_ENCODING_FLAGS,
    EXT4_TUNE_FL_ERRORS_BEHAVIOR as TUNE_ERRORS, EXT4_TUNE_FL_FEATURES as TUNE_FEATURES,
    EXT4_TUNE_FL_FORCE_FSCK as TUNE_FORCE_FSCK, EXT4_TUNE_FL_LAST_CHECK_TIME as TUNE_LAST_CHECK,
    EXT4_TUNE_FL_MAX_MNT_COUNT as TUNE_MAX_MNT_COUNT, EXT4_TUNE_FL_MNT_COUNT as TUNE_MNT_COUNT,
    EXT4_TUNE_FL_RAID_STRIDE as TUNE_RAID_STRIDE,
    EXT4_TUNE_FL_RAID_STRIPE_WIDTH as TUNE_RAID_STRIPE_WIDTH,
    EXT4_TUNE_FL_RESERVED_BLOCKS as TUNE_RESERVED_BLOCKS,
    EXT4_TUNE_FL_RESERVED_GID as TUNE_RESERVED_GID, EXT4_TUNE_FL_RESERVED_UID as TUNE_RESERVED_UID,
    EXT4_TUNE_OPS_SUPPORTED as TUNE_SUPPORTED};
use super::{Mount, MountError};
use crate::superblock::*;

const SET_COMPAT: u32 = COMPAT_DIR_INDEX | COMPAT_STABLE_INODES;
const SET_INCOMPAT: u32 = INCOMPAT_EXTENTS | INCOMPAT_EA_INODE | INCOMPAT_ENCRYPT
    | INCOMPAT_CSUM_SEED | INCOMPAT_LARGEDIR | INCOMPAT_CASEFOLD;
const RO_COMPAT_VERITY: u32 = 0x8000;
const SET_RO_COMPAT: u32 = RO_COMPAT_LARGE_FILE | RO_COMPAT_DIR_NLINK
    | RO_COMPAT_EXTRA_ISIZE | RO_COMPAT_PROJECT | RO_COMPAT_VERITY;
const ENCODING_UTF8_12_1: u16 = 1;
const ENCODING_FLAGS_MASK: u16 = 3;
const MAX_HASH_ALG: u8 = 5;
const SIPHASH_ALG: u8 = 6;
const OFF_LASTCHECK: usize = 0x40;
const OFF_CHECKINTERVAL: usize = 0x44;
const OFF_DEF_RESUID: usize = 0x50;
const OFF_DEF_RESGID: usize = 0x52;
const OFF_HASH_SEED: usize = 0xEC;
const OFF_DEF_HASH: usize = 0xFC;
const OFF_MOUNT_OPTS: usize = 0x200;
const OFF_DEF_RESUID_HI: usize = 0x284;
const OFF_DEF_RESGID_HI: usize = 0x286;

pub(crate) struct TuneState {
    update: sched::live::Mutex<()>,
    compat: AtomicU32, incompat: AtomicU32, ro_compat: AtomicU32,
    reserved_blocks: AtomicU64, def_hash: AtomicU8,
    encoding: AtomicU16, encoding_flags: AtomicU16,
    hash_seed: [AtomicU32; 4],
}

impl TuneState {
    pub(crate) fn new(sb: &Superblock) -> Self {
        Self { update: sched::live::Mutex::new(()), compat: AtomicU32::new(sb.feature_compat),
            incompat: AtomicU32::new(sb.feature_incompat), ro_compat: AtomicU32::new(sb.feature_ro_compat),
            reserved_blocks: AtomicU64::new(sb.r_blocks_count), def_hash: AtomicU8::new(sb.def_hash_version),
            encoding: AtomicU16::new(sb.encoding), encoding_flags: AtomicU16::new(sb.encoding_flags),
            hash_seed: [AtomicU32::new(sb.hash_seed[0]), AtomicU32::new(sb.hash_seed[1]),
                AtomicU32::new(sb.hash_seed[2]), AtomicU32::new(sb.hash_seed[3])] }
    }

    fn publish(&self, p: &Ext4TuneParams, seed: [u32; 4]) {
        let _ = self.compat.fetch_update(Ordering::AcqRel, Ordering::Acquire, |current|
            Some((current & !SET_COMPAT) | (p.feature_compat & SET_COMPAT)));
        self.incompat.store(p.feature_incompat, Ordering::Release);
        self.ro_compat.store(p.feature_ro_compat, Ordering::Release);
        if p.set_flags & TUNE_RESERVED_BLOCKS != 0 { self.reserved_blocks.store(p.reserved_blocks, Ordering::Release); }
        if p.set_flags & TUNE_DEF_HASH != 0 || p.set_feature_compat_mask & COMPAT_DIR_INDEX != 0 {
            self.def_hash.store(p.def_hash_alg, Ordering::Release);
        }
        if p.set_flags & TUNE_ENCODING != 0 { self.encoding.store(p.encoding, Ordering::Release); }
        if p.set_flags & TUNE_ENCODING_FLAGS != 0 { self.encoding_flags.store(p.encoding_flags, Ordering::Release); }
        for (slot, value) in self.hash_seed.iter().zip(seed) { slot.store(value, Ordering::Release); }
    }
}

fn rd16(b: &[u8], o: usize) -> u16 { u16::from_le_bytes(b[o..o + 2].try_into().unwrap()) }
fn rd32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn wr16(b: &mut [u8], o: usize, v: u16) { b[o..o + 2].copy_from_slice(&v.to_le_bytes()); }
fn wr32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }

impl Mount {
    pub(crate) fn live_feature_compat(&self) -> u32 { self.tune.compat.load(Ordering::Acquire) }
    pub(crate) fn live_feature_incompat(&self) -> u32 { self.tune.incompat.load(Ordering::Acquire) }
    pub(crate) fn live_feature_ro_compat(&self) -> u32 { self.tune.ro_compat.load(Ordering::Acquire) }
    /// Publish the internally managed xattr feature without racing online tune edits. # C: O(1)
    pub(crate) fn publish_xattr_feature(&self) {
        self.tune.compat.fetch_or(COMPAT_EXT_ATTR, Ordering::AcqRel);
    }
    pub(crate) fn live_reserved_blocks(&self) -> u64 { self.tune.reserved_blocks.load(Ordering::Acquire) }
    pub(crate) fn live_def_hash(&self) -> u8 { self.tune.def_hash.load(Ordering::Acquire) }
    pub(crate) fn live_encoding_flags(&self) -> u16 { self.tune.encoding_flags.load(Ordering::Acquire) }
    pub(crate) fn live_hash_seed(&self) -> [u32; 4] {
        core::array::from_fn(|i| self.tune.hash_seed[i].load(Ordering::Acquire))
    }
    pub(crate) fn live_has_extents(&self) -> bool { self.live_feature_incompat() & INCOMPAT_EXTENTS != 0 }
    pub(crate) fn live_has_project(&self) -> bool { self.live_feature_ro_compat() & RO_COMPAT_PROJECT != 0 }

    pub(crate) fn get_tune(&self) -> Result<Ext4TuneParams, MountError> {
        let b = self.read_meta_byte_range(self.superblock_offset(), SUPERBLOCK_LEN)?;
        let mut mount_opts = [0; 64]; mount_opts.copy_from_slice(&b[OFF_MOUNT_OPTS..OFF_MOUNT_OPTS + 64]);
        Ok(Ext4TuneParams { set_flags: TUNE_SUPPORTED, checkinterval: rd32(&b, OFF_CHECKINTERVAL),
            errors_behavior: rd16(&b, SB_OFF_ERRORS), mnt_count: rd16(&b, SB_OFF_MNT_COUNT),
            max_mnt_count: rd16(&b, SB_OFF_MNT_COUNT + 2), raid_stride: rd16(&b, SB_OFF_RAID_STRIDE),
            last_check_time: u64::from(rd32(&b, OFF_LASTCHECK)), reserved_blocks: self.live_reserved_blocks(),
            blocks_count: self.sb.blocks_count(), default_mnt_opts: rd32(&b, SB_OFF_DEFAULT_MOUNT_OPTS),
            reserved_uid: u32::from(rd16(&b, OFF_DEF_RESUID)) | u32::from(rd16(&b, OFF_DEF_RESUID_HI)) << 16,
            reserved_gid: u32::from(rd16(&b, OFF_DEF_RESGID)) | u32::from(rd16(&b, OFF_DEF_RESGID_HI)) << 16,
            raid_stripe_width: rd32(&b, SB_OFF_RAID_STRIPE_WIDTH), encoding: rd16(&b, SB_OFF_ENCODING),
            encoding_flags: rd16(&b, SB_OFF_ENCODING_FLAGS), def_hash_alg: b[OFF_DEF_HASH],
            feature_compat: self.live_feature_compat(), feature_incompat: self.live_feature_incompat(),
            feature_ro_compat: self.live_feature_ro_compat(), set_feature_compat_mask: SET_COMPAT,
            set_feature_incompat_mask: SET_INCOMPAT, set_feature_ro_compat_mask: SET_RO_COMPAT,
            clear_feature_compat_mask: 0, clear_feature_incompat_mask: 0,
            clear_feature_ro_compat_mask: 0, mount_opts })
    }

    pub(crate) fn validate_tune(&self, mut p: Ext4TuneParams) -> Result<Ext4TuneParams, VfsError> {
        if !p.mount_opts.contains(&0) { return Err(VfsError::E2big); }
        if p.set_flags & !TUNE_SUPPORTED != 0 { return Err(VfsError::Eopnotsupp); }
        if p.set_flags & TUNE_ERRORS != 0 && p.errors_behavior > 3 { return Err(VfsError::Einval); }
        if p.set_flags & TUNE_RESERVED_BLOCKS != 0 && p.reserved_blocks > self.sb.blocks_count() / 2 { return Err(VfsError::Einval); }
        if p.set_flags & TUNE_DEF_HASH != 0 && (p.def_hash_alg > MAX_HASH_ALG || p.def_hash_alg == SIPHASH_ALG) { return Err(VfsError::Einval); }
        if p.set_flags & TUNE_FEATURES != 0 && p.set_flags & TUNE_EDIT_FEATURES != 0 { return Err(VfsError::Einval); }
        let (compat, incompat, ro) = (self.live_feature_compat(), self.live_feature_incompat(), self.live_feature_ro_compat());
        if p.set_flags & TUNE_FEATURES != 0 {
            p.set_feature_compat_mask = p.feature_compat & !compat;
            p.set_feature_incompat_mask = p.feature_incompat & !incompat;
            p.set_feature_ro_compat_mask = p.feature_ro_compat & !ro;
            p.clear_feature_compat_mask = !p.feature_compat & compat;
            p.clear_feature_incompat_mask = !p.feature_incompat & incompat;
            p.clear_feature_ro_compat_mask = !p.feature_ro_compat & ro;
            p.set_flags |= TUNE_EDIT_FEATURES;
        }
        if p.set_flags & TUNE_EDIT_FEATURES != 0 {
            if p.set_feature_compat_mask & !SET_COMPAT != 0 || p.set_feature_incompat_mask & !SET_INCOMPAT != 0
                || p.set_feature_ro_compat_mask & !SET_RO_COMPAT != 0 || p.clear_feature_compat_mask != 0
                || p.clear_feature_incompat_mask != 0 || p.clear_feature_ro_compat_mask != 0 {
                return Err(VfsError::Eopnotsupp);
            }
            p.set_feature_compat_mask &= !compat;
            p.set_feature_incompat_mask &= !incompat;
            p.set_feature_ro_compat_mask &= !ro;
            if p.set_feature_incompat_mask & INCOMPAT_CASEFOLD != 0 {
                if p.set_flags & TUNE_ENCODING == 0 { p.encoding = ENCODING_UTF8_12_1; p.set_flags |= TUNE_ENCODING; }
                if p.set_flags & TUNE_ENCODING_FLAGS == 0 { p.encoding_flags = 0; p.set_flags |= TUNE_ENCODING_FLAGS; }
            }
        }
        let enabling_casefold = p.set_feature_incompat_mask & INCOMPAT_CASEFOLD != 0;
        if p.set_flags & TUNE_ENCODING != 0 {
            if !enabling_casefold { return Err(VfsError::Einval); }
            if p.encoding == 0 { p.encoding = ENCODING_UTF8_12_1; }
            else if p.encoding != ENCODING_UTF8_12_1 { return Err(VfsError::Einval); }
        }
        if p.set_flags & TUNE_ENCODING_FLAGS != 0
            && (!enabling_casefold || p.encoding_flags & !ENCODING_FLAGS_MASK != 0) { return Err(VfsError::Einval); }
        p.feature_compat = compat | p.set_feature_compat_mask;
        p.feature_incompat = incompat | p.set_feature_incompat_mask;
        p.feature_ro_compat = ro | p.set_feature_ro_compat_mask;
        if p.set_flags & TUNE_DEF_HASH == 0 { p.def_hash_alg = self.live_def_hash(); }
        if p.set_feature_compat_mask & COMPAT_DIR_INDEX != 0 && p.def_hash_alg == 0 { p.def_hash_alg = 1; }
        if p.set_flags & TUNE_RESERVED_BLOCKS == 0 { p.reserved_blocks = self.live_reserved_blocks(); }
        Ok(p)
    }

    pub(crate) fn set_tune(&self, p: &Ext4TuneParams) -> Result<(), MountError> {
        // SAFETY: this sleepable mutex is the single writer for tune metadata;
        // no spinlock or transaction ownership is held while acquiring it.
        let _update = unsafe { self.tune.update.lock() };
        let mut applied = *p;
        applied.feature_compat = self.live_feature_compat() | p.set_feature_compat_mask;
        applied.feature_incompat = self.live_feature_incompat() | p.set_feature_incompat_mask;
        applied.feature_ro_compat = self.live_feature_ro_compat() | p.set_feature_ro_compat_mask;
        let mut seed = self.live_hash_seed();
        if p.set_feature_compat_mask & COMPAT_DIR_INDEX != 0 && seed == [0; 4] {
            let mut bytes = [0; 16]; crng::fill(&mut bytes);
            for i in 0..4 { seed[i] = u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap()); }
        }
        self.update_superblock_copies(|b| {
            if p.set_flags & TUNE_ERRORS != 0 { wr16(b, SB_OFF_ERRORS, p.errors_behavior); }
            if p.set_flags & TUNE_MNT_COUNT != 0 { wr16(b, SB_OFF_MNT_COUNT, p.mnt_count); }
            if p.set_flags & TUNE_MAX_MNT_COUNT != 0 { wr16(b, SB_OFF_MNT_COUNT + 2, p.max_mnt_count); }
            if p.set_flags & TUNE_CHECKINTERVAL != 0 { wr32(b, OFF_CHECKINTERVAL, p.checkinterval); }
            if p.set_flags & TUNE_LAST_CHECK != 0 { wr32(b, OFF_LASTCHECK, p.last_check_time as u32); }
            if p.set_flags & TUNE_RESERVED_BLOCKS != 0 {
                wr32(b, SB_OFF_R_BLOCKS_LO, p.reserved_blocks as u32); wr32(b, SB_OFF_R_BLOCKS_HI, (p.reserved_blocks >> 32) as u32);
            }
            if p.set_flags & TUNE_RESERVED_UID != 0 {
                wr16(b, OFF_DEF_RESUID, p.reserved_uid as u16); wr16(b, OFF_DEF_RESUID_HI, (p.reserved_uid >> 16) as u16);
            }
            if p.set_flags & TUNE_RESERVED_GID != 0 {
                wr16(b, OFF_DEF_RESGID, p.reserved_gid as u16); wr16(b, OFF_DEF_RESGID_HI, (p.reserved_gid >> 16) as u16);
            }
            if p.set_flags & TUNE_DEFAULT_MNT_OPTS != 0 { wr32(b, SB_OFF_DEFAULT_MOUNT_OPTS, p.default_mnt_opts); }
            if p.set_flags & TUNE_DEF_HASH != 0 { b[OFF_DEF_HASH] = p.def_hash_alg; }
            if p.set_flags & TUNE_RAID_STRIDE != 0 { wr16(b, SB_OFF_RAID_STRIDE, p.raid_stride); }
            if p.set_flags & TUNE_RAID_STRIPE_WIDTH != 0 { wr32(b, SB_OFF_RAID_STRIPE_WIDTH, p.raid_stripe_width); }
            if p.set_flags & TUNE_ENCODING != 0 { wr16(b, SB_OFF_ENCODING, p.encoding); }
            if p.set_flags & TUNE_ENCODING_FLAGS != 0 { wr16(b, SB_OFF_ENCODING_FLAGS, p.encoding_flags); }
            let n = p.mount_opts.iter().position(|&v| v == 0).unwrap();
            b[OFF_MOUNT_OPTS..OFF_MOUNT_OPTS + 64].fill(0);
            b[OFF_MOUNT_OPTS..OFF_MOUNT_OPTS + n].copy_from_slice(&p.mount_opts[..n]);
            if p.set_flags & TUNE_EDIT_FEATURES != 0 {
                wr32(b, SB_OFF_FEATURE_COMPAT, rd32(b, SB_OFF_FEATURE_COMPAT) | p.set_feature_compat_mask);
                wr32(b, SB_OFF_FEATURE_INCOMPAT, rd32(b, SB_OFF_FEATURE_INCOMPAT) | p.set_feature_incompat_mask);
                wr32(b, SB_OFF_FEATURE_RO_COMPAT, rd32(b, SB_OFF_FEATURE_RO_COMPAT) | p.set_feature_ro_compat_mask);
                if p.set_feature_compat_mask & COMPAT_DIR_INDEX != 0 {
                    for (i, word) in seed.iter().enumerate() { wr32(b, OFF_HASH_SEED + i * 4, *word); }
                    b[OFF_DEF_HASH] = p.def_hash_alg;
                }
                if p.set_feature_incompat_mask & INCOMPAT_CSUM_SEED != 0 { wr32(b, SB_OFF_CHECKSUM_SEED, self.sb.metadata_csum_seed()); }
            }
            if p.set_flags & TUNE_FORCE_FSCK != 0 { wr16(b, SB_OFF_STATE, rd16(b, SB_OFF_STATE) | EXT4_ERROR_FS); }
        })?;
        self.tune.publish(&applied, seed);
        if p.set_feature_incompat_mask & INCOMPAT_CASEFOLD != 0 {
            if let Some(sb) = self.vfs_superblock() {
                vfs::dentry::casefold::sb_enable_casefold(&sb, "utf8", p.encoding_flags & 1 != 0)
                    .map_err(|_| MountError::BadBlock)?;
            }
        }
        Ok(())
    }
}
