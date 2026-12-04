// `unlocked_ioctl` request/reply shapes for [`super::FileOps::unlocked_ioctl`].
// Pure ABI-adjacent data: the usercopy stays in the syscall layer, so a backend
// sees an already-decoded command and returns an already-typed payload.

use alloc::vec::Vec;

/// Int-valued Linux `unlocked_ioctl` queue queries whose copy_to_user remains
/// owned by the syscall ABI layer. # C: O(1)
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum IoctlIntCmd {
    /// `FIONREAD` / `SIOCINQ` — readable bytes or next datagram length.
    Fionread,
    /// `SIOCOUTQ` / `TIOCOUTQ` — protocol-defined outgoing queued bytes.
    Siocoutq,
    /// `SIOCOUTQNSD` — TCP bytes not yet handed to transmission.
    Siocoutqnsd,
    /// `SIOCATMARK` — whether the next TCP stream byte is the urgent mark.
    Siocatmark,
}

/// Native fields of ext4's 232-byte online-tuning ABI. Padding is owned and
/// zeroed by the syscall codec, never exposed to filesystem backends.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Ext4TuneParams {
    pub set_flags: u32, pub checkinterval: u32,
    pub errors_behavior: u16, pub mnt_count: u16, pub max_mnt_count: u16, pub raid_stride: u16,
    pub last_check_time: u64, pub reserved_blocks: u64, pub blocks_count: u64,
    pub default_mnt_opts: u32, pub reserved_uid: u32, pub reserved_gid: u32,
    pub raid_stripe_width: u32, pub encoding: u16, pub encoding_flags: u16,
    pub def_hash_alg: u8,
    pub feature_compat: u32, pub feature_incompat: u32, pub feature_ro_compat: u32,
    pub set_feature_compat_mask: u32, pub set_feature_incompat_mask: u32,
    pub set_feature_ro_compat_mask: u32, pub clear_feature_compat_mask: u32,
    pub clear_feature_incompat_mask: u32, pub clear_feature_ro_compat_mask: u32,
    pub mount_opts: [u8; 64],
}

/// Native `struct ext4_new_group_input` copied by the syscall ABI owner.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Ext4NewGroupInput {
    pub group: u32,
    pub block_bitmap: u64,
    pub inode_bitmap: u64,
    pub inode_table: u64,
    pub blocks_count: u32,
    pub reserved_blocks: u16,
}

pub const EXT4_TUNE_FL_ERRORS_BEHAVIOR: u32 = 0x0000_0001;
pub const EXT4_TUNE_FL_MNT_COUNT: u32 = 0x0000_0002;
pub const EXT4_TUNE_FL_MAX_MNT_COUNT: u32 = 0x0000_0004;
pub const EXT4_TUNE_FL_CHECKINTRVAL: u32 = 0x0000_0008;
pub const EXT4_TUNE_FL_LAST_CHECK_TIME: u32 = 0x0000_0010;
pub const EXT4_TUNE_FL_RESERVED_BLOCKS: u32 = 0x0000_0020;
pub const EXT4_TUNE_FL_RESERVED_UID: u32 = 0x0000_0040;
pub const EXT4_TUNE_FL_RESERVED_GID: u32 = 0x0000_0080;
pub const EXT4_TUNE_FL_DEFAULT_MNT_OPTS: u32 = 0x0000_0100;
pub const EXT4_TUNE_FL_DEF_HASH_ALG: u32 = 0x0000_0200;
pub const EXT4_TUNE_FL_RAID_STRIDE: u32 = 0x0000_0400;
pub const EXT4_TUNE_FL_RAID_STRIPE_WIDTH: u32 = 0x0000_0800;
pub const EXT4_TUNE_FL_MOUNT_OPTS: u32 = 0x0000_1000;
pub const EXT4_TUNE_FL_FEATURES: u32 = 0x0000_2000;
pub const EXT4_TUNE_FL_EDIT_FEATURES: u32 = 0x0000_4000;
pub const EXT4_TUNE_FL_FORCE_FSCK: u32 = 0x0000_8000;
pub const EXT4_TUNE_FL_ENCODING: u32 = 0x0001_0000;
pub const EXT4_TUNE_FL_ENCODING_FLAGS: u32 = 0x0002_0000;
pub const EXT4_TUNE_OPS_SUPPORTED: u32 = 0x0003_ffff;

impl Default for Ext4TuneParams {
    fn default() -> Self {
        Self { set_flags: 0, checkinterval: 0, errors_behavior: 0, mnt_count: 0,
            max_mnt_count: 0, raid_stride: 0, last_check_time: 0, reserved_blocks: 0,
            blocks_count: 0, default_mnt_opts: 0, reserved_uid: 0, reserved_gid: 0,
            raid_stripe_width: 0, encoding: 0, encoding_flags: 0, def_hash_alg: 0,
            feature_compat: 0, feature_incompat: 0, feature_ro_compat: 0,
            set_feature_compat_mask: 0, set_feature_incompat_mask: 0,
            set_feature_ro_compat_mask: 0, clear_feature_compat_mask: 0,
            clear_feature_incompat_mask: 0, clear_feature_ro_compat_mask: 0,
            mount_opts: [0; 64] }
    }
}

/// Fully copied and validated `FS_IOC_ENABLE_VERITY` argument.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerityEnableArg {
    pub hash_algorithm: u32,
    pub block_size: u32,
    pub salt: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Linux `file_operations->unlocked_ioctl` operations whose usercopy remains
/// in the syscall ABI layer. # C: O(1)
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileIoctlCmd {
    /// `EXT4_IOC_GETVERSION` / legacy `FS_IOC_GETVERSION`.
    GetVersion,
    /// Pre-copyin admission for `EXT4_IOC_SETVERSION`.
    SetVersionPrepare,
    /// `EXT4_IOC_SETVERSION` / legacy `FS_IOC_SETVERSION`.
    SetVersion(u32),
    /// `FS_IOC_GETFSLABEL` on filesystem-specific `f_op->unlocked_ioctl`.
    GetFsLabel,
    /// Pre-copyin admission for `FS_IOC_SETFSLABEL`; carries CAP_SYS_ADMIN.
    SetFsLabelPrepare(bool),
    /// `FS_IOC_SETFSLABEL`: exact ext4 16-byte on-disk label payload.
    SetFsLabel([u8; 16]),
    /// `EXT4_IOC_GETFSUUID`: ext4's canonical 16-byte filesystem UUID.
    GetExt4FsUuid,
    /// Pre-copyin admission for `EXT4_IOC_SETFSUUID`; carries CAP_SYS_ADMIN.
    SetExt4FsUuidPrepare(bool),
    /// `EXT4_IOC_SETFSUUID`: exact ext4 superblock UUID payload.
    SetExt4FsUuid([u8; 16]),
    /// `EXT4_IOC_GET_TUNE_SB_PARAM`.
    GetExt4Tune,
    /// Capability admission before tune-parameter usercopy.
    SetExt4TunePrepare(bool),
    /// Validate and normalize a copied tune request before mount-write admission.
    ValidateExt4Tune(Ext4TuneParams),
    /// Publish a validated tune request.
    SetExt4Tune(Ext4TuneParams),
    /// `EXT4_IOC_SWAP_BOOT`; carries CAP_SYS_ADMIN after mount-write admission.
    SwapExt4Boot(bool),
    /// Warm this inode's complete extent tree into the canonical metadata cache.
    Ext4PrecacheExtents,
    /// Drop discretionary cached extent metadata; carries owner-or-capable admission.
    Ext4ClearEsCache,
    /// Return the userspace-visible ext4 inode state flags.
    Ext4GetState,
    /// Force the filesystem shutdown; carries validated mode and CAP_SYS_ADMIN.
    Ext4Shutdown { mode: u32, cap_sys_admin: bool },
    /// Flush and optionally erase the journal; carries validated flags and capability.
    Ext4Checkpoint { flags: u32, cap_sys_admin: bool },
    /// Validate ext4 online-resize admission before mount-write acquisition.
    Ext4ResizePrepare { cap_sys_resource: bool, reject_bigalloc: bool },
    /// Release the current execution context's ext4 online-resize admission.
    Ext4ResizeEnd,
    /// Extend the existing final ext4 group; carries CAP_SYS_RESOURCE admission.
    Ext4GroupExtend { blocks: u64, cap_sys_resource: bool },
    /// Add the next ext4 group from the native legacy layout record.
    Ext4GroupAdd { input: Ext4NewGroupInput, cap_sys_resource: bool },
    /// Grow ext4 to an exact block count through the shared resize engine.
    Ext4ResizeFs { blocks: u64, cap_sys_resource: bool },
    /// Generic fs-verity enable request after all indirect usercopy.
    EnableVerity(VerityEnableArg),
    /// Return the enforced fs-verity measurement; ABI capacity stays in syscall code.
    MeasureVerity,
    /// Read one fs-verity metadata stream at a validated offset and length.
    ReadVerityMetadata { kind: u64, offset: u64, length: u64 },
    /// Pre-copyin admission for `FITRIM`; carries CAP_SYS_ADMIN.
    FitTrimPrepare(bool),
    /// `FITRIM`: filesystem trim request after ABI-layer usercopy.
    FitTrim { start: u64, len: u64, minlen: u64 },
    /// FAT/VFAT legacy attribute ioctl after its user argument was copied in.
    FatGetAttributes,
    FatSetAttributes { attr: u32, cap_linux_immutable: bool },
    /// VFAT legacy directory aliases. The payload is the native 64-bit
    /// `struct __fat_dirent[2]` byte image and its valid length.
    FatReadDir { short_only: bool },
}

/// Return payload for [`FileOps::unlocked_ioctl`]. # C: O(1)
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileIoctlReply {
    /// ioctl succeeded without a scalar payload.
    Done,
    /// ioctl returned a 32-bit scalar copied by the ABI layer.
    U32(u32),
    /// ioctl returned an ext4 label buffer including the trailing NUL byte.
    Label([u8; 17]),
    /// Exact ext4 filesystem UUID payload.
    Uuid([u8; 16]),
    /// Ext4 online-tuning parameters or their validated normalized form.
    Ext4Tune(Ext4TuneParams),
    /// FITRIM bytes successfully discarded, copied back into `range.len`.
    FitTrim(u64),
    /// fs-verity digest algorithm and exact formatted digest bytes.
    VerityDigest { algorithm: u16, digest: Vec<u8> },
    /// fs-verity metadata bytes; ioctl return value is this vector's length.
    VerityMetadata(Vec<u8>),
    /// Fixed-size filesystem-specific byte payload plus its valid length.
    Bytes([u8; 560], usize),
}
