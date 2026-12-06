//! `vfs_getattr` / `generic_fillattr`: the stat-family attribute assembly path.
//!
//! A single `Inode::getattr` inode-op (default `generic_fillattr`) assembles
//! the `Kstat` every stat-family syscall encodes, replacing the field-by-field
//! `S_IF*` mapping duplicated across
//! stat/lstat/fstat/newfstatat/statx. Backends that carry native metadata
//! (ext4) override `getattr`; pseudo-fs use the default.

extern crate alloc;
use crate::idmap::Idmap;
use crate::inode::Inode;
use crate::superblock::SuperBlock;
use crate::timespec::Timespec64;
use crate::types::FileType;

/// `S_IF*` file-type bits as the `u32` `Kstat`/stat-ABI surface. Re-derived
/// from the canonical `Umode` (`u16`) defs in `types` — single source of
/// truth, no duplicated magic literals. `mode` (`Kstat`) is `u32`, so these
/// stay `u32` for byte-identical OR-packing with the permission bits.
pub const S_IFMT:   u32 = crate::types::S_IFMT   as u32;
pub const S_IFSOCK: u32 = crate::types::S_IFSOCK as u32;
pub const S_IFLNK:  u32 = crate::types::S_IFLNK  as u32;
pub const S_IFREG:  u32 = crate::types::S_IFREG  as u32;
pub const S_IFBLK:  u32 = crate::types::S_IFBLK  as u32;
pub const S_IFDIR:  u32 = crate::types::S_IFDIR  as u32;
pub const S_IFCHR:  u32 = crate::types::S_IFCHR  as u32;
pub const S_IFIFO:  u32 = crate::types::S_IFIFO  as u32;

/// `STATX_*` result-mask bits (statx(2) ABI) — set in
/// `Kstat::result_mask` for each field the backend actually filled, so the
/// `statx(2)` ABI can report `stx_mask` exactly. `generic_fillattr` always
/// populates the `STATX_BASIC_STATS` set; `STATX_BTIME` is added only when the
/// inode carries a real creation time.
pub const STATX_TYPE:        u32 = 0x0000_0001;
pub const STATX_MODE:        u32 = 0x0000_0002;
pub const STATX_NLINK:       u32 = 0x0000_0004;
pub const STATX_UID:         u32 = 0x0000_0008;
pub const STATX_GID:         u32 = 0x0000_0010;
pub const STATX_ATIME:       u32 = 0x0000_0020;
pub const STATX_MTIME:       u32 = 0x0000_0040;
pub const STATX_CTIME:       u32 = 0x0000_0080;
pub const STATX_INO:         u32 = 0x0000_0100;
pub const STATX_SIZE:        u32 = 0x0000_0200;
pub const STATX_BLOCKS:      u32 = 0x0000_0400;
/// The eleven base fields every `vfs_getattr` resolves (Linux `STATX_BASIC_STATS`).
pub const STATX_BASIC_STATS: u32 = STATX_TYPE | STATX_MODE | STATX_NLINK | STATX_UID
    | STATX_GID | STATX_ATIME | STATX_MTIME | STATX_CTIME | STATX_INO | STATX_SIZE | STATX_BLOCKS;
pub const STATX_BTIME:       u32 = 0x0000_0800;
/// `STATX_DIOALIGN` — the caller wants (or the backend filled) the direct-I/O
/// alignment pair. Request-GATED on purpose: resolving it can cost real work on
/// a backend that has to consult the device, so a plain stat must not pay it.
pub const STATX_DIOALIGN:    u32 = 0x0000_2000;
/// Atomic-write unit fields and support attribute are request-gated because
/// deriving them may consult filesystem and queue geometry.
pub const STATX_WRITE_ATOMIC: u32 = 0x0001_0000;
/// `STATX_CHANGE_COOKIE` (statx(2) ABI, bit 30) — the
/// caller wants / the kernel filled `stx_change_attr`, the opaque monotonic
/// change cookie an NFS-style client compares to detect a modification without
/// re-reading content. Only [`vfs_getattr_mask`] sets it (gated on the request
/// mask, like Linux), because querying the cookie LATCHES the inode's i_version
/// QUERIED flag — a plain stat must not pay that side effect.
pub const STATX_CHANGE_COOKIE: u32 = 0x4000_0000;

/// `query_flags` sync selector reaching `i_op->getattr`. Defined here, at the
/// layer both the syscall shim and every backend can see, so there is one copy:
/// the shim validates the selector and the backend acts on it, and a second
/// definition beside the shim would be free to disagree.
///
/// `FORCE_SYNC` demands fresh attributes from the authority; `DONT_SYNC`
/// permits a cached answer. Local filesystems are free to ignore both — their
/// attributes are always current — which is why only the network-backed
/// backends read them.
pub const AT_STATX_FORCE_SYNC: u32 = 0x2000;
/// See [`AT_STATX_FORCE_SYNC`].
pub const AT_STATX_DONT_SYNC:  u32 = 0x4000;
/// The two-bit selector; BOTH bits set is `EINVAL` at the shim.
pub const AT_STATX_SYNC_TYPE:  u32 = AT_STATX_FORCE_SYNC | AT_STATX_DONT_SYNC;

/// `STATX_ATTR_*` bits (statx(2) ABI) — reported in
/// `Kstat::attributes`, masked by `Kstat::attributes_mask` (the set of
/// attributes the backend understands). `generic_fillattr` translates the VFS
/// `i_flags` `S_IMMUTABLE`/`S_APPEND` bits into the matching attr bits.
/// `STATX_ATTR_COMPRESSED` — the filesystem stores the contents compressed.
pub const STATX_ATTR_COMPRESSED: u64 = 0x0000_0004;
pub const STATX_ATTR_IMMUTABLE: u64 = 0x0000_0010;
pub const STATX_ATTR_APPEND:    u64 = 0x0000_0020;
/// `STATX_ATTR_NODUMP` — the file is excluded from a dump.
pub const STATX_ATTR_NODUMP:    u64 = 0x0000_0040;
/// `STATX_ATTR_ENCRYPTED` — the contents need a key to decrypt.
pub const STATX_ATTR_ENCRYPTED: u64 = 0x0000_0800;
/// `STATX_ATTR_AUTOMOUNT` — the resolved inode is a mount trigger
/// (an automount point, `IS_AUTOMOUNT`).
pub const STATX_ATTR_AUTOMOUNT: u64 = 0x0000_1000;
/// `STATX_ATTR_VERITY` — the file is verity-protected.
pub const STATX_ATTR_VERITY:    u64 = 0x0010_0000;
/// `STATX_ATTR_DAX` — the inode is served directly from persistent memory.
pub const STATX_ATTR_DAX:       u64 = 0x0020_0000;
pub const STATX_ATTR_WRITE_ATOMIC: u64 = 0x0040_0000;
/// The pair the VFS advertises as authoritative on EVERY inode,
/// independent of the backend. A backend's own
/// `attributes_mask` is OR'd on top.
pub const KSTAT_ATTR_VFS_LEVEL: u64 = STATX_ATTR_AUTOMOUNT | STATX_ATTR_DAX;

/// Resolved inode attributes (the `stat`/`statx` result struct). `mode` carries the
/// `S_IF*` type bits OR'd with the permission bits. `fsid` is the raw
/// filesystem identity (`Inode::fsid`); the syscall layer encodes it into the
/// ABI `dev_t`. `result_mask` reports exactly which fields are valid (statx
/// `stx_mask`); `attributes`/`attributes_mask` carry the `STATX_ATTR_*`
/// flag report (statx `stx_attributes`/`stx_attributes_mask`); `btime` is
/// the creation time, `Some` exactly when `STATX_BTIME` is set in `result_mask`.
/// `change_cookie` is the statx `stx_change_attr`, valid only when
/// `STATX_CHANGE_COOKIE` is set in `result_mask` (filled by [`vfs_getattr_mask`]
/// from the inode `i_version`).
#[derive(Clone, Copy, Default)]
pub struct Kstat {
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u32,
    pub size: u64,
    pub blksize: u32,
    pub blocks: u64,
    pub atime: Timespec64,
    pub mtime: Timespec64,
    pub ctime: Timespec64,
    /// Creation time; `None` (and no `STATX_BTIME` in `result_mask`) on a
    /// backend that stores none.
    pub btime: Option<Timespec64>,
    pub dev: crate::Devt,
    pub change_cookie: u64,
    /// Direct-I/O memory-buffer alignment, valid only with `STATX_DIOALIGN` in
    /// `result_mask`.
    pub dio_mem_align: u32,
    /// Direct-I/O file-offset and length alignment, valid only with
    /// `STATX_DIOALIGN` in `result_mask`.
    pub dio_offset_align: u32,
    pub atomic_write_unit_min: u32,
    pub atomic_write_unit_max: u32,
    pub atomic_write_segments_max: u32,
    pub atomic_write_unit_max_opt: u32,
    pub result_mask: u32,
    pub attributes: u64,
    pub attributes_mask: u64,
}

/// `new_encode_dev`: pack a `(major, minor)`
/// pair into the 32-bit `st_rdev` ABI surface with the huge-dev split — minor's
/// low 8 bits in `[0..8)`, the 12-bit major in `[8..20)`, and minor's HIGH bits
/// in `[20..32)`. The high-minor split is what lets a minor exceed 255 (e.g.
/// dynamic char minors, loop/dm devices) without clobbering the major field;
/// the naive `(major<<8)|minor` legacy form silently truncates those. Byte-
/// identical to `Devt::new(major, minor).raw()` — the one encoding every
/// `Inode::rdev()` impl reports, so `generic_fillattr` copies it through
/// verbatim for device nodes and reports 0 for everything else. # C: O(1)
pub const fn encode_dev(major: u32, minor: u32) -> u32 {
    (minor & 0xff) | ((major & 0xfff) << 8) | ((minor & !0xff) << 12)
}

/// Encode a detached synthetic inode's filesystem identity for userspace.
/// Mounted inodes use their superblock's device directly. # C: O(log N_fs)
pub fn fsid_to_dev(fsid: u64) -> u64 {
    crate::devnode::huge_encode_dev(st_dev_for_fsid(fsid))
}

/// `st_dev` identity registry — maps each opaque filesystem identity
/// (`Inode::fsid()`: a per-instance anon `s_dev` OR a per-fs-type constant like
/// `DEVFS_FSID`) to the stable KERNEL anon `dev_t` `(0, minor)` it presents.
/// Pseudo-filesystems that share one constant identity across every inode (and
/// have no per-instance `s_dev`) get a single reserved minor here; per-instance
/// `s_dev` values are anon devs already and pass straight through.
/// # C: O(log N_fs)
static ST_DEV_MAP: sync::Spinlock<alloc::collections::BTreeMap<u64, u32>, sync::Superblock>
    = sync::Spinlock::new(alloc::collections::BTreeMap::new());

/// Map a filesystem identity (`Inode::fsid()`) to the stable KERNEL anon `dev_t`
/// `(0, minor)` it presents to userspace. An identity that is ALREADY a real
/// anon `dev_t` from [`crate::superblock::next_anon_dev`] (major 0, minor in the
/// live anon range) passes through unchanged; a large per-fs-type constant
/// (`0x0102_1994_…`, `CGROUP2_FSID`, …) is assigned — once, stably — a fresh
/// reserved minor from the shared `unnamed_dev_ida` allocator. `0` (a truly anon
/// SB-less inode: pipe/socket) maps to `0`, matching Linux `st_dev == 0`. The
/// single source of truth behind [`fsid_to_dev`]. # C: O(log N_fs)
pub fn st_dev_for_fsid(fsid: u64) -> u32 {
    if fsid == 0 { return 0; }
    // A `next_anon_dev` result is `MKDEV(0, minor)` == `minor` (major 0), so it
    // already fits the kernel `dev_t` minor field — present it directly.
    if fsid <= crate::devnode::MINORMASK as u64 { return fsid as u32; }
    let mut m = ST_DEV_MAP.lock();
    if let Some(&d) = m.get(&fsid) { return d; }
    let d = crate::devnode::mkdev(0, crate::superblock::alloc_anon_minor());
    m.insert(fsid, d);
    d
}

#[cfg(test)]
mod dev_tests {
    use crate::devnode::{Devt, mkdev, kdev_major, kdev_minor, new_encode_dev, new_decode_dev, huge_encode_dev, MINORMASK};

    /// `new_decode_dev` is the exact inverse of `new_encode_dev` across the
    /// high-minor split — the `ustat(2)` argument path depends on it landing
    /// back on the same KERNEL `dev_t` the superblock registry keys on, so a
    /// one-sided encode test would not catch a decode that drops minor's
    /// high bits. # C: O(N samples)
    #[test]
    fn decode_dev_inverts_encode_dev() {
        for (ma, mi) in [(0u32, 1u32), (0, 21), (1, 3), (8, 0), (10, 200), (4, 300), (89, 1), (8, 70000), (0xfff, 0xfffff)] {
            let kd = mkdev(ma, mi);
            assert_eq!(new_decode_dev(new_encode_dev(kd)), kd, "roundtrip {ma}:{mi}");
            assert_eq!(kdev_major(new_decode_dev(new_encode_dev(kd))), ma, "major {ma}:{mi}");
            assert_eq!(kdev_minor(new_decode_dev(new_encode_dev(kd))), mi, "minor {ma}:{mi}");
        }
    }

    /// `MKDEV`/`MAJOR`/`MINOR` round-trip on a KERNEL `dev_t` (12:20 split),
    /// including a high minor that overflows the legacy 8-bit field. # C: O(1)
    #[test]
    fn mkdev_major_minor_roundtrip() {
        for (ma, mi) in [(0u32, 1u32), (0, 21), (1, 3), (8, 0), (10, 200), (240, 0xfffff), (4, 65535)] {
            let kd = mkdev(ma, mi);
            assert_eq!(kdev_major(kd), ma, "major {ma}:{mi}");
            assert_eq!(kdev_minor(kd), mi & MINORMASK, "minor {ma}:{mi}");
        }
    }

    /// `new_encode_dev`/`huge_encode_dev` reproduce the glibc wire form, and the
    /// [`Devt`] user wrapper decodes it back to the same `(major, minor)` — the
    /// `st_rdev` ABI contract, high-minor split included. # C: O(1)
    #[test]
    fn encode_dev_matches_devt_and_decodes() {
        for (ma, mi) in [(1u32, 3u32), (10, 200), (4, 300), (89, 1), (8, 70000)] {
            let kd = mkdev(ma, mi);
            let enc = new_encode_dev(kd);
            assert_eq!(huge_encode_dev(kd), enc as u64, "huge==new for {ma}:{mi}");
            assert_eq!(Devt::new(ma, mi).raw(), enc, "Devt::new packs new_encode_dev {ma}:{mi}");
            let d = Devt::from_raw(enc);
            assert_eq!((d.major(), d.minor()), (ma, mi), "Devt decode {ma}:{mi}");
            assert_eq!(d.to_kdev(), kd, "Devt->kdev {ma}:{mi}");
        }
    }

    /// Every `fsid_to_dev` result must be a REAL anon `dev_t` (major 0) and fit
    /// Linux's effective 32-bit `dev_t`: the autofs `AUTOFS_DEV_IOCTL_OPENMOUNT`
    /// devid field is a `__u32`, so a value above `u32::MAX` would truncate and
    /// never match the registry (the binfmt_misc automount wedge root cause).
    /// # C: O(N samples)
    #[test]
    fn fsid_to_dev_real_anon_and_stable() {
        for fsid in [0u64, 1, 256, 0x0102_1994_0000_0003, 0x0000_0001_0000_000e, u64::MAX] {
            let d = super::fsid_to_dev(fsid);
            assert!(d <= u32::MAX as u64, "fsid {fsid:#x} -> dev {d:#x} exceeds u32");
            assert_eq!(d, super::fsid_to_dev(fsid), "fsid_to_dev not deterministic");
            // Decode back: major must be 0 (anon block device, Linux nodev fs).
            let major = ((d >> 8) & 0xfff) as u32 | ((d >> 32) & !0xfff) as u32;
            assert_eq!(major, 0, "fsid {fsid:#x} -> dev {d:#x} is not a (0,minor) anon dev");
        }
        // Distinct identities → distinct st_dev (the property userspace mount-
        // boundary detection relies on).
        let a = super::fsid_to_dev(0x0102_1994_0000_00aa);
        let b = super::fsid_to_dev(0x0102_1994_0000_00bb);
        assert_ne!(a, b, "distinct fsids must map to distinct st_dev");
        assert_eq!(a, super::fsid_to_dev(0x0102_1994_0000_00aa), "stable across calls");
    }

    /// A `mknod` char-device inode carries a real `(major, minor)` `i_rdev`;
    /// `generic_fillattr` reports it in `Kstat::rdev` in the glibc wire form,
    /// decodable back to the original pair (high-minor split included). # C: O(1)
    #[test]
    fn mknod_chardev_st_rdev_roundtrip() {
        use alloc::sync::Weak;
        use crate::devnode::make_device_node_inode;
        use crate::types::FileType;
        for (ma, mi) in [(1u32, 3u32), (10, 200), (4, 300)] {
            let inode = make_device_node_inode(7, FileType::CharDev, Devt::new(ma, mi), 0o666, Weak::new());
            let st = super::generic_fillattr(&inode, &crate::idmap::IDENTITY);
            assert_eq!(st.mode & super::S_IFMT, super::S_IFCHR, "char type bits {ma}:{mi}");
            let d = Devt::from_raw(st.rdev);
            assert_eq!((d.major(), d.minor()), (ma, mi), "st_rdev decode {ma}:{mi}");
        }
        // A regular file reports st_rdev == 0 (Linux leaves it clear).
        let reg = crate::inode::InodeBuilder::new(8, super::S_IFREG | 0o644,
            crate::inode_ops::default_inode_ops(), crate::file_ops::default_file_ops()).build();
        let st = super::generic_fillattr(&reg, &crate::idmap::IDENTITY);
        assert_eq!(st.rdev, 0, "regular file st_rdev clear");
    }
}

/// Linux-shaped permission fallback for inodes without a native mode
/// (`Inode::perm() == None` and no overlay). # C: O(1)
pub fn default_perm_for(ft: FileType) -> u16 {
    match ft {
        FileType::Directory => 0o755,
        FileType::Symlink   => 0o777,
        FileType::CharDev | FileType::BlockDev => 0o666,
        FileType::Fifo | FileType::Socket => 0o666,
        FileType::Regular   => 0o644,
    }
}

/// `generic_fillattr` — assemble a `Kstat` from the inode's own fields, applying
/// the mount `idmap` to the owner ids. An identity idmap returns the raw fs ids,
/// so the output is byte-identical to the pre-idmap stat path. # C: O(1)
pub fn generic_fillattr(inode: &Inode, idmap: &Idmap) -> Kstat {
    let sb = inode.i_sb();
    generic_fillattr_with_super(inode, idmap, sb.as_deref())
}

/// Fill attributes using the owning superblock pinned for this inode operation.
/// A detached inode uses its own block size and synthetic identity. # C: O(1)
pub fn generic_fillattr_with_super(inode: &Inode, idmap: &Idmap, sb: Option<&SuperBlock>) -> Kstat {
    let ft = inode.file_type();
    // ONE place builds the `S_IFMT` half of the mode: `FileType::to_ifmt`
    // (shared with `Inode::i_mode`). `st_rdev` is only meaningful for device
    // nodes — Linux leaves it 0 for everything else.
    let type_bits: u32 = ft.to_ifmt() as u32;
    let rdev: u32 = match ft {
        FileType::CharDev | FileType::BlockDev => inode.rdev(),
        _ => 0,
    };
    let perm = inode.perm().unwrap_or_else(|| default_perm_for(ft));
    let raw_uid = inode.uid().unwrap_or(0);
    let raw_gid = inode.gid().unwrap_or(0);
    // `st_blksize` is a SUPERBLOCK property (Linux `s_blocksize`), not a
    // per-inode one: route through the owning SB so every inode on one fs
    // reports its mount's block size. `blksize()` is only the fallback for
    // SB-less anon inodes (pidfd/pipe/socket — pending D35's anon SB). The same
    // effective allocation unit also drives `st_blocks` (see `blocks_for`).
    let bsize = inode.blksize_with_super(sb);
    let size = inode.size();
    let blocks = inode.blocks();
    // `stx_btime` is only valid when the inode stores a real creation time.
    // Linux omits `STATX_BTIME` from `stx_mask` otherwise (it does NOT fall
    // back to ctime) — pseudo-fs without an `i_crtime` leave the bit clear.
    let btime = inode.btime();
    let btime_bit = if btime.is_some() { STATX_BTIME } else { 0 };
    // `stx_attributes` mirrors the VFS `i_flags` (Linux `generic_fillattr` does
    // not set them; `vfs_getattr` ORs the per-fs `stx_attributes` reported via
    // `request_mask`). The generic backend understands exactly the two flags
    // the VFS itself enforces — immutable (write-deny) and append-only — so the
    // `attributes_mask` advertises only those as authoritative.
    let iflags = inode.i_flags();
    let mut attributes = 0u64;
    if iflags & crate::inode::S_IMMUTABLE != 0 { attributes |= STATX_ATTR_IMMUTABLE; }
    if iflags & crate::inode::S_APPEND    != 0 { attributes |= STATX_ATTR_APPEND; }
    Kstat {
        ino:      inode.ino(),
        mode:     type_bits | perm as u32,
        nlink:    inode.nlink(),
        uid:      idmap.map_out_uid(raw_uid),
        gid:      idmap.map_out_gid(raw_gid),
        rdev,
        size,
        blksize:  bsize,
        // Linux `generic_fillattr`: `stat->blocks = inode->i_blocks`. A backend
        // that maintains a real `i_blocks` (sparse/preallocated extents) reports
        // it verbatim; only an inode that never set it (`0`) falls back to the
        // size-rounded estimate (`blocks_for`). The old code ALWAYS estimated,
        // silently discarding a stored `i_blocks` — wrong for a sparse file
        // (over-count) or a file with preallocation past EOF (under-count). D20.
        blocks:   if blocks != 0 { blocks } else { blocks_for(size, bsize) },
        atime:    inode.atime().unwrap_or_default(),
        mtime:    inode.mtime().unwrap_or_default(),
        ctime:    inode.ctime().unwrap_or_default(),
        btime,
        dev:      inode.stat_dev_with_super(sb),
        // `change_cookie` is NOT filled here: querying the i_version latches the
        // QUERIED flag, a side effect a plain stat must avoid. Only the
        // request-mask-gated `vfs_getattr_mask` populates it (Linux gates the
        // change-cookie on `STATX_CHANGE_COOKIE` for the same reason).
        change_cookie: 0,
        // The direct-I/O alignment pair is request-gated and backend-supplied;
        // the generic fill leaves it clear, and `STATX_DIOALIGN` stays out of
        // `result_mask` so a caller cannot read a fabricated alignment.
        dio_mem_align: 0,
        dio_offset_align: 0,
        atomic_write_unit_min: 0,
        atomic_write_unit_max: 0,
        atomic_write_segments_max: 0,
        atomic_write_unit_max_opt: 0,
        // Every base field above is filled; add BTIME only when present so
        // `stx_mask` reflects exactly the valid fields, no more.
        result_mask: STATX_BASIC_STATS | btime_bit,
        attributes,
        attributes_mask: STATX_ATTR_IMMUTABLE | STATX_ATTR_APPEND,
    }
}

/// Fill the request-gated atomic-write report. A zero minimum is a known
/// unsupported answer: mask bits are still set while values and support stay
/// clear. Linux 7.2 exposes exactly one user segment. # C: O(1)
pub fn fill_statx_atomic_writes(st: &mut Kstat, unit_min: u32, unit_max: u32,
    unit_max_opt: u32) {
    st.result_mask |= STATX_WRITE_ATOMIC;
    st.attributes_mask |= STATX_ATTR_WRITE_ATOMIC;
    if unit_min == 0 { return; }
    st.atomic_write_unit_min = unit_min;
    st.atomic_write_unit_max = unit_max;
    st.atomic_write_unit_max_opt = unit_max_opt;
    st.atomic_write_segments_max = 1;
    st.attributes |= STATX_ATTR_WRITE_ATOMIC;
}

/// `st_blocks` (Linux `stat.st_blocks`): the count of 512-byte units the file
/// occupies. With no stored `i_blocks` field (D20 remainder), the best generic
/// estimate of a NON-sparse file is `size` rounded UP to the filesystem
/// allocation unit (`s_blocksize`/`blksize`) and re-expressed in 512-byte
/// sectors — so a sub-block file reports a whole block (a 1-byte file on a 4 KiB
/// fs = 8 sectors), matching `stat(1)` on ext4/tmpfs instead of the
/// `ceil(size/512)` under-count that reported a single sector. Sparse /
/// preallocated extents still need a real per-inode `i_blocks` (and `i_bytes`)
/// to be exact — that is the unaddressed half of D20. # C: O(1)
pub fn blocks_for(size: u64, bsize: u32) -> u64 {
    let unit = (bsize as u64).max(512);          // allocation unit, ≥ one sector
    let units = (size + unit - 1) / unit;         // blocks occupied, rounded up
    units * (unit / 512)                          // → 512-byte sectors
}

/// VFS-level post-processing applied AROUND the
/// backend's `i_op->getattr`, so it holds for
/// pseudo-fs and ext4 alike:
///
/// - `SB_NOATIME` CLEARS `STATX_ATIME` from `result_mask`.
///   The field is still copied; the mask says it is meaningless, and a caller
///   that trusts an unmasked `stx_atime` on a `noatime` mount reads a stale
///   value. This is the one place `stx_mask` is narrower than the base set.
/// - `IS_AUTOMOUNT` sets `STATX_ATTR_AUTOMOUNT`, `S_DAX` sets `STATX_ATTR_DAX`,
///   and BOTH are advertised in `attributes_mask` unconditionally
///   — a clear bit then means "not an automount", not
///   "unknown". # C: O(1)
fn vfs_getattr_post(inode: &Inode, sb: Option<&SuperBlock>, st: &mut Kstat) {
    if sb.is_some_and(|s| s.s_flags() & crate::superblock::SB_NOATIME != 0) {
        st.result_mask &= !STATX_ATIME;
    }
    if inode.i_op().is_automount(inode) { st.attributes |= STATX_ATTR_AUTOMOUNT; }
    if inode.i_flags() & crate::inode::S_DAX != 0 { st.attributes |= STATX_ATTR_DAX; }
    st.attributes_mask |= KSTAT_ATTR_VFS_LEVEL;
}

/// Target inode metadata authorization for stat-family operations.
pub type InodeGetattrHook = fn(&crate::Dentry, &crate::InodeRef) -> crate::KResult<()>;
static GETATTR_HOOK: core::sync::atomic::AtomicPtr<()> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// Publish the LSM dispatcher during filesystem initialization. # C: O(1)
pub fn set_inode_getattr_hook(hook: InodeGetattrHook) {
    GETATTR_HOOK.store(hook as *mut (), core::sync::atomic::Ordering::Release);
}

/// Read basic stat fields after checking the resolved target. # C: O(1) cached
pub fn vfs_getattr(dentry: &crate::Dentry, inode: &crate::InodeRef, idmap: &Idmap) -> crate::KResult<Kstat> {
    vfs_getattr_mask(dentry, inode, idmap, STATX_BASIC_STATS, 0)
}

/// Authorize metadata access before calling the filesystem or latching a queried version.
pub fn vfs_getattr_mask(dentry: &crate::Dentry, inode: &crate::InodeRef, idmap: &Idmap,
                        request_mask: u32, query_flags: u32) -> crate::KResult<Kstat> {
    let hook = GETATTR_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if !hook.is_null() && inode.i_flags() & crate::inode::S_PRIVATE == 0 {
        // SAFETY: the installer publishes only permanent InodeGetattrHook function pointers.
        let check: InodeGetattrHook = unsafe { core::mem::transmute(hook) };
        check(dentry, inode)?;
    }
    let sb = inode.i_sb();
    let mut st = inode.i_op().getattr(inode, idmap, sb.as_deref(), request_mask, query_flags);
    if sb.as_deref().is_some_and(|sb| sb.is_mgtime())
        && request_mask & (STATX_MTIME | STATX_CTIME) != 0
    {
        (st.mtime, st.ctime) = inode.query_cmtime();
    }
    vfs_getattr_post(inode, sb.as_deref(), &mut st);
    if request_mask & STATX_CHANGE_COOKIE != 0 && inode.i_version_raw().is_some() {
        st.change_cookie = crate::inode::inode_query_iversion(inode.as_ref());
        st.result_mask |= STATX_CHANGE_COOKIE;
    }
    Ok(st)
}
