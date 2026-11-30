use alloc::sync::Weak;

use vfs::{Ino, InodeRef};
use vfs::superblock::SuperBlock;

use core::sync::atomic::Ordering;

use super::limits::NEXT_INO;
use super::uapi::TMPFS_FSID;

/// `fsid` from an inode's owning SB, else the tmpfs fallback. # C: O(1)
pub(super) fn fsid_of(sb: &Weak<SuperBlock>) -> u64 {
    sb.upgrade().map(|s| s.s_dev).unwrap_or(TMPFS_FSID)
}

/// Draw the next raw value from the shared tmpfs inode-number counter. Raw
/// because a mount's `inode32`/`inode64` answer still has to be applied to it.
/// # C: O(1)
pub(super) fn next_ino_raw() -> Ino { NEXT_INO.fetch_add(1, Ordering::Relaxed) }

/// Apply a mount's inode-number width to a raw counter value.
///
/// `inode64` lets a number use the whole 64-bit space. Without it a number
/// must stay 32-bit representable, because a 32-bit `stat(2)` on a file whose
/// number does not fit answers EOVERFLOW instead of answering at all — which
/// is the whole reason the option exists. A value that has outgrown the space
/// folds back into the inode-number region tmpfs owns, so the numbers stay
/// inside tmpfs's identity range rather than colliding with another
/// filesystem's; the fold can collide with a live number exactly as the
/// reference's wrap can, and for the same reason: there is nowhere else to go.
/// Zero is never produced — it is the "no inode" sentinel.
/// # C: O(1)
pub(super) fn constrain_ino(raw: Ino, full_inums: bool) -> Ino {
    if !full_inums && raw > u32::MAX as u64 {
        return vfs::pseudo_ino::TMPFS.at(raw);
    }
    if raw == super::mount_opts::ZERO_INO { return super::limits::INO_ALLOC_BASE; }
    raw
}

/// Look up the counted inode or adopt a newly built inode. # C: O(log N_ino)
pub(super) fn iget_or_build(sb: &Weak<SuperBlock>, ino: Ino, build: impl FnOnce() -> InodeRef) -> vfs::InodeHold {
    let build = || vfs::InodeHold::adopt(build());
    match sb.upgrade() {
        Some(s) => s.iget(ino, build),
        None    => build(),
    }
}
