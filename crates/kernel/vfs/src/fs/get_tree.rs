extern crate alloc;

use alloc::string::ToString;
use alloc::sync::Arc;

use crate::dentry::Dentry;
use crate::superblock::{register_anon_super, sget_keyed_checked, SuperBlock};

use super::api::KResult;
use super::fs_context::{self, FsParameter, SB_FLAGS_USER_MASK, apply_sb_flags};
/// Stamp the context's `SB_*` request onto a freshly filled superblock. ONE
/// stamping policy for the whole tree — [`apply_sb_flags`] — shared with the
/// classic `superblock_from_filesystem` fill-super boundary, so `s_flags` and
/// the `SB_RDONLY` mirror can never disagree between the two mount APIs.
/// # C: O(1)
fn stamp_sb_flags(sb: &SuperBlock, fc: &fs_context::FsContext) {
    apply_sb_flags(sb, fc.sb_flags(), fc.sb_flags_mask());
}

/// # C: O(fill)
pub fn get_tree_nodev<F>(fc: &mut fs_context::FsContext, fill: F) -> KResult<crate::ActiveSuper>
where F: FnOnce(&mut fs_context::FsContext) -> KResult<Arc<SuperBlock>> {
    let sb = crate::ActiveSuper::from_legacy_mount(|| fill(fc))?;
    stamp_sb_flags(&sb, fc);
    register_anon_super(sb.sb());
    Ok(sb)
}

/// # C: O(shared instances + fill)
pub fn get_tree_keyed<F>(fc: &mut fs_context::FsContext, key: &str, fill: F) -> KResult<crate::ActiveSuper>
where F: FnOnce(&mut fs_context::FsContext) -> KResult<Arc<SuperBlock>> {
    let fs_name = fc.fs_type().name().to_string();
    let exclusive = fc.create_exclusive();
    let (sb, _) = sget_keyed_checked(&fs_name, key,
        |_| if exclusive { Err(crate::VfsError::Ebusy) } else { Ok(()) },
        || {
            let sb = fill(fc)?;
            stamp_sb_flags(&sb, fc);
            Ok(sb)
        })?;
    Ok(crate::ActiveSuper::adopt(sb))
}

/// # C: O(shared instances + fill)
pub fn get_tree_single<F>(fc: &mut fs_context::FsContext, fill: F) -> KResult<crate::ActiveSuper>
where F: FnOnce(&mut fs_context::FsContext) -> KResult<Arc<SuperBlock>> {
    get_tree_keyed(fc, "", fill)
}

/// # C: O(parameters + reconfiguration)
pub fn reconfigure_single(sb: Arc<SuperBlock>, sb_flags: u64, params: &[FsParameter]) -> KResult<()> {
    let root: Arc<Dentry> = sb.s_root().ok_or(crate::types::VfsError::Einval)?;
    let mut fc = fs_context::FsContext::for_reconfigure(sb, root, sb_flags, SB_FLAGS_USER_MASK)?;
    for p in params {
        if let Err(e) = fs_context::vfs_parse_fs_param(&mut fc, p) {
            fc.fail();
            fs_context::put_fs_context(fc);
            return Err(e);
        }
    }
    let r = fs_context::reconfigure_super(&mut fc);
    fs_context::put_fs_context(fc);
    r
}
