extern crate alloc;
use alloc::string::String;
use alloc::sync::Arc;
use crate::fs::FsFlags;
use crate::fs::fs_context::FsContextOps;
use crate::fs::fs_parser::FsParamSpec;
use crate::file_ops::FileOps;
use crate::inode::{Inode, InodeBuilder, InodeRef, I_CLEAR, I_DIRTY, I_FREEING};
use crate::inode_ops::InodeOps;
use crate::namei::VfsPath;
use crate::quota::{Kqid, MemDqblk, QuotaState, QuotaType};
use crate::types::{Ino, KResult};
use super::SuperBlock;

/// Simple `super_operations` for pseudo/in-core filesystems whose statfs state
/// is fixed at fill-super time. This is an explicit `s_op`, not a fallback from
/// a mounted backend object.
pub struct SimpleSuperOps {
    pub magic:      u64,
    pub block_size: u32,
    pub options:    String,
}
impl SuperOps for SimpleSuperOps {
    fn statfs(&self) -> KResult<SbStatFs> {
        Ok(SbStatFs { f_type: self.magic, f_bsize: self.block_size, ..Default::default() })
    }
    fn show_options(&self) -> String { self.options.clone() }
}

/// `statfs(2)` payload a superblock reports (Linux `struct kstatfs`
/// subset). `f_type` mirrors `s_magic`.
#[derive(Clone, Copy, Default)]
pub struct SbStatFs {
    pub f_type:   u64,
    pub f_bsize:  u32,
    pub f_blocks: u64,
    pub f_bfree:  u64,
    pub f_bavail: u64,
    pub f_files:  u64,
    pub f_ffree:  u64,
    /// `f_fsid` — the filesystem identity (Linux packs `s_dev` here). `0` ⇒
    /// `SuperBlock::statfs` defaults it from `s_dev`.
    pub f_fsid:   u64,
    /// `f_flags` — statvfs(3) `ST_*` mount flags. Per-MOUNT, not an
    /// `s_op->statfs` output: left `0`
    /// by `SuperBlock::statfs`, filled at the syscall layer where the owning
    /// mount is in hand.
    pub f_flags:  u64,
    /// `f_namelen` — longest filename component this backend accepts. Each
    /// Linux fs sets it in its own `s_op->statfs` (`ext4_statfs` →
    /// `EXT4_NAME_LEN`, `simple_statfs`/`shmem_statfs` → `NAME_MAX`); `0` ⇒
    /// `SuperBlock::statfs` defaults it to [`crate::path::NAME_MAX`].
    pub f_namelen: u64,
    /// `f_frsize` — fragment size. `0` ⇒ `SuperBlock::statfs` defaults it to
    /// `f_bsize`, exactly as Linux `statfs_by_dentry` does after the `s_op`
    /// call.
    pub f_frsize: u32,
}

/// `super_operations` (Linux `struct super_operations`) — the per-SB
/// vtable. `alloc_inode`/`destroy_inode` are handled by the backend's
/// `iget` builder + the icache `Weak` reclaim, so the trait carries the
/// remaining lifecycle ops.
pub trait SuperOps: Send + Sync {
    /// `statfs`/`fstatfs` backend. # C: O(1)
    fn statfs(&self) -> KResult<SbStatFs>;
    /// The same answer, in hand of the OBJECT the call named. Linux hands this
    /// hook a dentry, and every backend that narrows reads the inode out of it.
    ///
    /// The default forwards to [`Self::statfs`], so a filesystem whose answer
    /// is the same for every object needs nothing. A filesystem with
    /// PER-OBJECT limits — a project quota, a subvolume, a tree quota —
    /// overrides this one: the limit is a property of the inode, and reporting
    /// the whole volume's counts to a caller confined to a fraction of it says
    /// there is room where there is none, so the write that follows fails with
    /// the space apparently still free. # C: FS-dependent
    fn statfs_at(&self, _inode: &InodeRef) -> KResult<SbStatFs> { self.statfs() }
    /// `sync_fs` — flush dirty state. Default no-op (pseudo-fs). # C: FS-dependent
    fn sync_fs(&self, _wait: bool) -> KResult<()> { Ok(()) }

    /// `s_export_op->encode_fh` — payload bytes a handle for this object costs
    /// on THIS filesystem, so `name_to_handle_at(2)` can run its capacity check
    /// before encoding anything.
    ///
    /// The default is the generic `(ino, generation[, parent])` FID. A
    /// filesystem overrides it when its handles have a different width, and
    /// width is a userspace-visible contract: a caller that sizes its buffer to
    /// the width Linux's backend uses and does NOT run the grow-and-retry
    /// protocol gets EOVERFLOW forever from a wider encoder.
    /// # C: O(1)
    fn export_fid_len(&self, connectable: bool, is_dir: bool) -> u32 {
        crate::export::fid::encoded_fid_len(connectable, is_dir)
    }
    /// `s_export_op->encode_fh` — write this object's handle payload into `buf`
    /// and report `(bytes, handle_type)`. `buf` holds at least
    /// [`Self::export_fid_len`] bytes; `parent` is the containing directory's
    /// identity, supplied only for a connectable non-directory.
    /// # C: O(1)
    fn export_encode_fh(&self, inode: &InodeRef, parent: Option<(Ino, u32)>, buf: &mut [u8])
        -> (u32, i32)
    {
        crate::export::fid::encode_fid_into(
            &crate::export::fid::Fid {
                ino: inode.ino(), generation: inode.i_generation(), parent }, buf)
    }
    /// Raw variant for non-generic filesystem identifiers. # C: O(1)
    fn export_encode_fh_raw(&self, inode: &InodeRef, parent: Option<(Ino, u32)>, buf: &mut [u8])
        -> (u32, i32)
    { self.export_encode_fh(inode, parent, buf) }
    /// Payload length a `handle_type` claims on this filesystem, or `None` for
    /// a type it did not encode (`ESTALE` at the caller, never `EINVAL` — a
    /// well-formed foreign handle may simply name an object that is gone).
    /// # C: O(1)
    fn export_fid_len_for_type(&self, handle_type: i32) -> Option<u32> {
        crate::export::fid::fid_len_for_type(handle_type)
    }
    /// Validate a raw payload whose length may be carried inside the payload.
    /// # C: O(1)
    fn export_fid_len_for_type_raw(&self, bytes: &[u8], handle_type: i32) -> bool {
        self.export_fid_len_for_type(handle_type).is_some_and(|n| n as usize == bytes.len())
    }
    /// `s_export_op` decode half: parse a handle payload back into the identity
    /// [`Self::fh_to_dentry`] resolves. Mirrors [`Self::export_encode_fh`], so
    /// a filesystem that overrides one overrides both.
    /// # C: O(1)
    fn export_decode_fh(&self, bytes: &[u8], handle_type: i32)
        -> Result<crate::export::fid::Fid, syscall::errno::Errno>
    {
        crate::export::fid::decode_fid(bytes, handle_type)
    }
    /// Decode the filesystem-owned payload while retaining it for resolution.
    /// # C: O(1)
    fn export_decode_fh_raw(&self, bytes: &[u8], handle_type: i32)
        -> Result<crate::export::fid::ExportFid, syscall::errno::Errno>
    {
        Ok(crate::export::fid::ExportFid {
            fid: self.export_decode_fh(bytes, handle_type)?, raw: bytes.to_vec(),
        })
    }
    /// `s_export_op->fh_to_dentry` — turn an `open_by_handle_at(2)` file
    /// identity back into an inode WITHOUT a path walk.
    ///
    /// `generation` is the incarnation the handle was minted against; a
    /// filesystem that versions its inode numbers MUST reject a mismatch
    /// (`None` here, `ESTALE` at the syscall) or a recycled number silently
    /// opens a different file. [`crate::export::generation_matches`] is that
    /// comparison.
    ///
    /// The default resolves from the inode cache only, so an EVICTED inode
    /// reports stale. A filesystem with a backing store overrides this to
    /// re-read the inode by number — that is the whole difference between "the
    /// handle works while something still holds the file open" and a real
    /// exportable handle.
    /// # C: FS-dependent
    fn fh_to_dentry(&self, sb: &SuperBlock, ino: Ino, generation: u32) -> Option<crate::InodeHold> {
        crate::export::ilookup_generation(sb, ino, generation)
    }
    /// Resolve a filesystem-owned handle. The default uses the generic tuple.
    /// # C: FS-dependent
    fn fh_to_dentry_raw(&self, sb: &SuperBlock, fid: &crate::export::fid::ExportFid)
        -> Option<crate::InodeHold>
    { self.fh_to_dentry(sb, fid.fid.ino, fid.fid.generation) }
    /// `s_export_op->fh_to_parent` — the same decode applied to the PARENT
    /// identity a connectable handle carries. Split from
    /// [`Self::fh_to_dentry`] because Linux hands each a different slice of the
    /// FID; here both halves are the same `(ino, generation)` pair, so the
    /// default forwards and a backend overriding one gets the other for free.
    /// # C: FS-dependent
    fn fh_to_parent(&self, sb: &SuperBlock, ino: Ino, generation: u32) -> Option<crate::InodeHold> {
        self.fh_to_dentry(sb, ino, generation)
    }
    /// `s_export_op->get_parent` — the directory containing `dir`, used by the
    /// reconnect walk to climb from a decoded directory to an ancestor that is
    /// already in the dentry tree.
    ///
    /// The default reads `dir`'s `..` entry and decodes that number, which is
    /// every filesystem whose directories carry a real `..`. A backend that
    /// keeps the parent link somewhere else (a synthesized hierarchy, an
    /// on-disk back-pointer) overrides this; without a working answer a
    /// fully-evicted directory handle can only ever come back disconnected.
    /// # C: FS-dependent
    fn get_parent(&self, sb: &SuperBlock, dir: &InodeRef) -> Option<crate::InodeHold> {
        crate::export::generic_get_parent(sb, dir)
    }
    /// True when this instance can decode the handles it encodes
    /// (`exportfs_can_decode_fh`). A filesystem whose inode numbers are not a
    /// resolvable identity says `false`, and `name_to_handle_at` reports
    /// `EOPNOTSUPP` for a decodable-handle request rather than minting one that
    /// can never be opened. # C: O(1)
    fn export_can_decode_fh(&self) -> bool { true }
    /// True when this backend owns persistent state that system power
    /// transitions must freeze. The default is false: pseudo filesystems have
    /// no backing image and may host the command that starts the transition.
    /// # C: O(1)
    fn power_freeze_capable(&self) -> bool { false }
    /// `freeze_fs` — quiesce on-disk state for a consistent snapshot (FIFREEZE).
    /// Called once writers are blocked and dirty state synced. Default no-op
    /// (pseudo-fs with no backing store). # C: FS-dependent
    fn freeze_fs(&self) -> KResult<()> { Ok(()) }
    /// `unfreeze_fs`/`thaw_fs` — resume after a freeze (FITHAW). Default no-op.
    /// # C: FS-dependent
    fn thaw_fs(&self) -> KResult<()> { Ok(()) }
    /// `remount_fs` (Linux classic `super_operations.remount_fs`) — apply a
    /// filesystem-level reconfigure (RO↔RW, on-disk journal mode, mount options)
    /// to a LIVE superblock. `sb_flags` is the PROPOSED post-remount `s_flags`
    /// the backend may validate (e.g. refuse RW on a fs with un-replayed
    /// journal). Driven by [`SuperBlock::reconfigure_super`]; default Ok (a
    /// pseudo-fs flag-only remount needs no backend work). Returning Err aborts
    /// the remount with `s_flags` UNCHANGED. The new mount API's richer
    /// `fs_context_operations.reconfigure` supersedes this for converted
    /// filesystems; this is the classic hook for the rest. # C: FS-dependent
    fn remount_fs(&self, _sb_flags: u64, _data: &str) -> KResult<()> { Ok(()) }
    /// `s_op->umount_begin` — `umount2(MNT_FORCE)` is about to detach this
    /// filesystem, so abort whatever in-flight work would otherwise keep
    /// callers blocked in it (a network/FUSE mount whose server or daemon is
    /// gone). Called BEFORE the detach ladder's remaining rungs, so it runs even
    /// when the unmount is ultimately refused — the point is to unwedge the
    /// blocked callers, and the mount program is expected to retry. Default
    /// no-op: a filesystem with no in-flight-request concept has nothing to
    /// abort. # C: FS-dependent
    fn umount_begin(&self, _sb: &SuperBlock) {}
    /// `s_qcop->quota_on` / filesystem quota enable hook. Default no-op
    /// unsupported for filesystems without on-disk quota files. # C: FS-dependent
    fn quota_on(&self, _sb: &SuperBlock, _kind: QuotaType, _format_id: u32, _path: Option<&VfsPath>) -> KResult<()> {
        Err(crate::types::VfsError::Eopnotsupp)
    }
    /// True when `s_qcop->quota_on` is installed. # C: O(1)
    fn quota_on_supported(&self, _sb: &SuperBlock, _kind: QuotaType) -> bool { false }
    /// Filesystem installs Linux `s_qcop` quotactl hooks. # C: O(1)
    fn quota_supported(&self) -> bool { false }
    /// Filesystem supports this Linux quota class (`s_quota_types`). # C: O(1)
    fn quota_type_supported(&self, _kind: QuotaType) -> bool { false }
    /// `s_qcop->quota_enable` / system quota-file enforcement enable.
    /// # C: FS-dependent
    fn quota_enable(&self, _sb: &SuperBlock, _kind: QuotaType) -> KResult<()> {
        Err(crate::types::VfsError::Enosys)
    }
    /// True when `s_qcop->quota_enable` is installed. # C: O(1)
    fn quota_enable_supported(&self, _sb: &SuperBlock, _kind: QuotaType) -> bool { false }
    /// `s_qcop->quota_disable` / system quota-file enforcement disable.
    /// # C: FS-dependent
    fn quota_disable(&self, _sb: &SuperBlock, _kind: QuotaType) -> KResult<()> {
        Err(crate::types::VfsError::Enosys)
    }
    /// True when `s_qcop->quota_disable` is installed. # C: O(1)
    fn quota_disable_supported(&self, _sb: &SuperBlock, _kind: QuotaType) -> bool { false }
    /// `s_qcop->get_state` / XFS-compatible quota-state snapshot. # C: FS-dependent
    fn quota_get_state(&self, sb: &SuperBlock) -> KResult<QuotaState> {
        sb.s_dquot.any_operations().ok_or(crate::types::VfsError::Enosys)?.get_state(sb)
    }
    /// True when `s_qcop->get_state` is installed. # C: O(1)
    fn quota_get_state_supported(&self, sb: &SuperBlock) -> bool {
        sb.s_dquot.any_operations().is_some()
    }
    /// `s_qcop->quota_sync` / persist one quota class. # C: FS-dependent
    fn quota_sync(&self, sb: &SuperBlock, kind: QuotaType) -> KResult<()> {
        crate::quota_sync(sb, kind)
    }
    /// True when `s_qcop->quota_sync` is installed. # C: O(1)
    fn quota_sync_supported(&self, sb: &SuperBlock, kind: QuotaType) -> bool {
        sb.s_dquot.operations(kind).is_some()
    }
    /// `s_qcop->quota_off` / filesystem quota disable hook. # C: FS-dependent
    fn quota_off(&self, sb: &SuperBlock, kind: QuotaType) -> KResult<()> {
        crate::quota_off(sb, kind)
    }
    /// True when `s_qcop->quota_off` is installed. Default TRUE: the generic
    /// VFS quota-file disable above is the hook, exactly as the classic
    /// quota-control op table ships it. A filesystem whose quota state lives
    /// in hidden system files installs `quota_disable` instead and overrides
    /// this to FALSE; with NEITHER hook `Q_QUOTAOFF` is `ENOSYS`. # C: O(1)
    fn quota_off_supported(&self, _sb: &SuperBlock, _kind: QuotaType) -> bool { true }
    /// `s_qcop->set_xstate` / XFS-compatible quota enable. # C: FS-dependent
    fn quota_enable_xfs(&self, _sb: &SuperBlock, _flags: u32) -> KResult<()> {
        Err(crate::types::VfsError::Enosys)
    }
    /// True when `s_qcop->set_xstate` quota-enable hook is installed. # C: O(1)
    fn quota_enable_xfs_supported(&self, _sb: &SuperBlock) -> bool { false }
    /// `s_qcop->set_xstate` / XFS-compatible quota disable. # C: FS-dependent
    fn quota_disable_xfs(&self, _sb: &SuperBlock, _flags: u32) -> KResult<()> {
        Err(crate::types::VfsError::Enosys)
    }
    /// True when `s_qcop->set_xstate` quota-disable hook is installed. # C: O(1)
    fn quota_disable_xfs_supported(&self, _sb: &SuperBlock) -> bool { false }
    /// `s_qcop->rm_xquota` / XFS-compatible quota-file removal. # C: FS-dependent
    fn quota_remove_xfs(&self, _sb: &SuperBlock, _flags: u32) -> KResult<()> {
        Err(crate::types::VfsError::Enosys)
    }
    /// `s_qcop->set_info` / XFS-compatible quota info update.
    /// # C: FS-dependent
    fn quota_set_info_xfs(&self, sb: &SuperBlock, kind: QuotaType, info: crate::quota::MemDqinfo) -> KResult<()> {
        crate::quota_setinfo(sb, kind, info)
    }
    /// True when `s_qcop->set_info` is installed. # C: O(1)
    fn quota_set_info_xfs_supported(&self, sb: &SuperBlock) -> bool {
        sb.s_dquot.any_operations().is_some()
    }
    /// `s_qcop->get_dqblk` / XFS-compatible quota record read.
    /// # C: O(log N)+FS
    fn quota_get_xfs(&self, sb: &SuperBlock, qid: Kqid) -> KResult<MemDqblk> {
        crate::quota_getquota(sb, qid)
    }
    /// `s_qcop->get_nextdqblk` / XFS-compatible next quota record read.
    /// # C: FS-dependent
    fn quota_get_next_xfs(&self, sb: &SuperBlock, qid: Kqid) -> KResult<(Kqid, MemDqblk)> {
        crate::quota_getnextquota(sb, qid)
    }
    /// `s_qcop->set_dqblk` / XFS-compatible masked quota record update.
    /// # C: O(log N)+FS
    fn quota_set_xfs(&self, sb: &SuperBlock, qid: Kqid, dqblk: MemDqblk, fieldmask: u32, now_sec: u64) -> KResult<()> {
        crate::quota_setquota_masked(sb, qid, dqblk, fieldmask, now_sec)
    }
    /// True when `s_qcop->set_dqblk` is installed. # C: O(1)
    fn quota_set_xfs_supported(&self, sb: &SuperBlock) -> bool {
        sb.s_dquot.any_operations().is_some()
    }
    /// `put_super` — last-umount teardown. Default no-op. # C: O(1)
    fn put_super(&self) {}

    /// `s_op->write_inode` (Linux `super_operations.write_inode`) — flush this
    /// inode's dirty metadata to the backend. `wait` requests a synchronous
    /// commit. Default `Ok` (a pseudo-fs with no backing store has nothing to
    /// write). Called by [`SuperBlock::iput`] on the last-ref pre-evict window.
    /// # C: FS-dependent
    fn write_inode(&self, _inode: &Inode, _wait: bool) -> KResult<()> { Ok(()) }

    /// `s_op->drop_inode` (Linux `super_operations.drop_inode`) — decide, when an
    /// inode's last reference drops (`i_count` reached 0), whether to EVICT it now
    /// rather than retain it cached for reuse. Default = `generic_drop_inode`:
    /// evict iff the inode has no remaining links AND no references
    /// (`i_nlink == 0 && i_count == 0`). A backend may override to e.g. always
    /// evict (`generic_delete_inode`). This decision runs under the inode
    /// state lock and must neither block nor reacquire that lock. # C: O(1)
    fn drop_inode(&self, inode: &Inode) -> bool {
        inode.nlink() == 0 && inode.i_count() == 0
    }

    /// `s_op->evict_inode` (Linux `super_operations.evict_inode`) — the terminal
    /// per-inode teardown: drop the inode's data/blocks and clear it. Default =
    /// `clear_inode` (mark `I_FREEING | I_CLEAR`, drop every dirty bit). A backend
    /// (ext4) overrides to free on-disk blocks first. Run by [`SuperBlock::iput`]
    /// after `drop_inode` returns true. # C: FS-dependent
    fn evict_inode(&self, inode: &Inode) {
        inode.set_state(I_FREEING | I_CLEAR, I_DIRTY);
    }

    /// `s_op->alloc_inode` (Linux `super_operations.alloc_inode`) — allocate a
    /// fresh in-core inode. Default funnels through [`InodeBuilder`] (the one
    /// constructor every `make_*_inode`/iget-build closure uses), born with
    /// `i_count == 1`. A backend overrides to embed the inode in its own
    /// per-inode container (`ext4_inode_info`); the generic path keeps the
    /// builder funnel. # C: O(1)
    fn alloc_inode(&self, ino: Ino, mode: u32,
                   i_op: Arc<dyn InodeOps>, i_fop: Arc<dyn FileOps>) -> InodeRef {
        InodeBuilder::new(ino, mode, i_op, i_fop).build()
    }

    /// `s_op->free_inode` (Linux `super_operations.free_inode`) — the RCU
    /// free callback releasing the in-core inode allocation. Default = drop
    /// (the moved-in `Arc` releases when this returns). # C: O(1)
    fn free_inode(&self, _inode: InodeRef) {}

    /// `s_op->destroy_inode` (Linux `super_operations.destroy_inode`) — tear down
    /// a no-longer-referenced in-core inode (schedules the RCU `free_inode`).
    /// Default = drop. # C: O(1)
    fn destroy_inode(&self, _inode: InodeRef) {}

    /// `s_op->show_options` (Linux `super_operations.show_options`) — APPEND the
    /// backend's own mount options to the `/proc/<pid>/mounts` /
    /// `/proc/self/mountinfo` per-mount line. The VFS renders the generic flags
    /// first (`rw`/`ro`, `relatime`, …); this hook then appends the fs-specific
    /// tail — tmpfs `size=`/`nr_inodes=`/`mode=`, ext4 `data=ordered`, a cgroup2
    /// controller list. Each option carries its OWN leading comma (Linux emits
    /// them via `seq_puts(m, ",size=…")`), so the result concatenates directly
    /// after the generic flags with no separator fixup. Default `""` = no
    /// fs-specific options (a plain pseudo-fs). Mirrors [`crate::fs::FileSystem::show_options`]
    /// at the `s_op` layer; the SB-level accessor is [`SuperBlock::show_options`].
    /// # C: O(len opts)
    fn show_options(&self) -> String { String::new() }

    /// `s_op->show_devname` (Linux `super_operations.show_devname`) — override the
    /// SOURCE-device column rendered in `/proc/self/mountinfo` for a fs whose
    /// backing-store name is not its `s_id` (`nfs` server:/export, `overlay`
    /// `overlay`, a `bind` source path). `None` (the default) ⇒ the VFS uses the
    /// generic `s_id`/fs-name source column. # C: O(len name)
    fn show_devname(&self) -> Option<String> { None }

    /// `s_op->show_path` (Linux `super_operations.show_path`) — override the
    /// mount-point PATH column rendered in `/proc/self/mountinfo` for a fs that
    /// presents a synthetic root path different from the dentry path (Linux uses
    /// this for e.g. the `gadgetfs`/anon-inode style roots). `None` (the default)
    /// ⇒ the VFS uses the generic resolved mount path. # C: O(len path)
    fn show_path(&self) -> Option<String> { None }

    /// `s_op->show_stats` (Linux `super_operations.show_stats`) — emit the
    /// backend's extra per-mount statistics line for `/proc/self/mountstats`
    /// (Linux: `nfs` round-trip/RPC counters). `None` (the default) ⇒ the fs
    /// contributes no `mountstats` body beyond the generic device line. # C: O(len stats)
    fn show_stats(&self) -> Option<String> { None }

    /// `s_op->dirty_inode` (Linux `super_operations.dirty_inode`) — the hook
    /// `__mark_inode_dirty` calls so the backend records that `inode`'s metadata
    /// changed (ext4 starts a journal handle and dirties its on-disk inode here).
    /// `flags` is the `I_DIRTY_*` set being applied. Default = the generic
    /// in-core dirtying: OR the requested `I_DIRTY` bits into the inode's
    /// `i_state` (a journal-less / pseudo-fs has no extra per-fs work). `flags`
    /// is masked to `I_DIRTY` so a caller cannot smuggle a lifecycle bit
    /// (`I_NEW`/`I_FREEING`/…) through the dirtying path, matching
    /// [`SuperBlock::mark_inode_dirty`]. # C: O(1)
    fn dirty_inode(&self, inode: &Inode, flags: u32) {
        inode.set_state(flags & I_DIRTY, 0);
    }
}

/// `file_system_type` (Linux `struct file_system_type`) — the registry
/// entry split out of today's monolithic `FileSystem` trait. `mount`
/// is `fill_super`: it builds a fresh `SuperBlock` instance.
pub trait FileSystemType: Send + Sync {
    /// FS-type name: `"ext4"`, `"tmpfs"`. # C: O(1)
    fn name(&self) -> &str;
    /// Build a superblock instance (`fill_super`). # C: FS-dependent
    fn mount(&self, src: Option<&str>, opts: &str) -> KResult<Arc<SuperBlock>>;
    /// Build with the mount context's `SB_*` flags.
    ///
    /// A backend that only implements [`Self::mount`] never sees the flag word,
    /// so the default STAMPS it here — this is the fill-super compatibility
    /// boundary, and it is the last point at which a `mount -o ro` can still
    /// reach the superblock it asked to create. It is safe precisely because
    /// such a backend mints a fresh instance every call; a backend that shares
    /// instances implements this method and settles the reuse question where
    /// the sharing happens. # C: FS-dependent
    fn mount_with_flags(
        &self,
        src: Option<&str>,
        opts: &str,
        sb_flags: u64,
    ) -> KResult<Arc<SuperBlock>> {
        let sb = self.mount(src, opts)?;
        crate::fs::apply_sb_flags(&sb, sb_flags, crate::fs::SB_FLAGS_USER_MASK);
        Ok(sb)
    }
    /// Build for a `mount(2)` request, which — unlike `fsopen(2)` — already
    /// names the target pathname. A backend whose superblock identity is
    /// derived from the target reads it here; the default ignores it, because
    /// `fsopen(2)`/`fsmount(2)` genuinely have no target to give.
    /// # C: FS-dependent
    ///
    /// `pinned` carries the parameters whose values are open files the kernel
    /// pinned at parse time (`FSCONFIG_SET_FD`). A backend that takes a
    /// descriptor reads the pinned description from here rather than
    /// re-resolving the number out of `opts`, which the caller is free to have
    /// closed by now. The default ignores it, because a backend that declares
    /// no descriptor-typed parameter can never be given one.
    fn mount_at(
        &self,
        src: Option<&str>,
        _target: &str,
        opts: &str,
        sb_flags: u64,
        _pinned: &[crate::fs::FsParameter],
    ) -> KResult<Arc<SuperBlock>> {
        self.mount_with_flags(src, opts, sb_flags)
    }
    /// Credential-aware mount construction. Filesystems that retain the
    /// `fsopen(2)` opener credential override this boundary; ordinary legacy
    /// filesystems keep the historical `mount_at` path. # C: FS-dependent
    fn mount_at_with_cred(
        &self,
        src: Option<&str>,
        target: &str,
        opts: &str,
        sb_flags: u64,
        pinned: &[crate::fs::FsParameter],
        _creator_cred: &crate::namei::Cred,
    ) -> KResult<Arc<SuperBlock>> {
        self.mount_at(src, target, opts, sb_flags, pinned)
    }
    /// `file_system_type::fs_flags` — the
    /// type-level classification the new-mount-API tree-getter consults for
    /// the `FS_REQUIRES_DEV` source check (D23). Default `empty()` = a pseudo /
    /// in-memory fs; block-device backends override with `FS_REQUIRES_DEV`.
    /// # C: O(1)
    fn fs_flags(&self) -> FsFlags { FsFlags::empty() }
    /// `file_system_type::init_fs_context` (Linux) — install a backend-specific
    /// `fs_context_operations` for the new mount API. `None` (the default) ⇒ the
    /// classic mount adapter ([`crate::fs::fs_context::ClassicMountFsContextOps`]) replays the
    /// accumulated options to [`FileSystemType::mount`] at `get_tree`. # C: O(1)
    fn init_fs_context(&self) -> Option<Arc<dyn FsContextOps>> { None }
    /// `file_system_type::parameters` — the parameters this filesystem accepts.
    ///
    /// `None` is the legacy filesystem: every option is swallowed into the
    /// monolithic data string and none can be rejected, which is what an
    /// unconverted backend does. `Some(table)` opts into real admission — a key
    /// outside the table is reported unknown.
    ///
    /// `Some(&[])` is therefore a MEANINGFUL declaration, not an empty default:
    /// it says this filesystem accepts no mount options at all, so an option
    /// support query answers truthfully instead of claiming everything.
    /// # C: O(1)
    fn parameters(&self) -> Option<&'static [FsParamSpec]> { None }
}
