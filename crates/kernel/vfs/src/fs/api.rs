extern crate alloc;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};

use crate::superblock::{discard_anon_dev, register_anon_super, sget_keyed_checked,
    FileSystemType, SimpleSuperOps, SuperBlock, SuperOps, next_anon_dev, sget_checked, SB_RDONLY};
use crate::types::VfsError;

use super::flags::FsFlags;
use super::fs_context::{
    apply_sb_flags, parse_monolithic_mount_data, put_fs_context, vfs_get_tree,
    vfs_parse_fs_param, FsContext, FsContextOps, FsParameter, FsValue, SB_FLAGS_USER_MASK,
};

pub type KResult<T> = core::result::Result<T, VfsError>;

/// Linux get-tree selection policy. This is the one source of truth for
/// whether a filesystem gets a fresh nodev superblock, shares one anonymous
/// superblock per filesystem type, or is selected by a real backing device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuperblockMode {
    Nodev,
    Single,
    BlockDevice(u64),
}

pub trait FileSystem: Send + Sync {
    fn name(&self) -> &str;
    fn magic(&self) -> u64 { 0 }
    fn fs_flags(&self) -> FsFlags { FsFlags::empty() }
    /// `sb->s_iflags` this backend stamps at fill-super (Linux does it inline in
    /// each `fill_super`: procfs and kernfs/sysfs both set
    /// `SB_I_NOEXEC | SB_I_NODEV`, and the generic pseudo-filesystem init path
    /// sets the same pair for every pseudo filesystem). A backend marked
    /// `FS_USERNS_MOUNT_RESTRICTED` MUST return at least
    /// [`crate::superblock::SB_I_USERNS_REQUIRED`] or `mount_too_revealing`
    /// refuses every user-namespace mount of it. # C: O(1)
    fn s_iflags(&self) -> u64 { 0 }
    /// `sb->s_flags` bits the backend owns at fill-super, distinct from the
    /// caller's per-mount flags. # C: O(1)
    fn sb_flags(&self) -> u64 { 0 }
    fn requires_dev(&self) -> bool { self.fs_flags().contains(FsFlags::FS_REQUIRES_DEV) }
    fn superblock_mode(&self) -> SuperblockMode { SuperblockMode::Nodev }
    fn rename_does_d_move(&self) -> bool { self.fs_flags().contains(FsFlags::FS_RENAME_DOES_D_MOVE) }
    fn proc_filesystems_line(&self) -> String {
        let mut s = String::new();
        if !self.requires_dev() { s.push_str("nodev"); }
        s.push('\t');
        s.push_str(self.name());
        s.push('\n');
        s
    }
    fn block_size(&self) -> u32 { 4096 }
    fn super_ops(&self) -> Option<Arc<dyn SuperOps>> { None }
    fn root(&self) -> Option<crate::InodeHold> { None }
    /// Superblock-wide dentry operations selected before the root is built.
    /// Casefolded filesystems use this to install generic hash/compare hooks
    /// on the root so every child inherits the same cache semantics. # C: O(1)
    fn dentry_ops(&self) -> Option<&'static crate::dentry::DentryOps> { None }
    fn set_sb(&self, _sb: Weak<SuperBlock>) -> KResult<()> { Ok(()) }
    fn sysfs_name(&self) -> Option<String> { None }
    fn show_options(&self) -> String { String::new() }
}

/// Credential-aware classic constructor. Linux passes the fs_context opener's
/// credential to overlayfs, which stores it as the mount's access owner.
pub type FsCredentialedConstructor =
    dyn Fn(Arc<dyn FileSystemType>, Option<&str>, &str, &str, u64, &[FsParameter], &crate::namei::Cred)
        -> KResult<Arc<SuperBlock>> + Send + Sync;

/// Realize a not-yet-converted filesystem implementation into a Linux
/// `SuperBlock`. This is a fill-super compatibility boundary only: the returned
/// SB carries all live authority in `s_type`, `s_op`, `s_root`, and
/// `s_fs_info`; no `Arc<dyn FileSystem>` is retained behind it or consulted by
/// the mount namespace.
///
/// `sb_flags` is the mount request's `SB_*` word. Linux assigns it in
/// `alloc_super()` — at superblock ALLOCATION — so a `sget()` HIT returns the
/// EXISTING instance with its own flags untouched; only the creation path
/// stamps. Mirrored here by stamping inside the `sget_result` creation closure
/// and nowhere else, through the one shared stamping helper
/// [`apply_sb_flags`] that the fs_context/`get_tree` path also uses.
/// # C: O(N_sb) for device-backed reuse.
pub fn superblock_from_filesystem(s_type: Arc<dyn FileSystemType>, fs: Arc<dyn FileSystem>,
    root_inode: Option<crate::InodeHold>, s_id: String, sb_flags: u64) -> KResult<Arc<SuperBlock>> {
    active_superblock_from_filesystem(s_type, fs, root_inode, s_id, sb_flags)
        .map(crate::ActiveSuper::into_legacy)
}

/// Build a filesystem and transfer its single successful active use.
/// # C: filesystem dependent
pub fn active_superblock_from_filesystem(s_type: Arc<dyn FileSystemType>, fs: Arc<dyn FileSystem>,
    root_inode: Option<crate::InodeHold>, s_id: String, sb_flags: u64) -> KResult<crate::ActiveSuper> {
    match fs.superblock_mode() {
        SuperblockMode::BlockDevice(dev) => {
            get_tree_bdev(s_type, dev, s_id, sb_flags, || Ok((fs, root_inode)))
                .map(crate::ActiveSuper::adopt)
        }
        SuperblockMode::Single => {
            let fs_name = s_type.name().to_string();
            let (sb, _) = sget_keyed_checked(&fs_name, "", |_| Ok(()), || {
                let dev = next_anon_dev();
                match fill_filesystem_super(s_type, fs, root_inode, dev, s_id, sb_flags) {
                    Ok(sb) => Ok(sb),
                    Err(error) => { discard_anon_dev(dev); Err(error) }
                }
            })?;
            Ok(crate::ActiveSuper::adopt(sb))
        }
        SuperblockMode::Nodev => {
            let dev = next_anon_dev();
            match fill_filesystem_super(s_type, fs, root_inode, dev, s_id, sb_flags) {
                Ok(sb) => { register_anon_super(&sb); Ok(crate::ActiveSuper::adopt(sb)) }
                Err(error) => { discard_anon_dev(dev); Err(error) }
            }
        }
    }
}

/// Find the mounted filesystem before opening its on-disk journal or changing
/// its mount state. Different filesystem drivers compete for the same device.
/// A compatible mount takes a reference to the existing instance and flags.
/// # C: O(N_sb) plus filesystem I/O on first mount
pub fn get_tree_bdev(s_type: Arc<dyn FileSystemType>, dev: u64, s_id: String, sb_flags: u64,
    fill: impl FnOnce() -> KResult<(Arc<dyn FileSystem>, Option<crate::InodeHold>)>) -> KResult<Arc<SuperBlock>> {
    let (sb, _) = sget_checked(dev, |sb| {
        if sb.s_type.name() != s_type.name() || (sb.s_flags() ^ sb_flags) & SB_RDONLY != 0 {
            return Err(VfsError::Ebusy);
        }
        Ok(())
    }, || {
        let (fs, root) = fill()?;
        fill_filesystem_super(s_type.clone(), fs, root, dev, s_id, sb_flags)
    })?;
    Ok(sb)
}

fn fill_filesystem_super(s_type: Arc<dyn FileSystemType>, fs: Arc<dyn FileSystem>,
    root_inode: Option<crate::InodeHold>, dev: u64, s_id: String, sb_flags: u64) -> KResult<Arc<SuperBlock>> {
    let s_op: Arc<dyn SuperOps> = fs.super_ops().unwrap_or_else(|| Arc::new(SimpleSuperOps {
        magic: fs.magic(), block_size: fs.block_size(), options: fs.show_options(),
    }));
    let d_op = fs.dentry_ops();
    let sb = SuperBlock::from_ops_with_dentry_ops(s_type, s_op, None, fs.magic(), dev,
        fs.block_size(), s_id, Arc::new(()), d_op);
    sb.set_s_iflags(fs.s_iflags());
    sb.set_s_flags(fs.sb_flags(), 0);
    apply_sb_flags(&sb, sb_flags, SB_FLAGS_USER_MASK);
    fs.set_sb(Arc::downgrade(&sb))?;
    if let Some(root) = root_inode.or_else(|| fs.root()) {
        crate::dcache::d_make_root_ops(root, &sb, d_op);
    }
    if let Some(name) = fs.sysfs_name() { sb.set_sysfs_name(&name); }
    Ok(sb)
}

/// `file_system_type::mount`/`init_fs_context` stand-in: build one superblock
/// from `(type, source, target, option string, SB_* flags, pinned files)`. ONE
/// form — the flag word is never optional, so no constructor can silently drop
/// it.
///
/// The last argument is the value-carrying half of the mount API. A parameter
/// supplied as `FSCONFIG_SET_FD` names an open file the kernel PINNED when the
/// parameter was parsed; its fd NUMBER renders into the option string like any
/// other value, but the number alone is not enough — the caller may legally
/// close the descriptor between `fsconfig(2)` and `FSCONFIG_CMD_CREATE`, and a
/// backend that re-resolves the number then fails a mount the reference
/// completes. So the pinned descriptions travel alongside the string, in
/// admission order. Both views are rendered from the one parameter list the
/// context admitted; neither is a second place a parameter can be declared.
pub type FsConstructor =
    dyn Fn(Arc<dyn FileSystemType>, Option<&str>, &str, &str, u64, &[FsParameter])
        -> KResult<Arc<SuperBlock>> + Send + Sync;

pub struct FsType {
    pub(super) name:  String,
    pub(super) magic: u64,
    pub(super) flags: FsFlags,
    self_ref:          Weak<FsType>,
    pub(super) ctor:  Option<Box<FsConstructor>>,
    pub(super) cred_ctor: Option<Box<FsCredentialedConstructor>>,
    pub(super) params: Option<&'static [crate::fs::fs_parser::FsParamSpec]>,
    pub(super) context_ops: Option<Arc<dyn FsContextOps>>,
}

impl FsType {
    /// Register a filesystem type. `ctor` is `fill_super`: it receives the
    /// request's `SB_*` flag word as its last argument and must hand it to
    /// [`superblock_from_filesystem`] (or stamp it itself) so the resulting
    /// superblock carries `SB_RDONLY`/`SB_NOATIME`/… # C: O(1)
    pub fn new(name: &str, magic: u64, flags: FsFlags, ctor: Box<FsConstructor>) -> Arc<Self> {
        Self::with_parameters(name, magic, flags, ctor, None)
    }
    /// As [`FsType::new`] but declaring the parameters the filesystem accepts.
    /// See [`FileSystemType::parameters`] for what `None` and `Some(&[])` mean.
    /// # C: O(1)
    pub fn with_parameters(name: &str, magic: u64, flags: FsFlags, ctor: Box<FsConstructor>,
        params: Option<&'static [crate::fs::fs_parser::FsParamSpec]>) -> Arc<Self> {
        Arc::new_cyclic(|self_ref| Self {
            name: name.to_string(), magic, flags, self_ref: self_ref.clone(),
            ctor: Some(ctor), cred_ctor: None, params, context_ops: None,
        })
    }
    /// Register a filesystem whose typed [`FsContextOps`] owns option parsing
    /// and tree construction. Unlike [`Self::with_parameters`], this has no
    /// classic string constructor to fall back to: `mount(2)` and `fsconfig(2)`
    /// therefore consume the same typed context state. # C: O(1)
    pub fn with_context_parameters(
        name: &str,
        magic: u64,
        flags: FsFlags,
        ops: Arc<dyn FsContextOps>,
        params: &'static [crate::fs::fs_parser::FsParamSpec],
    ) -> Arc<Self> {
        Arc::new_cyclic(|self_ref| Self {
            name: name.to_string(), magic, flags, self_ref: self_ref.clone(),
            ctor: None, cred_ctor: None, params: Some(params), context_ops: Some(ops),
        })
    }
    /// Register a legacy parser whose mount owner must be retained by the
    /// filesystem instance. # C: O(1)
    pub fn with_credentialed_constructor(
        name: &str,
        magic: u64,
        flags: FsFlags,
        ctor: Box<FsCredentialedConstructor>,
        params: Option<&'static [crate::fs::fs_parser::FsParamSpec]>,
    ) -> Arc<Self> {
        Arc::new_cyclic(|self_ref| Self {
            name: name.to_string(), magic, flags, self_ref: self_ref.clone(),
            ctor: None, cred_ctor: Some(ctor), params, context_ops: None,
        })
    }
    fn as_type(&self) -> Arc<dyn FileSystemType> {
        self.self_ref.upgrade().expect("registered filesystem type self-ref") as Arc<dyn FileSystemType>
    }
    /// Construct with no caller-supplied `SB_*` flags. # C: O(constructor)
    pub fn construct(&self, source: Option<&str>, target: &str, data: &str) -> KResult<Arc<SuperBlock>> {
        self.construct_with_flags(source, target, data, 0)
    }
    /// Construct while preserving mount-derived superblock flags.
    /// # C: O(constructor)
    pub fn construct_with_flags(
        &self,
        source: Option<&str>,
        target: &str,
        data: &str,
        sb_flags: u64,
    ) -> KResult<Arc<SuperBlock>> {
        self.construct_pinned(source, target, data, sb_flags, &[])
    }
    /// Construct carrying the parameters whose values are pinned open files.
    /// See [`FsConstructor`]. # C: O(constructor)
    pub fn construct_pinned(
        &self,
        source: Option<&str>,
        target: &str,
        data: &str,
        sb_flags: u64,
        pinned: &[FsParameter],
    ) -> KResult<Arc<SuperBlock>> {
        if let Some(ctor) = &self.ctor {
            return ctor(self.as_type(), source, target, data, sb_flags, pinned);
        }

        // Compatibility calls through `file_system_type::mount*` still enter
        // the SAME fs_context operations as the new mount API. Substitute a
        // pinned file for its rendered fd before parsing so closing the caller's
        // numeric descriptor after FSCONFIG_SET_FD cannot change the result.
        let mut fc = FsContext::for_mount(self.as_type(), sb_flags);
        if let Some(src) = source { fc.set_source(src); }
        fc.set_mount_target(target);
        if pinned.is_empty() {
            parse_monolithic_mount_data(&mut fc, data)?;
        } else {
            for mut param in super::fs_context::split_monolithic(data) {
                if let FsValue::String(rendered) = &param.value {
                    if let Some(saved) = pinned.iter().rev().find(|saved| {
                        saved.key == param.key
                            && saved.as_fd().is_some_and(|fd| rendered == &fd.to_string())
                    }) {
                        param = saved.clone();
                    }
                }
                vfs_parse_fs_param(&mut fc, &param)?;
            }
        }
        vfs_get_tree(&mut fc)?;
        let sb = fc.take_active().ok_or(VfsError::Einval)?;
        put_fs_context(fc);
        Ok(sb.into_legacy())
    }
    pub fn magic(&self) -> u64 { self.magic }
    pub fn fs_flags(&self) -> FsFlags { self.flags }
}

impl FileSystemType for FsType {
    fn name(&self) -> &str { &self.name }
    fn mount(&self, src: Option<&str>, opts: &str) -> KResult<Arc<SuperBlock>> {
        self.construct_with_flags(src, "", opts, 0)
    }
    fn mount_with_flags(
        &self,
        src: Option<&str>,
        opts: &str,
        sb_flags: u64,
    ) -> KResult<Arc<SuperBlock>> {
        self.construct_with_flags(src, "", opts, sb_flags)
    }
    fn mount_at(&self, src: Option<&str>, target: &str, opts: &str, sb_flags: u64,
        pinned: &[FsParameter]) -> KResult<Arc<SuperBlock>> {
        self.construct_pinned(src, target, opts, sb_flags, pinned)
    }
    fn mount_at_with_cred(&self, src: Option<&str>, target: &str, opts: &str, sb_flags: u64,
        pinned: &[FsParameter], creator_cred: &crate::namei::Cred) -> KResult<Arc<SuperBlock>> {
        if let Some(ctor) = &self.cred_ctor {
            return ctor(self.as_type(), src, target, opts, sb_flags, pinned, creator_cred);
        }
        self.mount_at(src, target, opts, sb_flags, pinned)
    }
    fn fs_flags(&self) -> FsFlags { self.flags }
    fn init_fs_context(&self) -> Option<Arc<dyn FsContextOps>> { self.context_ops.clone() }
    fn parameters(&self) -> Option<&'static [crate::fs::fs_parser::FsParamSpec]> { self.params }
}
