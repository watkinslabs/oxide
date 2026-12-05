//! The binfmt_misc filesystem: `status`, `register` and one file per handler,
//! over the instance its user namespace owns. One superblock per user
//! namespace; its last unmount unlinks every handler it published.

extern crate alloc;

use alloc::format;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;

use sync::{Spinlock, TaskList as LockClass};
use vfs::dentry::{Dentry, DentryOps};
use vfs::fs::{FsContext, FsContextOps};
use vfs::{CookieEntry, DirContext, FileOps, FileType, Ino, Inode, InodeBuilder, InodeOps, InodeRef, KResult,
    VfsError, mk_mode};

use super::entry::{parse_command, parse_register, Command, Entry, Parsed};
use super::instance::{self, Instance};
use super::uapi::{ENTRY_MODE, MISC_FMT_OPEN_FILE, REGISTER_MODE, ROOT_MODE, STATFS_BSIZE, STATUS_MODE};

/// Linux `BINFMTFS_MAGIC`.
pub const BINFMT_MISC_MAGIC: u64 = 0x4249_4e4d;
/// The two control files published beside the handlers.
pub const BINFMT_STATUS: &str = "status";
pub const BINFMT_REGISTER: &str = "register";
const CONTROL_NAMES: [&str; 2] = [BINFMT_STATUS, BINFMT_REGISTER];

/// binfmt_misc's reserved inode-number range, owned by `vfs::pseudo_ino`.
pub(super) static NEXT_INO: vfs::pseudo_ino::RegionAllocator
    = vfs::pseudo_ino::RegionAllocator::new(&vfs::pseudo_ino::BINFMT_MISC);

/// Opens the interpreter an `F` handler pins, as `do_open_execat` would under
/// the credentials of whoever opened `register`.
pub type InterpOpener = fn(&[u8], &vfs::Cred) -> Result<vfs::VfsPath, VfsError>;
static INTERP_OPENER: Spinlock<Option<InterpOpener>, LockClass> = Spinlock::new(None);

/// Install the exec-open path the `F` flag uses. # C: O(1)
pub fn set_interp_opener(opener: InterpOpener) { *INTERP_OPENER.lock() = Some(opener); }

/// One mounted view of an instance.
pub struct BinfmtMiscFs { instance: Arc<Instance>, root: InodeRef }

impl BinfmtMiscFs {
    /// A mount over `instance`. Mounting re-enables a disabled instance.
    /// # C: O(1)
    pub fn new(instance: Arc<Instance>) -> Arc<Self> {
        instance.set_enabled(true);
        let dir = Arc::new(RootData { instance: instance.clone(),
            status_ino: NEXT_INO.alloc(), register_ino: NEXT_INO.alloc() });
        let root = InodeBuilder::new(NEXT_INO.alloc(), mk_mode(FileType::Directory, ROOT_MODE),
            Arc::new(RootInodeOps), Arc::new(RootFileOps)).private(dir).build();
        Arc::new(Self { instance, root })
    }
    /// # C: O(1)
    pub fn root_inode(&self) -> InodeRef { self.root.clone() }
}

impl vfs::fs::FileSystem for BinfmtMiscFs {
    fn name(&self) -> &str { "binfmt_misc" }
    fn magic(&self) -> u64 { BINFMT_MISC_MAGIC }
    fn root(&self) -> Option<vfs::InodeHold> { Some(vfs::InodeHold::acquire(&self.root)) }
    fn super_ops(&self) -> Option<Arc<dyn vfs::SuperOps>> {
        Some(Arc::new(BinfmtSuperOps { instance: self.instance.clone() }))
    }
}

/// Superblock operations: `simple_statfs`, and the shutdown that evicts every
/// handler inode, unlinking each handler from the list.
struct BinfmtSuperOps { instance: Arc<Instance> }
impl vfs::SuperOps for BinfmtSuperOps {
    fn statfs(&self) -> KResult<vfs::SbStatFs> {
        Ok(vfs::SbStatFs { f_type: BINFMT_MISC_MAGIC, f_bsize: STATFS_BSIZE, ..Default::default() })
    }
    /// # C: O(N)
    fn put_super(&self) { self.instance.clear(); }
}

/// Mount context: no parameters; the superblock is keyed on the caller's user
/// namespace, so every mount in one namespace shows one handler list.
pub struct BinfmtMiscContextOps;
impl FsContextOps for BinfmtMiscContextOps {
    fn get_tree(&self, fc: &mut FsContext) -> KResult<vfs::ActiveSuper> {
        let ns = instance::current_user_ns();
        let key = ns.as_ref().map_or(0, |ns| ns.id().as_u64());
        vfs::fs::get_tree_keyed(fc, &format!("userns-{key}"), |fc| {
            let inst = match ns.as_ref() { Some(ns) => instance::get_or_create(ns), None => instance::initial() };
            let fs: Arc<dyn vfs::fs::FileSystem> = BinfmtMiscFs::new(inst);
            vfs::fs::superblock_from_filesystem(fc.fs_type().clone(), fs, None, "binfmt_misc".to_string(), fc.sb_flags())
        })
    }
}

/// Root directory state (Linux `sb->s_user_ns->binfmt_misc`).
struct RootData { instance: Arc<Instance>, status_ino: Ino, register_ino: Ino }

/// What a non-directory inode is.
enum Kind { Status, Register, Entry(Arc<Entry>) }
struct FileData { instance: Arc<Instance>, kind: Kind }

fn make_file(instance: Arc<Instance>, kind: Kind, ino: Ino, mode: u16) -> InodeRef {
    InodeBuilder::new(ino, mk_mode(FileType::Regular, mode), Arc::new(BinfmtFileInodeOps), Arc::new(BinfmtFileOps))
        .private(Arc::new(FileData { instance, kind })).build()
}

/// `i_op` for the control and handler files. A write through `open(O_TRUNC)`
/// (a shell's `>`) truncates first; the files hold no data, so the truncate
/// is the size they already have (Linux `simple_setattr`).
struct BinfmtFileInodeOps;
impl InodeOps for BinfmtFileInodeOps {
    fn truncate(&self, _inode: &Inode, _len: u64) -> KResult<()> { Ok(()) }
}

/// Dentries under the root: valid while the name still names the same object.
static BINFMT_DENTRY_OPS: DentryOps = DentryOps {
    d_revalidate: Some(revalidate), ..DentryOps::empty()
};

/// # C: O(N)
fn revalidate(d: &Arc<Dentry>, _reval: bool) -> bool {
    let Some(parent) = d.parent().and_then(|p| p.inode()) else { return true };
    let Some(dir) = parent.private::<RootData>() else { return true };
    let Some(inode) = d.inode() else { return false };
    match inode.private::<FileData>().map(|f| &f.kind) {
        Some(Kind::Status) | Some(Kind::Register) => true,
        Some(Kind::Entry(entry)) => dir.instance.lookup(&d.name()).is_some_and(|now| Arc::ptr_eq(&now, entry)),
        None => false,
    }
}

struct RootInodeOps;
impl InodeOps for RootInodeOps {
    fn lookup(&self, inode: &Inode, name: &str) -> KResult<vfs::InodeHold> {
        let d = inode.private::<RootData>().ok_or(VfsError::Einval)?;
        let made = match name {
            BINFMT_STATUS => make_file(d.instance.clone(), Kind::Status, d.status_ino, STATUS_MODE),
            BINFMT_REGISTER => make_file(d.instance.clone(), Kind::Register, d.register_ino, REGISTER_MODE),
            _ => {
                let entry = d.instance.lookup(name).ok_or(VfsError::Enoent)?;
                let ino = entry.ino;
                make_file(d.instance.clone(), Kind::Entry(entry), ino, ENTRY_MODE)
            }
        };
        Ok(vfs::InodeHold::adopt(made))
    }
    fn child_d_op(&self, _inode: &Inode, _name: &str) -> Option<&'static DentryOps> { Some(&BINFMT_DENTRY_OPS) }
}

/// Directory listing: the two control files and every listed handler, in one
/// name-keyed cookie space. # C: O(N log N)
struct RootFileOps;
impl FileOps for RootFileOps {
    fn iterate(&self, inode: &Inode, ctx: &mut DirContext) -> KResult<()> {
        let d = inode.private::<RootData>().ok_or(VfsError::Einval)?;
        let mut es: Vec<CookieEntry> = Vec::new();
        es.push(CookieEntry::new(BINFMT_STATUS.to_string(), d.status_ino, FileType::Regular));
        es.push(CookieEntry::new(BINFMT_REGISTER.to_string(), d.register_ino, FileType::Regular));
        for e in d.instance.snapshot() { es.push(CookieEntry::new(e.name.clone(), e.ino, FileType::Regular)); }
        vfs::emit_by_cookie(&mut es, ctx)
    }
}

/// Register one handler parsed from `src`, pinning its interpreter under `F`
/// with `cred` (Linux `bm_register_write`): parse, open, then name check.
/// # C: O(len + N)
pub fn register(instance: &Instance, src: &[u8], cred: &vfs::Cred) -> KResult<Arc<Entry>> {
    let parsed: Parsed = parse_register(src)?;
    let interp_file = if parsed.flags & MISC_FMT_OPEN_FILE != 0 {
        let opener = (*INTERP_OPENER.lock()).ok_or(VfsError::Enoent)?;
        Some(opener(&parsed.interpreter, cred)?)
    } else { None };
    let entry = Arc::new(Entry::new(parsed, interp_file, NEXT_INO.alloc()));
    instance.add(entry.clone(), &CONTROL_NAMES)?;
    Ok(entry)
}

/// Apply a `status` command to the whole instance. # C: O(N)
pub fn status_command(instance: &Instance, src: &[u8]) -> KResult<usize> {
    match parse_command(src)? {
        Command::Empty => return Ok(0),
        Command::Disable => instance.set_enabled(false),
        Command::Enable => instance.set_enabled(true),
        Command::Remove => instance.clear(),
    }
    Ok(src.len())
}

/// Apply a command to one handler; removing an already-unlinked one is a
/// no-op. # C: O(N)
pub fn entry_command(instance: &Instance, entry: &Arc<Entry>, src: &[u8]) -> KResult<usize> {
    match parse_command(src)? {
        Command::Empty => return Ok(0),
        Command::Disable => entry.set_enabled(false),
        Command::Enable => entry.set_enabled(true),
        Command::Remove => instance.remove(entry),
    }
    Ok(src.len())
}

fn read_from(body: &[u8], off: u64, buf: &mut [u8]) -> usize {
    let off = off as usize;
    if off >= body.len() { return 0; }
    let n = (body.len() - off).min(buf.len());
    buf[..n].copy_from_slice(&body[off..off + n]);
    n
}

struct BinfmtFileOps;
impl FileOps for BinfmtFileOps {
    fn read(&self, inode: &Inode, off: u64, buf: &mut [u8]) -> KResult<usize> {
        let d = inode.private::<FileData>().ok_or(VfsError::Einval)?;
        let body: Vec<u8> = match &d.kind {
            Kind::Status => if d.instance.enabled() { b"enabled\n".to_vec() } else { b"disabled\n".to_vec() },
            Kind::Register => return Err(VfsError::Einval),
            Kind::Entry(e) => e.status(),
        };
        Ok(read_from(&body, off, buf))
    }
    fn write_file(&self, file: &vfs::File, _off: u64, src: &[u8]) -> KResult<usize> {
        let inode = file.inode();
        let d = inode.private::<FileData>().ok_or(VfsError::Einval)?;
        match &d.kind {
            Kind::Status => status_command(&d.instance, src),
            Kind::Register => register(&d.instance, src, file.f_cred()).map(|_| src.len()),
            Kind::Entry(e) => entry_command(&d.instance, e, src),
        }
    }
}
