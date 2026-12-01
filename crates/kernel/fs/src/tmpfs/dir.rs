use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use sync::{Spinlock, Inode as InodeClass};
use vfs::{CookieEntry, CreateCtx, Devt, DirContext, FileOps, FileType, Ino, Inode, InodeBuilder, InodeOps, InodeRef, KResult, VfsError, make_device_node_inode, mk_mode};
use vfs::superblock::SuperBlock;

use super::accounting::TmpfsSb;
use super::casefold;
use super::file::make_tmpfs_file_inode;
use super::flags::{S_IFBLK, S_IFCHR, S_IFIFO, S_IFMT, S_IFSOCK};
use super::inode::{fsid_of, iget_or_build};
use super::quota::{self, QuotaOwner};
use super::special::{make_tmpfs_sock_inode, make_tmpfs_special_inode};
use super::symlink::make_tmpfs_symlink_inode;

pub(super) fn as_dir(i: &InodeRef) -> Option<&TmpfsDirData> {
    i.private::<TmpfsDirData>()
}

/// Per-instance tmpfs directory state (Linux `i_private`). Its `kids` map IS
/// the directory — resolution is per-component `i_op->lookup`, no whole-path
/// key, no global registry. Every child it creates inherits this dir's `sb`
/// weak, so `fsid` derives from the mount's `s_dev`.
pub struct TmpfsDirData {
    sb:   Spinlock<Weak<SuperBlock>, InodeClass>,
    pub(super) kids: Spinlock<TmpfsChildren, InodeClass>,
    /// Owning mount's space accounting (inode charge/uncharge + block
    /// propagation to children). Shared `Arc` across the whole instance. # D33
    pub(super) acct: Arc<TmpfsSb>,
}

/// One authoritative display-name map plus its folded hash index. The index
/// stores names, never inodes, so readdir and inode identity remain owned by
/// `names`; collisions are resolved through the VFS comparison rule. # C: O(1)
pub(super) struct TmpfsChildren {
    pub(super) names: BTreeMap<String, InodeRef>,
    pub(super) folded: BTreeMap<u32, Vec<String>>,
}

impl TmpfsChildren {
    fn new() -> Self { Self { names: BTreeMap::new(), folded: BTreeMap::new() } }
    fn insert(&mut self, dir: &Inode, name: &str, inode: InodeRef) {
        if vfs::dentry::casefold::is_casefolded(dir) {
            let hash = vfs::dentry::casefold::name_hash(dir, name);
            self.folded.entry(hash).or_default().push(name.into());
        }
        self.names.insert(name.into(), inode);
    }
    fn remove(&mut self, dir: &Inode, name: &str) -> Option<InodeRef> {
        let inode = self.names.remove(name)?;
        if vfs::dentry::casefold::is_casefolded(dir) {
            let hash = vfs::dentry::casefold::name_hash(dir, name);
            if let Some(names) = self.folded.get_mut(&hash) {
                names.retain(|n| n != name);
                if names.is_empty() { self.folded.remove(&hash); }
            }
        }
        Some(inode)
    }
}

impl TmpfsDirData {
    /// This dir's owning-SB weak (handed to every child). # C: O(1)
    fn sb_weak(&self) -> Weak<SuperBlock> { self.sb.lock().clone() }
    /// Stamp the owning SB (`TmpfsFs::set_sb` at `fill_super`). # C: O(1)
    pub(super) fn set_sb(&self, sb: Weak<SuperBlock>) { *self.sb.lock() = sb; }
    /// Raw insert of an existing inode (rename / hardlink). # C: O(log N)
    pub(super) fn insert(&self, dir: &Inode, name: &str, inode: InodeRef) { self.kids.lock().insert(dir, name, inode); }
    /// Raw remove (rename). # C: O(log N)
    pub(super) fn remove(&self, dir: &Inode, name: &str) -> Option<InodeRef> { self.kids.lock().remove(dir, name) }
}

/// Build a fresh tmpfs directory inode (`ino`, `perm` permission bits, owned by
/// `sb`). `i_nlink` defaults to 2 (`.` + the parent's link), per Linux
/// `simple_fs`. # C: O(1)
pub(super) fn make_tmpfs_dir_inode(ino: Ino, perm: u16, uid: u32, gid: u32, sb: Weak<SuperBlock>, acct: Arc<TmpfsSb>) -> vfs::InodeHold {
    let sb2 = sb.clone();
    iget_or_build(&sb, ino, move || {
        let mut b = InodeBuilder::new(ino, mk_mode(FileType::Directory, perm),
            Arc::new(TmpfsDirOps), Arc::new(TmpfsDirFileOps))
            .owner(uid, gid)
            .btime(super::birth_time())
            .fsid(fsid_of(&sb2))
            .xattrs_with_accounting(vfs::SimpleXattrs::new(), acct.clone())
            .private(Arc::new(TmpfsDirData {
                sb:   Spinlock::new(sb2.clone()),
                kids: Spinlock::new(TmpfsChildren::new()),
                acct,
            }));
        if let Some(s) = sb2.upgrade() { b = b.sb(Arc::downgrade(&s)); }
        b.build()
    })
}

/// `i_fop` for a tmpfs directory (readdir). # C: O(1)
struct TmpfsDirFileOps;
impl FileOps for TmpfsDirFileOps {
    /// Cookie-ordered (Linux `shmem_dir_operations` keeps a per-name
    /// `simple_offset` cookie). The `.skip(off)` ordinal this replaced indexed
    /// the live `kids` map: a create or unlink between two `getdents` pages
    /// shifted every later ordinal, so `ls /tmp` under concurrent writers
    /// duplicated or skipped names. # C: O(N log N)
    fn iterate(&self, inode: &Inode, ctx: &mut DirContext) -> KResult<()> {
        let d = inode.private::<TmpfsDirData>().ok_or(VfsError::Enotdir)?;
        // Children are held by the map, so their ino is already known: no
        // second lookup, and no entry can carry `d_ino == 0`.
        let mut es: Vec<CookieEntry> = d.kids.lock().names.iter()
            .map(|(name, c)| CookieEntry::new(name.clone(), c.ino(), c.file_type()))
            .collect();
        vfs::emit_by_cookie(&mut es, ctx)
    }
}

/// `i_op` for a tmpfs directory (lookup + namespace mutators). # C: O(log N)
struct TmpfsDirOps;
impl InodeOps for TmpfsDirOps {
    fn set_acl(&self, inode: &vfs::Inode, ty: vfs::posix_acl::AclType,
        acl: Option<alloc::vec::Vec<vfs::posix_acl::AclEntry>>, ctx: &vfs::CreateCtx<'_>) -> vfs::KResult<()> {
        vfs::posix_acl::simple_set_acl(inode, ty, acl, ctx)
    }

    /// `shmem_fileattr_get` — the `chattr` word for this inode. # C: O(1)
    fn fileattr_get(&self, inode: &Inode) -> KResult<vfs::FileAttr> {
        super::fileattr::tmpfs_fileattr_get(inode)
    }
    /// `shmem_fileattr_set`. # C: O(1)
    fn fileattr_set(&self, inode: &Inode, fa: &vfs::FileAttr) -> KResult<()> {
        super::fileattr::tmpfs_fileattr_set(inode, fa)
    }

    /// A casefolded directory resolves every spelling of a name to the one
    /// child that carries it. # C: O(1), O(N_children) when folding
    fn lookup(&self, inode: &Inode, name: &str) -> KResult<vfs::InodeHold> {
        let d = inode.private::<TmpfsDirData>().ok_or(VfsError::Enotdir)?;
        casefold::name_ok(inode, name)?;
        let g = d.kids.lock();
        let key = casefold::stored_key(inode, &g, name).ok_or(VfsError::Enoent)?;
        g.names.get(&key).map(vfs::InodeHold::acquire).ok_or(VfsError::Enoent)
    }

    /// `simple_empty`: this instance's child index IS the directory. # C: O(1)
    fn dir_is_empty(&self, inode: &Inode) -> bool {
        inode.private::<TmpfsDirData>().is_none_or(|d| d.kids.lock().names.is_empty())
    }

    /// Children of a casefolded directory carry the case-insensitive hash and
    /// compare pair, so the dcache agrees with the child index above. # C: O(1)
    fn child_d_op(&self, inode: &Inode, _name: &str) -> Option<&'static vfs::dentry::DentryOps> {
        casefold::child_ops(inode)
    }

    /// `mkdir` — a fresh child `TmpfsDir` in this instance's tree. Honours the
    /// caller-supplied `mode` (perm bits; umask is applied at the syscall
    /// layer). The new dir starts at `i_nlink == 2` (`.` + this parent's link
    /// down) and the PARENT gains a link (the child's `..`), matching Linux
    /// `simple_mkdir`/`inc_nlink(dir)`. # C: O(log N)
    fn mkdir(&self, inode: &Inode, name: &str, mode: u32, ctx: &CreateCtx) -> KResult<vfs::InodeHold> {
        let dd = inode.private::<TmpfsDirData>().ok_or(VfsError::Enotdir)?;
        casefold::name_ok(inode, name)?;
        let mut g = dd.kids.lock();
        if casefold::taken(inode, &g, name) { return Err(VfsError::Eexist); }
        let (uid, gid, m) = vfs::prepare_create_owner_mode(ctx.idmap, inode, mode as u16,
            0o1777, vfs::types::S_IFDIR, ctx.cred, ctx.umask);
        quota::alloc_inode(&dd.acct, QuotaOwner::new(uid, gid))?;
        let ino = dd.acct.alloc_ino();
        let d = make_tmpfs_dir_inode(ino, m & 0o7777, uid, gid, dd.sb_weak(), dd.acct.clone());
        // A directory created inside a casefolded one folds case too: the
        // attribute is inherited, so a subtree cannot silently revert to
        // byte-exact lookups halfway down.
        casefold::inherit(inode, &d);
        g.insert(inode, name, Arc::clone(&d));
        inode.inc_nlink(); // child's ".." adds a link to this parent dir
        Ok(d)
    }

    /// `rmdir` — ENOTEMPTY when the child dir still has entries. Removing the
    /// child drops this parent's `i_nlink` (the gone `..`), mirroring Linux
    /// `simple_rmdir`/`drop_nlink(dir)`. # C: O(log N)
    fn rmdir(&self, inode: &Inode, name: &str) -> KResult<()> {
        let dd = inode.private::<TmpfsDirData>().ok_or(VfsError::Enotdir)?;
        let mut g = dd.kids.lock();
        let name = &casefold::stored_key(inode, &g, name).ok_or(VfsError::Enoent)?;
        match g.names.get(name.as_str()) {
            None => return Err(VfsError::Enoent),
            Some(i) if i.file_type() != FileType::Directory => return Err(VfsError::Enotdir),
            Some(i) => {
                if let Some(d) = as_dir(i) {
                    if !d.kids.lock().names.is_empty() { return Err(VfsError::Enotempty); }
                }
            }
        }
        if let Some(victim) = g.remove(inode, name) {
            let victim = vfs::InodeHold::acquire(&victim);
            victim.set_nlink(0);   // emptied dir: drop "." + parent's link down
            inode.drop_nlink();    // the child's ".." no longer points at us
            // reclaim the dir inode (f_ffree) from the mount and its owner
            quota::free_inode(&dd.acct, QuotaOwner::of(&victim));
            drop(g);
        }
        Ok(())
    }

    /// `create` — a fresh regular file honouring the caller-supplied `mode`
    /// (perm bits; umask is applied at the syscall layer). # C: O(log N)
    fn create(&self, inode: &Inode, name: &str, mode: u32, ctx: &CreateCtx) -> KResult<vfs::InodeHold> {
        let dd = inode.private::<TmpfsDirData>().ok_or(VfsError::Enotdir)?;
        casefold::name_ok(inode, name)?;
        let mut g = dd.kids.lock();
        if casefold::taken(inode, &g, name) { return Err(VfsError::Eexist); }
        let (uid, gid, m) = vfs::prepare_create_owner_mode(ctx.idmap, inode, mode as u16,
            0o7777, vfs::types::S_IFREG, ctx.cred, ctx.umask);
        quota::alloc_inode(&dd.acct, QuotaOwner::new(uid, gid))?;
        let child = make_tmpfs_file_inode(false, m & 0o7777, uid, gid, dd.sb_weak(), dd.acct.clone());
        g.insert(inode, name, Arc::clone(&child));
        Ok(child)
    }

    /// `tmpfile` — `open(O_TMPFILE)`: a fresh anonymous regular inode in this
    /// instance's fs with NO directory entry and `i_nlink == 0` (Linux
    /// `shmem_tmpfile` → `d_tmpfile`, which drops the link), so it is reclaimed
    /// when its last fd closes; a later `linkat(AT_EMPTY_PATH)` re-links it.
    /// Owner = caller fsuid/fsgid (idmap-mapped), perm = `mode` with umask
    /// cleared. Like `create_anonymous` it is not inode-charged (no name). # C: O(1)
    fn tmpfile(&self, inode: &Inode, mode: u32, ctx: &CreateCtx) -> KResult<vfs::InodeHold> {
        let dd = inode.private::<TmpfsDirData>().ok_or(VfsError::Enotdir)?;
        let (uid, gid, m) = vfs::prepare_create_owner_mode(ctx.idmap, inode, mode as u16,
            0o7777, vfs::types::S_IFREG, ctx.cred, ctx.umask);
        let child = make_tmpfs_file_inode(false, m & 0o7777, uid, gid, dd.sb_weak(), dd.acct.clone());
        child.set_nlink(0); // O_TMPFILE: unlinked until linkat gives it a name
        Ok(child)
    }

    /// `unlink` — remove a non-directory child. A directory victim is rejected
    /// with `EISDIR` (Linux `unlink(2)`; directories go through `rmdir`).
    /// Dropping the name decrements the victim's `i_nlink` (Linux
    /// `drop_nlink`); the inode's storage is freed once the count and all open
    /// fds reach zero. # C: O(log N)
    fn unlink(&self, inode: &Inode, name: &str) -> KResult<()> {
        let dd = inode.private::<TmpfsDirData>().ok_or(VfsError::Enotdir)?;
        let mut g = dd.kids.lock();
        let name = &casefold::stored_key(inode, &g, name).ok_or(VfsError::Enoent)?;
        match g.names.get(name.as_str()) {
            None => Err(VfsError::Enoent),
            Some(i) if i.file_type() == FileType::Directory => Err(VfsError::Eisdir),
            Some(_) => {
                let victim = g.remove(inode, name).expect("present");
                let victim = vfs::InodeHold::acquire(&victim);
                victim.drop_nlink();
                // Reclaim the inode only when the last name is gone (a hardlink
                // target with nlink>0 keeps its single charged inode). # D33
                if victim.nlink() == 0 { quota::free_inode(&dd.acct, QuotaOwner::of(&victim)); }
                drop(g);
                Ok(())
            }
        }
    }

    /// `symlink(2)` — a followable tmpfs symlink child. # C: O(log N)
    fn symlink(&self, inode: &Inode, name: &str, target: &[u8], ctx: &CreateCtx) -> KResult<()> {
        let dd = inode.private::<TmpfsDirData>().ok_or(VfsError::Enotdir)?;
        casefold::name_ok(inode, name)?;
        let mut g = dd.kids.lock();
        if casefold::taken(inode, &g, name) { return Err(VfsError::Eexist); }
        let (uid, gid) = vfs::prepare_symlink_owner(ctx.idmap, inode, ctx.cred);
        quota::alloc_inode(&dd.acct, QuotaOwner::new(uid, gid))?;
        let child = make_tmpfs_symlink_inode(target, uid, gid, dd.sb_weak(), dd.acct.clone());
        g.insert(inode, name, Arc::clone(&child));
        drop(g);
        Ok(())
    }

    /// `mknod(2)` — FIFO/socket stay tmpfs special inodes; CHR/BLK become a
    /// device-node inode that dispatches I/O to the driver registered by
    /// `(major,minor)` (so `mknod /dev/zero c 1 5` then read returns zeros).
    /// # C: O(log N)
    fn mknod(&self, inode: &Inode, name: &str, mode: u16, rdev: u32, ctx: &CreateCtx) -> KResult<()> {
        let dd = inode.private::<TmpfsDirData>().ok_or(VfsError::Enotdir)?;
        casefold::name_ok(inode, name)?;
        let mut g = dd.kids.lock();
        if casefold::taken(inode, &g, name) { return Err(VfsError::Eexist); }
        let sb = dd.sb_weak();
        let (uid, gid, m) = vfs::prepare_create_owner_mode(ctx.idmap, inode, mode,
            mode, mode, ctx.cred, ctx.umask);
        quota::alloc_inode(&dd.acct, QuotaOwner::new(uid, gid))?;
        let perm = m & 0o7777;
        let child = match mode & S_IFMT {
            S_IFIFO  => make_tmpfs_special_inode(FileType::Fifo, perm, 0, uid, gid, sb, dd.acct.clone()),
            S_IFSOCK => make_tmpfs_sock_inode(perm, uid, gid, sb, dd.acct.clone()),
            S_IFCHR  => vfs::InodeHold::adopt(make_device_node_inode(
                dd.acct.alloc_ino(), FileType::CharDev,
                Devt::from_raw(rdev), perm, sb)),
            S_IFBLK  => vfs::InodeHold::adopt(make_device_node_inode(
                dd.acct.alloc_ino(), FileType::BlockDev,
                Devt::from_raw(rdev), perm, sb)),
            _ => { quota::free_inode(&dd.acct, QuotaOwner::new(uid, gid)); return Err(VfsError::Einval); }
        };
        child.attach_xattr_accounting(dd.acct.clone());
        g.insert(inode, name, Arc::clone(&child));
        drop(g);
        Ok(())
    }

    /// `i_op->rename` (Linux `shmem_rename2` → `simple_offset_rename*` /
    /// `simple_rename_exchange`): mutate resolved parent directories directly
    /// for plain rename, `RENAME_EXCHANGE` and `RENAME_WHITEOUT`; no whole-path
    /// string rewalk. Rejects any flag outside the three shmem implements, so
    /// an unsupported bit can never be accepted-and-ignored. Directory moves
    /// carry the `..` link accounting (`drop_nlink(old_dir)` /
    /// `inc_nlink(new_dir)`) the same way `mkdir`/`rmdir` above do.
    /// # C: O(log N)
    fn rename(&self, inode: &Inode, old_name: &str, new_dir: &Inode, new_name: &str, flags: u32, _ctx: &CreateCtx)
        -> KResult<()>
    {
        use vfs::namei::{RENAME_EXCHANGE, RENAME_NOREPLACE, RENAME_WHITEOUT};
        if flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT) != 0 {
            return Err(VfsError::Einval);
        }
        let sdir = inode.private::<TmpfsDirData>().ok_or(VfsError::Enotdir)?;
        let ddir = new_dir.private::<TmpfsDirData>().ok_or(VfsError::Enotdir)?;
        let same_parent = core::ptr::eq(sdir, ddir);
        if flags & RENAME_EXCHANGE != 0 {
            if same_parent {
                let mut g = sdir.kids.lock();
                if old_name == new_name { return if g.names.contains_key(old_name) { Ok(()) } else { Err(VfsError::Enoent) }; }
                let a = g.names.get(old_name).cloned().ok_or(VfsError::Enoent)?;
                let b = g.names.get(new_name).cloned().ok_or(VfsError::Enoent)?;
                g.remove(inode, old_name);
                g.remove(inode, new_name);
                g.insert(inode, old_name, b);
                g.insert(inode, new_name, a);
                return Ok(());
            }
            let (a, b) = {
                let mut sg = sdir.kids.lock();
                let mut dg = ddir.kids.lock();
                let a = sg.names.get(old_name).cloned().ok_or(VfsError::Enoent)?;
                let b = dg.names.get(new_name).cloned().ok_or(VfsError::Enoent)?;
                sg.remove(inode, old_name);
                dg.remove(new_dir, new_name);
                sg.insert(inode, old_name, b.clone());
                dg.insert(new_dir, new_name, a.clone());
                (a, b)
            };
            // `simple_rename_exchange`: only a MIXED pair shifts a `..` between
            // the two parents; swapping two directories leaves both counts.
            let (a_dir, b_dir) = (a.file_type() == FileType::Directory, b.file_type() == FileType::Directory);
            if a_dir && !b_dir { inode.drop_nlink(); new_dir.inc_nlink(); }
            if !a_dir && b_dir { new_dir.drop_nlink(); inode.inc_nlink(); }
            return Ok(());
        }
        // `shmem_rename2`: `!simple_empty(new_dentry)` → ENOTEMPTY. A negative
        // or non-directory destination is "empty" by that definition.
        if let Some(victim) = ddir.kids.lock().names.get(new_name) {
            if let Some(vd) = as_dir(victim) {
                if !vd.kids.lock().names.is_empty() { return Err(VfsError::Enotempty); }
            }
        }
        let moved = sdir.remove(inode, old_name).ok_or(VfsError::Enoent)?;
        let moved_is_dir = moved.file_type() == FileType::Directory;
        let replaced = ddir.remove(new_dir, new_name).as_ref().map(vfs::InodeHold::acquire);
        if let Some(victim) = replaced.as_ref() {
            if victim.file_type() == FileType::Directory { victim.set_nlink(0); }
            else { victim.drop_nlink(); }
            if victim.nlink() == 0 { quota::free_inode(&ddir.acct, QuotaOwner::of(&victim)); }
        }
        if flags & RENAME_WHITEOUT != 0 {
            let sb = sdir.sb_weak();
            let wo = vfs::InodeHold::adopt(make_device_node_inode(sdir.acct.alloc_ino(), FileType::CharDev, Devt::from_raw(0), 0, sb));
            sdir.insert(inode, old_name, Arc::clone(&wo));
        }
        ddir.insert(new_dir, new_name, moved);
        // A moved directory takes its `..` with it: the replaced-victim case
        // already surrendered the destination's incoming link (`set_nlink(0)`
        // above), so only the source parent drops one; otherwise the
        // destination gains one.
        if moved_is_dir {
            if replaced.is_some() { inode.drop_nlink(); }
            else if !same_parent { inode.drop_nlink(); new_dir.inc_nlink(); }
        }
        Ok(())
    }

    /// `i_op->link` (Linux `shmem_link` reached via `vfs_link`): add another
    /// name in THIS directory for the existing `target` inode (a hardlink).
    /// EEXIST if `name` is taken; a directory target is EPERM (Linux forbids
    /// directory hardlinks). Bumps the inode's in-memory `i_nlink` (Linux
    /// `inc_nlink`). The resolved-parent variant of `TmpfsFs::link_inode`.
    /// # C: O(log N)
    fn link(&self, inode: &Inode, target: &InodeRef, name: &str, _ctx: &CreateCtx) -> KResult<()> {
        if target.file_type() == FileType::Directory { return Err(VfsError::Eperm); }
        let dd = inode.private::<TmpfsDirData>().ok_or(VfsError::Enotdir)?;
        casefold::name_ok(inode, name)?;
        let mut g = dd.kids.lock();
        if casefold::taken(inode, &g, name) { return Err(VfsError::Eexist); }
        target.inc_nlink(); // a new name for the same inode (Linux inc_nlink)
        g.insert(inode, name, target.clone());
        Ok(())
    }
}
