//! Linux binfmt_misc filesystem.
//!
//! Mounted at `/proc/sys/fs/binfmt_misc`, this exposes the control files
//! userspace expects (`status`, `register`) and stores registered rules in a
//! kernel-owned table. Exec-time interpreter dispatch is a separate hook, but
//! the filesystem and registration ABI are real and stateful.

extern crate alloc;

mod ids {
    pub(crate) const MAGIC: u64 = 0x4249_4e4d;
}

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use sync::{Spinlock, TaskList as LockClass};
use vfs::{CookieEntry, FileType, Ino, Inode, InodeOps, InodeRef, KResult, VfsError};
use vfs::{DirContext, FileOps, InodeBuilder, mk_mode};

pub const BINFMT_MISC_MAGIC: u64 = ids::MAGIC;

/// The two control files binfmt_misc publishes alongside the registered rules
/// (Linux `bm_status_operations` / `bm_register_operations`).
const BINFMT_STATUS: &str = "status";
const BINFMT_REGISTER: &str = "register";
/// `status` reads back `enabled\n` / `disabled\n`.
const BINFMT_STATUS_SIZE: u64 = 8;
/// A rule file reads back its `enabled\n` header, the stored line and a newline.
const BINFMT_RULE_SIZE_SLACK: u64 = 16;

/// binfmt_misc's reserved inode-number range, owned by `vfs::pseudo_ino`. The
/// bare counter it replaces started at the range's base and counted on past it
/// into whatever was declared above.
static NEXT_INO: vfs::pseudo_ino::RegionAllocator
    = vfs::pseudo_ino::RegionAllocator::new(&vfs::pseudo_ino::BINFMT_MISC);

#[derive(Clone)]
struct Rule {
    line: Vec<u8>,
    enabled: bool,
    /// The rule's inode number, minted once at registration. Minting one per
    /// `lookup` gave the same name a different `d_ino` in two `getdents` pages,
    /// so a caller correlating entries across pages saw two distinct files.
    ino: Ino,
}

/// The rule table plus the two control files' identities — the one owner of
/// every binfmt_misc inode number, read by both `lookup` and `iterate`.
struct State {
    enabled: AtomicBool,
    rules: Spinlock<BTreeMap<String, Rule>, LockClass>,
    status_ino: Ino,
    register_ino: Ino,
}

impl State {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            enabled: AtomicBool::new(true),
            rules: Spinlock::new(BTreeMap::new()),
            status_ino: NEXT_INO.alloc(),
            register_ino: NEXT_INO.alloc(),
        })
    }

    fn clear(&self) {
        self.rules.lock().clear();
    }

    fn register(&self, src: &[u8]) -> KResult<()> {
        let line = trim_newline(src);
        if line.is_empty() || line[0] != b':' {
            return Err(VfsError::Einval);
        }
        let delim = line[0];
        let mut fields: Vec<&[u8]> = Vec::new();
        let mut start = 1usize;
        for (idx, b) in line.iter().copied().enumerate().skip(1) {
            if b == delim {
                fields.push(&line[start..idx]);
                start = idx + 1;
            }
        }
        fields.push(&line[start..]);
        if fields.len() < 7 || fields[0].is_empty() {
            return Err(VfsError::Einval);
        }
        match fields[1] {
            b"M" | b"E" => {}
            _ => return Err(VfsError::Einval),
        }
        let name = core::str::from_utf8(fields[0]).map_err(|_| VfsError::Einval)?;
        let mut rules = self.rules.lock();
        if rules.contains_key(name) { return Err(VfsError::Eexist); }
        rules.insert(name.to_string(),
            Rule { line: line.to_vec(), enabled: true, ino: NEXT_INO.alloc() });
        Ok(())
    }
}

fn trim_newline(src: &[u8]) -> &[u8] {
    let mut end = src.len();
    while end > 0 && (src[end - 1] == b'\n' || src[end - 1] == b'\r' || src[end - 1] == 0) {
        end -= 1;
    }
    &src[..end]
}

pub struct BinfmtMiscFs {
    root: InodeRef,
}

impl BinfmtMiscFs {
    pub fn new() -> Arc<Self> {
        let state = State::new();
        let root = vfs::InodeHold::adopt(make_binfmt_root(state, NEXT_INO.alloc()));
        Arc::new(Self { root: Arc::clone(&root) })
    }
}

impl vfs::fs::FileSystem for BinfmtMiscFs {
    fn name(&self) -> &str { "binfmt_misc" }
    fn magic(&self) -> u64 { BINFMT_MISC_MAGIC }
    fn root(&self) -> Option<vfs::InodeHold> { Some(vfs::InodeHold::acquire(&self.root)) }
}

/// Per-inode binfmt_misc directory state (Linux `i_private`).
struct BinfmtRootData { state: Arc<State> }

/// Which control file a `BinfmtFileData` represents.
enum BinKind { Status, Register, Rule(String) }

/// Per-inode binfmt_misc control-file state (Linux `i_private`).
struct BinfmtFileData { state: Arc<State>, kind: BinKind }

/// `make_binfmt_root(state, ino)` — the directory inode. # C: O(1)
fn make_binfmt_root(state: Arc<State>, ino: Ino) -> InodeRef {
    InodeBuilder::new(ino, mk_mode(FileType::Directory, 0o755),
        Arc::new(BinfmtRootInodeOps), Arc::new(BinfmtRootFileOps))
        .private(Arc::new(BinfmtRootData { state }))
        .build()
}

/// `make_binfmt_file(state, kind, ino, size)` — a control-file inode. # C: O(1)
fn make_binfmt_file(state: Arc<State>, kind: BinKind, ino: Ino, size: u64) -> InodeRef {
    InodeBuilder::new(ino, mk_mode(FileType::Regular, 0o644),
        vfs::default_inode_ops(), Arc::new(BinfmtFileOps))
        .size(size)
        .private(Arc::new(BinfmtFileData { state, kind }))
        .build()
}

/// `i_op` for the binfmt_misc directory. # C: O(1)
struct BinfmtRootInodeOps;
impl InodeOps for BinfmtRootInodeOps {
    fn lookup(&self, inode: &Inode, name: &str) -> KResult<vfs::InodeHold> {
        let d = inode.private::<BinfmtRootData>().ok_or(VfsError::Einval)?;
        match name {
            BINFMT_STATUS => Ok(vfs::InodeHold::adopt(make_binfmt_file(Arc::clone(&d.state), BinKind::Status,
                d.state.status_ino, BINFMT_STATUS_SIZE))),
            BINFMT_REGISTER => Ok(vfs::InodeHold::adopt(make_binfmt_file(Arc::clone(&d.state), BinKind::Register,
                d.state.register_ino, 0))),
            _ => {
                let rules = d.state.rules.lock();
                let r = rules.get(name).ok_or(VfsError::Enoent)?;
                let size = r.line.len() as u64 + BINFMT_RULE_SIZE_SLACK;
                Ok(vfs::InodeHold::adopt(make_binfmt_file(Arc::clone(&d.state), BinKind::Rule(name.to_string()),
                    r.ino, size)))
            }
        }
    }
}

/// `i_fop` for the binfmt_misc directory (readdir). # C: O(N_rules)
struct BinfmtRootFileOps;
impl FileOps for BinfmtRootFileOps {
    /// The control files and the registered rules share ONE cookie space keyed
    /// on the name, so unregistering a rule between two `getdents` pages cannot
    /// shift every later ordinal. Names and inode numbers come from the same
    /// locked snapshot of the rule table `lookup` reads, so `d_ino` matches what
    /// a later `stat` of that name reports. # C: O(N log N)
    fn iterate(&self, inode: &Inode, ctx: &mut DirContext) -> KResult<()> {
        let d = inode.private::<BinfmtRootData>().ok_or(VfsError::Einval)?;
        let mut es: Vec<CookieEntry> = {
            let rules = d.state.rules.lock();
            let mut es: Vec<CookieEntry> = Vec::with_capacity(2 + rules.len());
            es.push(CookieEntry::new(BINFMT_STATUS.to_string(), d.state.status_ino,
                FileType::Regular));
            es.push(CookieEntry::new(BINFMT_REGISTER.to_string(), d.state.register_ino,
                FileType::Regular));
            for (name, r) in rules.iter() {
                es.push(CookieEntry::new(name.clone(), r.ino, FileType::Regular));
            }
            es
        };
        vfs::emit_by_cookie(&mut es, ctx)
    }
}

/// `i_fop` for the binfmt_misc control files (status/register/<rule>). # C: O(1)
struct BinfmtFileOps;
impl FileOps for BinfmtFileOps {
    fn read(&self, inode: &Inode, off: u64, buf: &mut [u8]) -> KResult<usize> {
        let d = inode.private::<BinfmtFileData>().ok_or(VfsError::Einval)?;
        let body: Vec<u8> = match &d.kind {
            BinKind::Status => {
                if d.state.enabled.load(Ordering::Acquire) { b"enabled\n".to_vec() }
                else { b"disabled\n".to_vec() }
            }
            BinKind::Register => return Err(VfsError::Einval),
            BinKind::Rule(name) => {
                let rules = d.state.rules.lock();
                let rule = rules.get(name).ok_or(VfsError::Enoent)?;
                let mut body = Vec::new();
                body.extend_from_slice(if rule.enabled { b"enabled\n" } else { b"disabled\n" });
                body.extend_from_slice(&rule.line);
                body.push(b'\n');
                body
            }
        };
        let off = off as usize;
        if off >= body.len() { return Ok(0); }
        let n = (body.len() - off).min(buf.len());
        buf[..n].copy_from_slice(&body[off..off + n]);
        Ok(n)
    }
    fn write(&self, inode: &Inode, _off: u64, src: &[u8]) -> KResult<usize> {
        let d = inode.private::<BinfmtFileData>().ok_or(VfsError::Einval)?;
        match &d.kind {
            BinKind::Status => match trim_newline(src) {
                b"1" => d.state.enabled.store(true, Ordering::Release),
                b"0" => d.state.enabled.store(false, Ordering::Release),
                b"-1" => d.state.clear(),
                _ => return Err(VfsError::Einval),
            },
            BinKind::Register => { d.state.register(src)?; }
            BinKind::Rule(name) => {
                let mut rules = d.state.rules.lock();
                let rule = rules.get_mut(name).ok_or(VfsError::Enoent)?;
                match trim_newline(src) {
                    b"1" => rule.enabled = true,
                    b"0" => rule.enabled = false,
                    b"-1" => { rules.remove(name); }
                    _ => return Err(VfsError::Einval),
                }
            }
        }
        Ok(src.len())
    }
}

#[cfg(test)]
#[path = "binfmt_misc/tests.rs"]
mod tests;
