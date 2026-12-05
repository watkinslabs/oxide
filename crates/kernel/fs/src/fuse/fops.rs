// Forwarding `i_op` (`FuseInodeOps`) and `i_fop` (`FuseFileOps`) for a mounted
// fuse inode — the VFS→channel bridge. Each op encodes the matching FUSE request
// body, issues it on the inode's channel via [`FuseConn::call`] (which blocks
// the caller until the daemon replies), and decodes the reply.
//
// REAL read-path ops: LOOKUP, GETATTR, OPEN/OPENDIR, READ, READDIR, RELEASE/
// RELEASEDIR, FLUSH. The write/create/namespace-mutation family is out of scope
// and takes the trait's `Erofs` default — no faked success.

extern crate alloc;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use sync::{Spinlock, Tty as FuseClass};
use vfs::{DirContext, File, FileOps, FileType, Idmap, Inode, InodeOps, KResult, VfsError};
use vfs::{Kstat, getattr::generic_fillattr_with_super};

use vfs::RecordOwner;

use super::flush;
use super::fs::{build_inode, fuse_data, name_body};
use super::proto::{self, Attr};

/// Identity of the one owner every NT byte-range lock is seen as; NT locks
/// are kept by the inode's lock context, never sent to a daemon.
const NT_LOCK_OWNER_IDENTITY: u64 = u64::MAX;

/// The numeric identity behind a lock owner — what the scramble ciphers. The
/// record owner kinds are a kernel address, and the daemon must never see
/// either. # C: O(1)
fn owner_identity(owner: RecordOwner) -> u64 {
    match owner { RecordOwner::Files(a) => a as u64, RecordOwner::Ofd(a) => a as u64, RecordOwner::Nt => NT_LOCK_OWNER_IDENTITY }
}

/// Per-open file handle state (Linux `struct fuse_file`). Keyed by the reader's
/// open `File` identity so READ carries the `fh` the daemon returned from OPEN.
/// # C: O(1)
struct FuseFile {
    /// `fuse_open_out.fh` the daemon assigned. # consumers: read/release/flush.
    fh: u64,
    /// The nodeid this handle was opened on. # consumers: release.
    nodeid: u64,
    /// `fuse_open_out.open_flags` — the daemon's per-open answers (`FOPEN_*`).
    /// # consumers: flush.
    open_flags: u32,
}

/// `File` identity → its opened FUSE handle. An entry exists from the OPEN the
/// description's `->open` performed until `on_release_file`. # C: O(1)
static FUSE_FILES: Spinlock<BTreeMap<usize, FuseFile>, FuseClass> = Spinlock::new(BTreeMap::new());

/// `struct fuse_attr` → the volatile inode fields we cache locally, then defer
/// the stat assembly to `generic_fillattr`. # C: O(1)
fn apply_attr(inode: &Inode, attr: &Attr) {
    inode.set_size(attr.size);
    if attr.nlink != 0 { inode.set_nlink(attr.nlink); }
}

/// `i_op` for a fuse inode — the namespace/metadata ops forwarded to the daemon.
pub struct FuseInodeOps;
impl InodeOps for FuseInodeOps {
    /// `FUSE_LOOKUP` — resolve `name` in this directory nodeid → a child inode.
    /// A daemon `entry.nodeid == 0` is a NEGATIVE lookup (`Enoent`). # C: O(1) + rtt
    fn lookup(&self, inode: &Inode, name: &str) -> KResult<vfs::InodeHold> {
        let d = fuse_data(inode)?;
        let reply = d.conn.call(proto::FUSE_LOOKUP, d.nodeid, &name_body(name))?;
        let entry = proto::EntryOut::decode(&reply).ok_or(VfsError::Eio)?;
        if entry.nodeid == 0 { return Err(VfsError::Enoent); }
        Ok(build_inode(&d.conn, entry.nodeid, &entry.attr))
    }

    /// `FUSE_GETATTR` — refresh + report this inode's attributes. On a daemon
    /// error, report the locally cached fields because this VFS signature cannot
    /// return an errno. # C: O(1) + rtt
    fn getattr(&self, inode: &Inode, idmap: &Idmap, sb: Option<&vfs::superblock::SuperBlock>, request_mask: u32, query_flags: u32) -> Kstat {
        let _ = request_mask;
        // The sync selector is the whole reason a network-backed filesystem
        // gets one: `DONT_SYNC` says a cached answer will do, so the round trip
        // is skipped. It used to be validated at the shim and then dropped, so
        // every such stat paid a full attribute round trip anyway.
        if query_flags & vfs::getattr::AT_STATX_DONT_SYNC != 0 {
            return generic_fillattr_with_super(inode, idmap, sb);
        }
        if let Ok(d) = fuse_data(inode) {
            let mut body = Vec::with_capacity(proto::FUSE_GETATTR_IN_SIZE);
            proto::GetattrIn { getattr_flags: 0, fh: 0 }.encode(&mut body);
            if let Ok(reply) = d.conn.call(proto::FUSE_GETATTR, d.nodeid, &body) {
                if let Some(ao) = proto::AttrOut::decode(&reply) { apply_attr(inode, &ao.attr); }
            }
        }
        generic_fillattr_with_super(inode, idmap, sb)
    }
}

/// Recover the per-open handle key for a fuse `File`. # C: O(1)
fn file_key(file: &File) -> usize { file as *const File as usize }

/// Ensure this description has a daemon handle, performing `FUSE_OPEN` /
/// `FUSE_OPENDIR` if `->open` has not already done so, and return the `fh`.
///
/// `open(2)` runs it through [`FuseFileOps::on_open_file`], which is where a
/// handle normally comes from — Linux opens at `open(2)` and every later op
/// names `ff->fh`. This stays the entry point for the data-path ops so a
/// description built WITHOUT the open hook (a kernel-internal open, `O_PATH`
/// promoted later) still reaches the daemon rather than reading through a
/// handle the daemon never issued. # C: O(1), + rtt when no handle exists yet
fn ensure_open(file: &File) -> KResult<u64> {
    let key = file_key(file);
    if let Some(f) = FUSE_FILES.lock().get(&key) { return Ok(f.fh); }
    let d = fuse_data(file.inode())?;
    let is_dir = file.inode().file_type() == FileType::Directory;
    let op = if is_dir { proto::FUSE_OPENDIR } else { proto::FUSE_OPEN };
    let mut body = Vec::with_capacity(proto::FUSE_OPEN_IN_SIZE);
    proto::OpenIn { flags: file.flags().bits() & 0o3, open_flags: 0 }.encode(&mut body);
    let reply = d.conn.call(op, d.nodeid, &body)?;
    let oo = proto::OpenOut::decode(&reply).ok_or(VfsError::Eio)?;
    FUSE_FILES.lock().insert(key, FuseFile { fh: oo.fh, nodeid: d.nodeid, open_flags: oo.open_flags });
    Ok(oo.fh)
}

/// The daemon's per-open `FOPEN_*` answers for this description, if it holds a
/// handle. `None` = no handle, so there is nothing this description opened.
/// # C: O(1)
fn open_flags_of(file: &File) -> Option<u32> {
    FUSE_FILES.lock().get(&file_key(file)).map(|f| f.open_flags)
}

/// `i_fop` for a fuse inode — the data-path ops forwarded to the daemon.
pub struct FuseFileOps;
impl FileOps for FuseFileOps {
    /// Linux `file_can_poll` — this description has a `->poll`. # C: O(1)
    fn can_poll(&self, _file: &vfs::File) -> bool { true }
    /// `FUSE_READ` — read `buf.len()` bytes at `off` through this open's `fh`
    /// (lazily opened on first read). The reply body IS the raw file data
    /// (Linux `fuse_read_fill`). # C: O(bytes) + rtt
    fn read_file(&self, file: &File, off: u64, buf: &mut [u8]) -> KResult<usize> {
        let d = fuse_data(file.inode())?;
        let fh = ensure_open(file)?;
        let request_len = buf.len().min(d.conn.max_read() as usize);
        let mut body = Vec::with_capacity(proto::FUSE_READ_IN_SIZE);
        proto::ReadIn { fh, offset: off, size: request_len.min(u32::MAX as usize) as u32,
            read_flags: 0, lock_owner: 0, flags: 0 }
            .encode(&mut body);
        let reply = d.conn.call(proto::FUSE_READ, d.nodeid, &body)?;
        let n = reply.len().min(buf.len());
        buf[..n].copy_from_slice(&reply[..n]);
        Ok(n)
    }

    /// `FUSE_READDIR` — stream the directory nodeid's entries into `ctx`,
    /// resuming at the cursor `ctx.pos` (the daemon `off` cookie).
    ///
    /// The directory `fh` is the one this OPEN DESCRIPTION already holds
    /// ([`ensure_open`], released by `on_release_file` at last close), NOT a
    /// fresh OPENDIR/RELEASEDIR pair per call. `getdents` is paginated, and a
    /// FUSE daemon is entitled to keep its listing cursor against the `fh`
    /// (libfuse's own `readdir` handlers commonly do); re-opening per page
    /// discarded that state, so a multi-page listing could restart or lose
    /// entries and cost two extra round trips per page.
    /// # C: O(entries) + one rtt
    fn iterate_file(&self, file: &File, ctx: &mut DirContext) -> KResult<()> {
        let d = fuse_data(file.inode())?;
        let fh = ensure_open(file)?;
        readdir_stream(d.conn.as_ref(), d.nodeid, fh, ctx)
    }

    /// The daemon's `FUSE_READDIR` stream carries its own `.`/`..` (libfuse
    /// convention), and its cookies are daemon-defined, so the VFS must not
    /// prepend synthetic dots or shift the cookie space. # C: O(1)
    fn iterate_emits_dots(&self) -> bool { true }

    /// `f_op->open` — `FUSE_OPEN` / `FUSE_OPENDIR` for this description, at
    /// `open(2)` where Linux does it, recording the `fh` and the daemon's
    /// `FOPEN_*` answers against the description's identity.
    ///
    /// Opening here rather than at first read is what lets every later op NAME
    /// the handle: a description that is opened and closed without ever being
    /// read still has an `fh` for its FLUSH and RELEASE to carry, and a daemon
    /// that refuses the open reports its errno from `open(2)` instead of from
    /// whichever op happened to touch the file first. # C: O(1) + rtt
    fn on_open_file(&self, file: &File) -> KResult<()> {
        // A description on an inode that is not fuse-backed is not ours to
        // open; the generic default answers for it.
        if fuse_data(file.inode()).is_err() { return Ok(()); }
        ensure_open(file).map(|_| ())
    }

    /// `FUSE_FLUSH` on `close(2)` — EVERY fd close, not only the last.
    ///
    /// The request names the handle being closed (`fh`) and the lock owner
    /// whose POSIX records go with it, ciphered under the connection key so the
    /// daemon never sees the kernel identity behind it. Without both the daemon
    /// cannot tell which of several open handles is closing, nor which owner's
    /// locks to release — which is what a `fh = 0`, `lock_owner = 0` body said.
    ///
    /// `ENOSYS` is not a failure: the daemon has no flush handler, so the close
    /// succeeds and the answer latches for the connection. Every other errno IS
    /// the errno `close(2)` returns. # C: O(1) + rtt
    fn on_flush_file(&self, file: &File, owner: RecordOwner) -> KResult<()> {
        let Ok(d) = fuse_data(file.inode()) else { return Ok(()) };
        // No handle means this description never opened anything on the daemon,
        // so there is nothing to flush — and a fabricated `fh` would name a
        // handle the daemon never issued.
        let Some(open_flags) = open_flags_of(file) else { return Ok(()) };
        if flush::flush_is_skipped(open_flags, d.conn.writeback_cache()) { return Ok(()); }
        if d.conn.flush_unsupported() { return Ok(()); }
        let fh = ensure_open(file)?;
        let mut b = Vec::with_capacity(proto::FUSE_FLUSH_IN_SIZE);
        flush::encode_flush(&mut b, fh, d.conn.lock_owner_id(owner_identity(owner)));
        let r = d.conn.call(proto::FUSE_FLUSH, d.nodeid, &b).map(|_| ());
        match flush::classify_reply(r) {
            flush::FlushOutcome::Done        => Ok(()),
            flush::FlushOutcome::Unsupported => { d.conn.set_flush_unsupported(); Ok(()) }
            flush::FlushOutcome::Failed(e)   => Err(e),
        }
    }

    /// `FUSE_FSYNC` / `FUSE_FSYNCDIR` — ask the daemon to make this file's (or
    /// directory's) contents durable. `datasync` travels as
    /// `FUSE_FSYNC_FDATASYNC` so the daemon can skip the metadata write.
    ///
    /// Before this slot existed, fuse inherited the generic default's
    /// `Ok(())`: `fsync(2)` on a fuse file returned success without the daemon
    /// ever hearing about it. The one errno that is not a failure is `ENOSYS`
    /// — the daemon declining to implement the op — which reports success and
    /// latches on the connection so no later call pays the round trip.
    /// # C: O(1) + rtt
    fn fsync(&self, file: &File, datasync: bool) -> KResult<()> {
        let d = fuse_data(file.inode())?;
        let is_dir = file.inode().file_type() == FileType::Directory;
        if d.conn.fsync_unsupported(is_dir) { return Ok(()); }
        // The handle is this description's own; a fuse fsync names an open
        // file, so an unopened description has nothing to sync.
        let fh = ensure_open(file)?;
        let mut body = Vec::with_capacity(proto::FUSE_FSYNC_IN_SIZE);
        proto::FsyncIn { fh, fsync_flags: super::fsync::fsync_flags(datasync) }.encode(&mut body);
        let r = d.conn.call(super::fsync::fsync_opcode(is_dir), d.nodeid, &body).map(|_| ());
        match super::fsync::classify_reply(r) {
            super::fsync::FsyncOutcome::Done        => Ok(()),
            super::fsync::FsyncOutcome::Unsupported => {
                d.conn.set_fsync_unsupported(is_dir);
                Ok(())
            }
            super::fsync::FsyncOutcome::Failed(e)   => Err(e),
        }
    }

    /// `FUSE_RELEASE`/`FUSE_RELEASEDIR` at last close — drop the daemon's `fh`
    /// and forget the per-open handle. Runs from `File::Drop`. # C: O(1) + rtt
    fn on_release_file(&self, file: &File) {
        let Some(f) = FUSE_FILES.lock().remove(&file_key(file)) else { return };
        let Ok(d) = fuse_data(file.inode()) else { return };
        let is_dir = file.inode().file_type() == FileType::Directory;
        let op = if is_dir { proto::FUSE_RELEASEDIR } else { proto::FUSE_RELEASE };
        let mut b = Vec::with_capacity(proto::FUSE_RELEASE_IN_SIZE);
        encode_release(&mut b, f.fh, file.flags().bits() & 0o3);
        let _ = d.conn.call(op, f.nodeid, &b);
    }
}

/// Drive one `FUSE_READDIR` at `ctx.pos` and emit every parsed entry through the
/// dir context (advancing its resume cookie to each entry's `off`). Stops when
/// the context buffer fills or the daemon returns an empty stream (EOF). One RTT
/// per call (the caller re-enters `iterate` with the advanced `pos` for more).
/// # C: O(entries)
fn readdir_stream(conn: &super::conn::FuseConn, nodeid: u64, fh: u64, ctx: &mut DirContext) -> KResult<()> {
    const READDIR_BUF: u32 = 4096;
    let mut body = Vec::with_capacity(proto::FUSE_READ_IN_SIZE);
    proto::ReadIn { fh, offset: ctx.pos, size: READDIR_BUF, read_flags: 0, lock_owner: 0, flags: 0 }
        .encode(&mut body);
    let reply = conn.call(proto::FUSE_READDIR, nodeid, &body)?;
    let ents = proto::decode_dirent_stream(&reply).ok_or(VfsError::Eio)?;
    for e in ents {
        let name = fuse_dirent_name(&e.name);
        // Pass the daemon's DT_* through untouched: `DT_UNKNOWN` is a legal,
        // meaningful answer that `readdir(3)` resolves with `stat`. Round-tripping
        // it through `FileType` rewrites it to `DT_REG` — a fabricated type.
        let dt = vfs::DType::from_raw(e.d_type as u8);
        // The daemon's `off` is the resume cookie for the NEXT entry (Linux).
        if !ctx.emit_dt(&name, e.ino, dt, e.off) { break; }
    }
    Ok(())
}

fn fuse_dirent_name(name: &[u8]) -> alloc::string::String {
    vfs::path_from_bytes(name)
}

/// Encode a `struct fuse_release_in` (`fh,flags,release_flags,lock_owner`).
/// # C: O(1)
fn encode_release(out: &mut Vec<u8>, fh: u64, flags: u32) {
    proto::put_u64(out, fh);
    proto::put_u32(out, flags);
    proto::put_u32(out, 0); // release_flags
    proto::put_u64(out, 0); // lock_owner
}

#[cfg(test)]
mod tests {
    use super::fuse_dirent_name;

    #[test]
    fn fuse_dirent_name_preserves_non_utf8_bytes() {
        let raw = b"raw-\xff-entry";
        let name = fuse_dirent_name(raw);
        assert_eq!(vfs::path_into_bytes(&name), raw);
    }
}
