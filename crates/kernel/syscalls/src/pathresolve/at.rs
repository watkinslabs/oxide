#![cfg(any(target_os = "oxide-kernel", test))]

use hal::USER_VA_END;
use syscall::errno::Errno;

use super::cred::current_cred;
use super::root::resolution_root_vfs;

pub const AT_FDCWD: i32 = -100;

// Hosted tests cannot install a per-CPU runqueue, so they drive the
// hook-installable `sched::current()` instead of the real per-CPU
// `sched::live::current()`. Kernel builds are unaffected (same call). Matches
// the established `032_dup.rs` split.
#[cfg(target_os = "oxide-kernel")]
fn current_task() -> Option<&'static sched::Task> { sched::live::current() }
#[cfg(not(target_os = "oxide-kernel"))]
fn current_task() -> Option<&'static sched::Task> { sched::current() }

/// Stale-handle retry applies here too — the confined (`RESOLVE_BENEATH` /
/// `RESOLVE_IN_ROOT`) walk is a path walk like any other.
/// # C: O(components × dir-lookup) × retries
pub fn resolve_confined(dirfd: i32, raw: &str, flags: vfs::LookupFlags) -> Result<vfs::VfsPath, i64> {
    crate::estale_retry::with_estale_retry(flags.reval, |reval| {
        resolve_confined_once(dirfd, raw, vfs::LookupFlags { reval, ..flags })
    })
}

/// # C: O(components × dir-lookup)
fn resolve_confined_once(dirfd: i32, raw: &str, flags: vfs::LookupFlags) -> Result<vfs::VfsPath, i64> {
    let op = b"resolve_confined";
    // `false`: openat2 RESOLVE_BENEATH/RESOLVE_IN_ROOT (the only callers of
    // `resolve_confined`) make dirfd itself the resolution root — Linux
    // `ND_ROOT_PRESET` validates it (ENOTDIR on a non-directory) even for an
    // absolute pathname, unlike the plain `*at` family below.
    let base = dirfd_base(dirfd, b"resolve_confined", raw, false)?;
    vfs::path_lookup_owned_cred(&base, &base, raw, flags, current_cred())
        .map_err(|e| {
            if e == vfs::VfsError::Enotdir {
                trace_enotdir(op, dirfd, raw, b"walk", None, base.mnt_id(), b"");
            }
            crate::namei_common::errno_from_vfs(e)
        })
}

/// Resolve the dirfd/cwd base for a `*at` pathname. `ignore_if_absolute`:
/// Linux `path_init` never looks at `dfd` when `pathname` is absolute — it
/// jumps straight to `nd->root` (`nd_jump_root`) before `dfd` is fetched or
/// validated, so a closed/invalid dirfd (`EBADF`) or a non-directory dirfd
/// (`ENOTDIR`) must NOT surface for an absolute path. `walk_inner`'s leading
/// `/` branch (`crates/kernel/vfs/src/namei/walk.rs`) already resets the walk
/// to the resolution root and discards whatever `start` this function
/// returns, so the value handed back on this path is never consulted —
/// still fetching a real one keeps the return type simple and matches what
/// `walk()` uses anyway. Pass `false` (see `resolve_confined`) when dirfd
/// itself IS the resolution root and must stay validated regardless of the
/// pathname's leading slash.
fn dirfd_base(dirfd: i32, op: &'static [u8], raw: &str, ignore_if_absolute: bool) -> Result<vfs::VfsPath, i64> {
    let ebadf = -(Errno::Ebadf.as_i32() as i64);
    if ignore_if_absolute && raw.as_bytes().first() == Some(&b'/') {
        let root = resolution_root_vfs().ok_or(ebadf)?.0;
        return Ok(root);
    }
    let cur = current_task().ok_or(ebadf)?;
    if dirfd == AT_FDCWD {
        if let Some(p) = cur.fs_cwd_vfs() {
            if p.mnt_id() != vfs::mount::MNT_ID_NONE { return Ok(p); }
        }
        let root = resolution_root_vfs().ok_or(ebadf)?.0;
        return Ok(root);
    }
    // SAFETY: running task on this CPU; sole reader of its fd_table slot.
    // Linux's path_init takes the current task's files reference for the
    // lookup and pins only the selected file; the resolver does not need an
    // owned clone of the whole descriptor table.
    let fdt = unsafe { cur.fd_table_ref() }.ok_or(ebadf)?.as_ref();
    let f = fdt.get(dirfd).map_err(|_| ebadf)?;
    if f.inode().file_type() != vfs::FileType::Directory {
        trace_enotdir(op, dirfd, raw, b"dirfd-base", Some(f.inode().file_type()), f.mnt_id(), f.dentry().absolute_path().as_slice());
        return Err(-(Errno::Enotdir.as_i32() as i64));
    }
    Ok(vfs::VfsPath::from_file(&f))
}

/// # C: O(components × dir-lookup) + O(symlinks)
pub fn resolve_at_path(dirfd: i32, raw: &str, flags: vfs::LookupFlags) -> Result<vfs::VfsPath, i64> {
    resolve_at_path_cred(dirfd, raw, flags, current_cred())
}

/// THE shared stale-handle retry point for the `*at` family: a walk that fails
/// because a cached handle went stale is re-walked ONCE with forced
/// revalidation, and that second walk's result is final whatever it is
/// (`crate::estale_retry`). Every `*at` caller — access, stat, open, the
/// xattr family — reaches the walk through here, so the rule is applied in one
/// place rather than copied per syscall.
/// # C: O(components × dir-lookup) + O(symlinks), × retries
pub fn resolve_at_path_cred(dirfd: i32, raw: &str, flags: vfs::LookupFlags, cred: vfs::Cred) -> Result<vfs::VfsPath, i64> {
    crate::estale_retry::with_estale_retry(flags.reval, |reval| {
        resolve_at_path_cred_once(dirfd, raw, vfs::LookupFlags { reval, ..flags }, cred.clone())
    })
}

/// # C: O(components × dir-lookup) + O(symlinks)
fn resolve_at_path_cred_once(dirfd: i32, raw: &str, mut flags: vfs::LookupFlags, cred: vfs::Cred) -> Result<vfs::VfsPath, i64> {
    let absolute = raw.starts_with('/');
    let mounted = if dirfd == AT_FDCWD && !absolute {
        current_task().and_then(sched::Task::mounted_root_and_cwd)
    } else { None };
    let (root, base, beneath) = match mounted {
        Some((root, cwd)) => (root, cwd, true),
        None => {
            let (root, beneath) = resolution_root_vfs().ok_or(-(Errno::Enoent.as_i32() as i64))?;
            let base = if absolute { root.clone() }
                else { dirfd_base(dirfd, b"resolve_at_path", raw, true)? };
            (root, base, beneath)
        }
    };
    flags.beneath = flags.beneath || beneath;
    vfs::path_lookup_owned_cred(&base, &root, raw, flags, cred)
        .map_err(|e| {
            if e == vfs::VfsError::Enotdir {
                trace_enotdir(b"resolve_at_path", dirfd, raw, b"walk", None, base.mnt_id(), b"");
            }
            crate::namei_common::errno_from_vfs(e)
        })
}

/// Walk one entry name read from the open directory `dir`, as a stat of that
/// entry does: `follow` resolves a final symlink, otherwise the link itself.
/// The walk is rooted like a dirfd-relative `*at` lookup. # C: O(dir-lookup) + O(symlinks)
pub fn resolve_entry(dir: &vfs::VfsPath, name: &str, follow: bool) -> Result<vfs::VfsPath, i64> {
    let (root, beneath) = resolution_root_vfs().ok_or(-(Errno::Enoent.as_i32() as i64))?;
    let flags = vfs::LookupFlags { follow, no_follow_final: !follow, beneath, ..Default::default() };
    vfs::path_lookup_owned_cred(dir, &root, name, flags, current_cred()).map_err(crate::namei_common::errno_from_vfs)
}

/// Resolve the parent directory of a `*at` pathname while preserving the
/// dirfd/cwd mount identity AND any openat2 `RESOLVE_*` confinement carried in
/// `flags`.
///
/// `beneath_exdev`/`in_root` make the DIRFD the resolution root, so the walk
/// must be seeded by [`resolve_confined`] — routing them through
/// [`resolve_at_path`] would re-base an absolute pathname on the process root
/// and resolve the parent OUTSIDE the scope (Linux `path_init`'s
/// `LOOKUP_IS_SCOPED` branch runs for the `LOOKUP_PARENT` walk too; there is no
/// create-path exception in Linux's `path_openat`).
/// # C: O(components × dir-lookup) + O(symlinks)
pub fn resolve_parent_at_flags(dirfd: i32, raw: &str, flags: vfs::LookupFlags) -> Result<vfs::VfsPath, i64> {
    // LOOKUP_FOLLOW on a parent walk means exactly what it means in the
    // reference: a symlink as the FINAL component is resolved, so the caller
    // acts on what the link points at rather than on the link's own name. It is
    // the single bit that separates the create family (clear — an existing final
    // component is the caller's to reject) from `open(O_CREAT)` (set — the
    // create lands on the link's target).
    //
    // The follow itself is the WALKER's, not this shim's: `open_last_lookups`
    // resolves the trailing component and `step_into(WALK_TRAILING)` continues
    // the same walk on the link's target. Re-entering the walk here from a
    // rewritten pathname would be a second resolver — one that re-walks the
    // whole path per hop, keeps its own symlink budget, and looks the leaf up
    // through the inode instead of the dcache.
    if flags.confines_to_dirfd() { resolve_confined(dirfd, raw, flags) }
    else { resolve_at_path(dirfd, raw, flags) }
}

/// Unscoped parent resolve — the `mknodat`/`linkat`/`symlinkat` family, which
/// has no `open_how`. # C: O(components × dir-lookup) + O(symlinks)
pub fn resolve_parent_at(dirfd: i32, raw: &str) -> Result<vfs::VfsPath, i64> {
    resolve_parent_at_flags(dirfd, raw, vfs::LookupFlags { parent: true, ..Default::default() })
}

/// Probe whether a user pathname is the empty string without consuming normal
/// non-empty paths. NULL/unreadable pointers are `EFAULT`. # C: O(1)
pub(crate) fn at_path_empty(ptr: u64) -> Result<bool, i64> {
    if ptr == 0 || ptr >= USER_VA_END {
        return Err(-(Errno::Efault.as_i32() as i64));
    }
    devfs::read_user_cstr(ptr, 1)
        .map(|b| b.is_empty())
        .ok_or(-(Errno::Efault.as_i32() as i64))
}

/// Resolve `dirfd` itself as a path — Linux `CLASS(fd, f)(dfd)` + `f->f_path`.
/// `AT_FDCWD` is not an open descriptor here, so it is `EBADF` like any other
/// unopened number (`fd_empty`). # C: O(1)
pub(crate) fn resolve_fd_at(dirfd: i32) -> Result<vfs::VfsPath, i64> {
    let f = open_file_at(dirfd)?;
    Ok(vfs::VfsPath::from_file(&f))
}

/// Pin the open file description while holding the fd-table lookup lock. # C: O(1)
fn open_file_at(dirfd: i32) -> Result<vfs::FileRef, i64> {
    let ebadf = -(Errno::Ebadf.as_i32() as i64);
    let cur = current_task().ok_or(ebadf)?;
    // SAFETY: running task on this CPU; sole reader of its fd_table slot.
    // Borrow current->files like Linux fdget(); `get` returns the file pin
    // needed after this table lookup, so cloning the table is unnecessary.
    let fdt = unsafe { cur.fd_table_ref() }.ok_or(ebadf)?.as_ref();
    fdt.get(dirfd).map_err(|_| ebadf)
}

/// # C: O(components × dir-lookup)
fn resolve_empty_at(dirfd: i32) -> Result<vfs::VfsPath, i64> {
    let ebadf = -(Errno::Ebadf.as_i32() as i64);
    if dirfd == AT_FDCWD {
        let cur = current_task().ok_or(ebadf)?;
        if let Some(p) = cur.fs_cwd_vfs() {
            if p.mnt_id() != vfs::mount::MNT_ID_NONE { return Ok(p); }
        }
        return Ok(resolution_root_vfs().ok_or(ebadf)?.0);
    }
    resolve_fd_at(dirfd)
}

/// # C: O(components × dir-lookup)
pub fn resolve_at_lookup(dirfd: i32, path_ptr: u64, flags: vfs::LookupFlags) -> Result<vfs::VfsPath, i64> {
    resolve_at_lookup_cred(dirfd, path_ptr, flags, current_cred())
}

/// # C: O(components × dir-lookup)
pub fn resolve_at_lookup_cred(dirfd: i32, path_ptr: u64, flags: vfs::LookupFlags, cred: vfs::Cred) -> Result<vfs::VfsPath, i64> {
    let raw = crate::namei_common::read_user_path_allow_empty(path_ptr)?;
    if raw.is_empty() {
        if !flags.empty { return Err(-(Errno::Enoent.as_i32() as i64)); }
        return resolve_empty_at(dirfd);
    }
    resolve_at_path_cred(dirfd, &raw, flags, cred)
}

/// Linux stat-family `getname_maybe_null`: NULL is allowed only when
/// AT_EMPTY_PATH is set. Non-stat callers must keep using `resolve_at_lookup`
/// so their NULL path remains EFAULT.
/// # C: O(components × dir-lookup)
pub fn resolve_at_lookup_maybe_null(dirfd: i32, path_ptr: u64, flags: vfs::LookupFlags) -> Result<vfs::VfsPath, i64> {
    stat_at_target(dirfd, path_ptr, flags, vfs::VfsPath::from_file, |path| path)
}

/// Consume the pinned target and its dentry without taking extra references on the fd path.
pub fn with_stat_target_at<T>(dirfd: i32, path_ptr: u64, flags: vfs::LookupFlags,
                             consume: impl Fn(&vfs::Dentry, &vfs::InodeRef, Option<&vfs::mount::MountPin>) -> T) -> Result<T, i64> {
    stat_at_target(dirfd, path_ptr, flags, |file| consume(file.dentry(), file.inode(), file.mount_pin()),
        |path| consume(path.dentry(), path.inode(), path.mount_pin()))
}

/// Fetch the filename once. An empty pathname on an fd uses the pinned file,
/// without taking search credentials or acquiring a dentry for inode-only callers.
/// # C: O(path depth)
fn stat_at_target<T>(dirfd: i32, path_ptr: u64, flags: vfs::LookupFlags,
                     from_file: impl FnOnce(&vfs::File) -> T, from_path: impl FnOnce(vfs::VfsPath) -> T) -> Result<T, i64> {
    if path_ptr == 0 {
        if !flags.empty { return Err(-(Errno::Efault.as_i32() as i64)); }
    } else {
        let mut buf = [0; 64];
        let name = crate::namei_common::read_user_path_buffered(path_ptr, &mut buf)?;
        if !name.is_empty() { return resolve_at_path(dirfd, &name, flags).map(from_path); }
        if !flags.empty { return Err(-(Errno::Enoent.as_i32() as i64)); }
    }
    if dirfd == AT_FDCWD { return resolve_empty_at(dirfd).map(from_path); }
    let file = open_file_at(dirfd)?;
    Ok(from_file(&file))
}

/// Linux `getname_maybe_null` reduced to its decision:
/// with `AT_EMPTY_PATH`, a NULL pointer OR an empty string yields a NULL
/// `struct filename`, which is how the `*at` syscall is told to operate on
/// `dfd` itself. Without the flag neither shortcut applies — the ordinary walk
/// then raises `EFAULT` for NULL and `ENOENT` for `""`. # C: O(1)
fn at_filename_is_null(path_ptr: u64, at_flags: u32) -> Result<bool, i64> {
    if at_flags & syscall::at::AT_EMPTY_PATH == 0 { return Ok(false); }
    if path_ptr == 0 { return Ok(true); }
    at_path_empty(path_ptr)
}

/// `LookupFlags` for a `*at` metadata syscall: `LOOKUP_FOLLOW` unless
/// `AT_SYMLINK_NOFOLLOW`. `empty` stays false — an empty pathname that should
/// operate on `dfd` has already been split off by [`at_filename_is_null`], so
/// reaching the walk with `""` is the no-AT_EMPTY_PATH case Linux answers
/// `ENOENT`. # C: O(1)
fn at_lookup_flags(at_flags: u32) -> vfs::LookupFlags {
    let follow = at_flags & syscall::at::AT_SYMLINK_NOFOLLOW == 0;
    vfs::LookupFlags { no_follow_final: !follow, follow, ..Default::default() }
}

/// Linux `path_setxattrat` / `path_getxattrat` / `file_getattr` / `file_setattr`
/// target resolution: a NULL `struct filename` with `dfd >= 0` uses the open
/// file, and with `dfd < 0` falls through to `filename_lookup(dfd, NULL, …)`,
/// which `__set_nameidata` turns into an empty pathname relative to `dfd` —
/// i.e. the cwd for `AT_FDCWD` and `EBADF` for any other negative number.
/// [`resolve_empty_at`] is exactly that pair. # C: O(components × dir-lookup)
pub fn resolve_at_or_dirfd(dirfd: i32, path_ptr: u64, at_flags: u32) -> Result<vfs::VfsPath, i64> {
    if at_filename_is_null(path_ptr, at_flags)? { return resolve_empty_at(dirfd); }
    resolve_at_lookup(dirfd, path_ptr, at_lookup_flags(at_flags))
}

/// Linux `path_listxattrat` / `path_removexattrat` target resolution. These two
/// omit the `dfd >= 0` guard their `set`/`get` siblings carry, so a NULL
/// `struct filename` ALWAYS goes to the
/// descriptor table — `AT_FDCWD` included, which `fd_empty` rejects with
/// `EBADF` rather than resolving to the cwd. # C: O(components × dir-lookup)
pub fn resolve_at_or_fd(dirfd: i32, path_ptr: u64, at_flags: u32) -> Result<vfs::VfsPath, i64> {
    if at_filename_is_null(path_ptr, at_flags)? { return resolve_fd_at(dirfd); }
    resolve_at_lookup(dirfd, path_ptr, at_lookup_flags(at_flags))
}

#[cfg(feature = "debug-boot")]
fn trace_enotdir(op: &'static [u8], dirfd: i32, raw: &str, why: &'static [u8], ft: Option<vfs::FileType>, mnt_id: u64, fd_path: &[u8]) {
    klog::write_raw(b"[ENOTDIR] op=");
    klog::write_raw(op);
    klog::write_raw(b" why=");
    klog::write_raw(why);
    klog::write_raw(b" tid=");
    klog::write_dec_u64(sched::live::current().map(|c| c.tid as u64).unwrap_or(0));
    klog::write_raw(b" dirfd=");
    if dirfd < 0 { klog::write_raw(b"-"); klog::write_dec_u64((-(dirfd as i64)) as u64); }
    else { klog::write_dec_u64(dirfd as u64); }
    klog::write_raw(b" mnt=");
    klog::write_dec_u64(mnt_id);
    klog::write_raw(b" ft=");
    match ft {
        Some(vfs::FileType::Directory) => klog::write_raw(b"dir"),
        Some(vfs::FileType::Regular)   => klog::write_raw(b"reg"),
        Some(vfs::FileType::Symlink)   => klog::write_raw(b"lnk"),
        Some(vfs::FileType::CharDev)   => klog::write_raw(b"chr"),
        Some(vfs::FileType::BlockDev)  => klog::write_raw(b"blk"),
        Some(vfs::FileType::Fifo)      => klog::write_raw(b"fifo"),
        Some(vfs::FileType::Socket)    => klog::write_raw(b"sock"),
        None                           => klog::write_raw(b"none"),
    }
    klog::write_raw(b" raw=");
    klog::write_raw(raw.as_bytes());
    klog::write_raw(b" fdpath=");
    klog::write_raw(fd_path);
    klog::write_raw(b"\n");
}

#[cfg(not(feature = "debug-boot"))]
fn trace_enotdir(_op: &'static [u8], _dirfd: i32, _raw: &str, _why: &'static [u8], _ft: Option<vfs::FileType>, _mnt_id: u64, _fd_path: &[u8]) {}
