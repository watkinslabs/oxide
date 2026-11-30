// 165 mount — one syscall, one file (docs/53 §0).
//
// `sys_mount(source, target, fstype, flags, data)`, shaped as Linux's
// `do_mount` → `path_mount`: resolve `target`, gate on
// `may_mount()`, derive the per-mount MNT_* option mask from `flags`, then
// dispatch on the operation selector — MS_REMOUNT / MS_BIND / MS_{SHARED,
// PRIVATE,SLAVE,UNBINDABLE} / MS_MOVE / else a new mount by fstype. Mounts are
// per mount-namespace; the fstype registry lives in `fsmount_common::registry`.

#![cfg(target_os = "oxide-kernel")]

use alloc::string::String;

use syscall::SyscallArgs;
use syscall::errno::Errno;

use crate::mount_common::{read_optional_user_path, read_user_cstr_owned, read_user_path_required};
use crate::fsmount_common::mount_fstype_at;

// mount(2) request bits are owned by `vfs::mount` (`mount/flags.rs`) — the same
// definition `ms_to_mnt`/`ms_to_mnt_remount` map from. Re-declaring them here
// was a second source of truth for the same UAPI contract.
use vfs::mount::{MS_BIND, MS_MOVE, MS_PROPAGATION, MS_REC, MS_REMOUNT, MS_REMOUNTABLE};

/// Longest mount-option string `mount(2)` accepts, matching the single page
/// Linux copies the option block into. # C: O(1)
const MOUNT_DATA_MAX: usize = 4096;

/// `sys_mount(source, target, fstype, flags, data)` — slot 165.
/// # C: O(N_path)
pub fn sys_mount(args: &SyscallArgs) -> i64 {
    // TEMP (D24, debug-mnt): mount-creating syscall ENTRY trace — pair with the
    // vfs [MNTCREATE] mount-create lines to reconstruct how 10/11 are built.
    #[cfg(feature = "debug-mount")]
    {
        if let (Ok(src), Ok(tgt)) = (
            crate::mount_common::read_optional_user_path(args.a0).map(|s| match s { Some(v) => v, None => String::from("(null)") }),
            crate::mount_common::read_user_path_required(args.a1),
        ) {
            klog::write_raw(b"[MNTCREATE] syscall=mount flags=0x");
            klog::write_hex_u64(args.a3);
            klog::write_raw(b" recursive=");
            klog::write_raw(if args.a3 & MS_REC != 0 { b"true" } else { b"false" });
            klog::write_raw(b" source="); klog::write_raw(src.as_bytes());
            klog::write_raw(b" target="); klog::write_raw(tgt.as_bytes());
            klog::write_raw(b"\n");
        }
    }
    let rv = sys_mount_impl(args);
    // [X5 xdg] Ground-truth probe: is a tmpfs mounted at /run/user/<uid>?
    // logind/pam_systemd create the per-user runtime dir here; if it is never
    // mounted, systemd --user aborts with "$XDG_RUNTIME_DIR is not set".
    // Gated behind debug-syscall; logs the target + fstype + rv for ANY mount
    // whose target lands under /run/user (success and failure).
    #[cfg(feature = "debug-syscall")]
    {
        let tgt = crate::mount_common::read_user_cstr_owned(args.a1, 256).unwrap_or_default();
        if tgt.contains("/run/user") {
            let src = crate::mount_common::read_user_cstr_owned(args.a0, 128).unwrap_or_default();
            let fst = crate::mount_common::read_user_cstr_owned(args.a2, 32).unwrap_or_default();
            klog::write_raw(b"[X5 xdg] mount target=");
            klog::write_raw(tgt.as_bytes());
            klog::write_raw(b" src=");
            klog::write_raw(src.as_bytes());
            klog::write_raw(b" fstype=");
            klog::write_raw(fst.as_bytes());
            klog::write_raw(b" flags=0x");
            klog::write_hex_u64(args.a3);
            if rv < 0 {
                klog::write_raw(b" rv=-");
                klog::write_dec_u64((-rv) as u64);
            } else {
                klog::write_raw(b" rv=");
                klog::write_dec_u64(rv as u64);
            }
            klog::write_raw(b"\n");
        }
    }
    // Failure-only trace: logging every successful mount floods the UART and
    // shifts boot timing into the intermittent wedge before logind runs. Only
    // failures matter for 226/NAMESPACE diagnosis.
    #[cfg(feature = "debug-mount")]
    {
        let Ok(tgt0) = crate::mount_common::read_user_path_required(args.a1) else { return rv; };
        // Log failures AND any mount that touches /proc or /sys (success too) —
        // the 226 is a shadowing /proc mount in the sandbox hiding the static
        // /proc/sys/kernel/domainname leaf. Need to see what gets mounted there.
        if rv < 0 || tgt0.contains("/proc") || tgt0.contains("/sys") {
        let tgt = tgt0;
        let Ok(src) = crate::mount_common::read_optional_user_path(args.a0).map(|s| match s { Some(v) => v, None => String::from("(null)") }) else { return rv; };
        let Ok(fst) = crate::mount_common::read_user_cstr_owned(args.a2, 32) else { return rv; };
        // src/fstype/flags inline so a failing /proc/self/fd/N mount shows what
        // it actually is (bind vs fstype vs the unknown-fstype EOPNOTSUPP path).
        let mut tag = alloc::string::String::from(tgt.as_str());
        tag.push_str(" src="); tag.push_str(&src);
        tag.push_str(" fst="); tag.push_str(&fst);
        tag.push_str(" fl=");
        crate::mount_common::mnt_log_hex("mount", &tag, args.a3, rv);
        // 1.1 mount-EPERM: log the caller's cred/cap state so an EPERM at the
        // CAP_SYS_ADMIN gate reveals whether the caller is root-without-the-cap
        // (cap-tracking bug) or an already-dropped uid (expected).
        if let Some(c) = sched::live::current() {
            use core::sync::atomic::Ordering::Acquire;
            klog::write_raw(b"[mnt-cap] euid=");
            klog::write_dec_u64(c.security.creds.euid.load(Acquire) as u64);
            klog::write_raw(b" ruid=");
            klog::write_dec_u64(c.security.creds.ruid.load(Acquire) as u64);
            klog::write_raw(b" sysadmin=");
            klog::write_dec_u64(if c.has_cap(sched::cap::SYS_ADMIN) { 1 } else { 0 });
            klog::write_raw(b" vpid=");
            klog::write_dec_u64(c.visible_pid() as u64);
            klog::write_raw(b"\n");
        }
        }
    }
    rv
}

fn sys_mount_impl(args: &SyscallArgs) -> i64 {
    let source_p = args.a0;
    let target_p = args.a1;
    let fstype_p = args.a2;
    // Linux `path_mount`'s preamble: discard the pre-2.4 magic prefix, then
    // reject the kernel-internal MS_NOUSER. Both ran before this shim's first
    // branch in Linux and neither ran here at all, so a legacy libmount call
    // arrived carrying 0xC0ED0000 worth of flags nobody requested.
    let flags = match crate::mount_flags_policy::normalize(args.a3) {
        Ok(f) => f, Err(rv) => return rv,
    };
    let data_p   = args.a4;
    let cur = match sched::live::current() {
        Some(c) => c, None => return -(Errno::Esrch.as_i32() as i64),
    };
    // Linux `do_mount` resolves `dir_name` (`user_path_at`) BEFORE calling
    // `path_mount`, whose first gate is `may_mount()` — so a bad target reports
    // ENOENT/ENOTDIR, not EPERM. And `may_mount` is `ns_capable(mnt_ns->user_ns,
    // CAP_SYS_ADMIN)`: the flat `has_cap(SYS_ADMIN)` this used said "yes" to a
    // caller holding SYS_ADMIN only inside an unrelated user namespace.
    let target_raw = match read_user_path_required(target_p) { Ok(s) => s, Err(rv) => return rv };
    let (target_mt, target) = match crate::pathresolve::resolve_mount_target_raw(&target_raw) {
        Ok(t) => t,
        Err(e) => return crate::namei_common::errno_from_vfs(e),
    };
    if let Some(inode) = target_mt.mountpoint.inode() {
        if fs::selinux::perm::mount_on(&inode).is_err() {
            return -(Errno::Eacces.as_i32() as i64);
        }
    }
    if let Some(rv) = crate::mount_perm::may_mount_or_eperm() { return rv; }
    let namespace = match cur.mount_namespace_snapshot() {
        Some(namespace) => namespace,
        None => return -(Errno::Esrch.as_i32() as i64),
    };
    let ns = namespace.id();

    // MS_REMOUNT changes options on an EXISTING mount — it carries no
    // source, so it MUST be handled before MS_BIND (systemd remounts the
    // machine-id bind read-only with MS_RDONLY|MS_REMOUNT|MS_BIND; the
    // bind branch would read a NULL source and EFAULT).
    if flags & MS_REMOUNT != 0 {
        // Identify the mount by the `mnt_id` the walk CROSSED INTO (Linux
        // `path->mnt`), not a re-derived dentry: the walk follows the mount at
        // the final component and lands on the mounted-fs ROOT, which is not a
        // mountpoint (and a pseudo-fs `s_root` is shared) — re-derivation
        // EINVAL'd and broke systemd's RO bind-remount of the sandbox /proc/sys.
        let vp = match crate::pathresolve::resolve_path_raw(&target_raw, false) {
            Ok(p) => p, Err(_) => return -(Errno::Einval.as_i32() as i64),
        };
        // Linux `do_remount`/`do_reconfigure_mnt` both gate on `path_mounted`:
        // a remount names a MOUNT, not a directory inside one. Without this,
        // `mount -o remount,ro /var/log` silently remounted whatever mount
        // happens to contain `/var/log` — a much wider change than asked for.
        let at_mount_root = vfs::mount::root_dentry_for_mount_id(vp.mnt_id())
            .map(|r| alloc::sync::Arc::ptr_eq(vp.dentry(), &r)).unwrap_or(false);
        if !at_mount_root { return -(Errno::Einval.as_i32() as i64); }
        if let Some(mount) = vfs::mount::mount_by_id(vp.mnt_id()) {
            if fs::selinux::perm::superblock_permission(&mount.sb(), "remount").is_err() {
                return -(Errno::Eacces.as_i32() as i64);
            }
        }
        let r = if flags & MS_BIND != 0 {
            // A bind remount changes only the per-mount MNT_* bits; the option
            // string names the SUPERBLOCK's configuration and has no meaning
            // for one mount of it.
            vfs::mount::remount_flags_by_id(vp.mnt_id(), flags & MS_REMOUNTABLE)
        } else {
            let data = if data_p != 0 {
                match read_user_cstr_owned(data_p, MOUNT_DATA_MAX) {
                    Ok(d) => d, Err(rv) => return rv,
                }
            } else {
                String::new()
            };
            vfs::mount::remount_super_flags_by_id(vp.mnt_id(), flags & MS_REMOUNTABLE, &data)
        };
        return match r {
            Ok(()) => 0,
            Err(e) => crate::namei_common::errno_from_vfs(e),
        };
    }

    // MS_BIND: redirect `target` into the `source` subtree. fstype is
    // ignored (may be NULL). Source is required.
    if flags & MS_BIND != 0 {
        let source_raw = match read_user_path_required(source_p) { Ok(s) => s, Err(rv) => return rv };
        let source_vp = match crate::pathresolve::resolve_path_raw(&source_raw, false) {
            Ok(p) => p, Err(_) => return -(Errno::Enoent.as_i32() as i64),
        };
        // Bind-as-clone (docs/16§6): source is a normal resolved `struct path`
        // (crossing the final mount), target is a mount-target `struct path`
        // (not crossing the final mountpoint) with the walked parent mount id.
        let source_d = source_vp.dentry().clone();
        let source_mnt = source_vp.mnt_id();
        let source_ok = vfs::mount::mount_by_id(source_mnt).map(|m| vfs::mount::check_mnt(&m)).unwrap_or(false);
        #[cfg(feature = "debug-mount")]
        if target_raw.starts_with("/proc/self/fd/") || source_raw == "/" {
            klog::write_raw(b"[MNTBIND] ns=");
            klog::write_dec_u64(ns);
            klog::write_raw(b" source=");
            klog::write_raw(source_raw.as_bytes());
            klog::write_raw(b" source_mnt=");
            klog::write_dec_u64(source_mnt);
            klog::write_raw(b" source_ok=");
            klog::write_dec_u64(if source_ok { 1 } else { 0 });
            klog::write_raw(b" target=");
            klog::write_raw(target_raw.as_bytes());
            klog::write_raw(b" target_parent=");
            klog::write_dec_u64(target_mt.parent.mnt_id());
            klog::write_raw(b"\n");
        }
        if !source_ok {
            return -(Errno::Einval.as_i32() as i64);
        }
        // Linux `__do_loopback`: `if (IS_MNT_UNBINDABLE(old)) return -EINVAL`.
        // An UNBINDABLE mount is precisely one that refuses to be bind-copied;
        // accepting the bind published a subtree its owner marked un-copyable.
        if vfs::mount::mount_by_id(source_mnt).map(|m| vfs::mount::is_unbindable(&m)).unwrap_or(false) {
            return -(Errno::Einval.as_i32() as i64);
        }
        // Linux `__do_loopback`: `if (!recurse && __has_locked_children(old,
        // old_path->dentry)) return -EINVAL`. A NON-recursive bind of a subtree
        // that has a locked child would publish the directory that child covers,
        // which is exactly the reveal `MNT_LOCKED` exists to prevent.
        if flags & MS_REC == 0 {
            let locked_kids = vfs::mount::mount_by_id(source_mnt)
                .map(|m| vfs::mount::has_locked_children(&m, &source_d)).unwrap_or(false);
            if locked_kids { return -(Errno::Einval.as_i32() as i64); }
        }
        let target_d = target_mt.mountpoint.clone();
        let target_parent_mnt = target_mt.parent.mnt_id();
        let target_ok = vfs::mount::mount_by_id(target_parent_mnt).map(|m| vfs::mount::check_mnt(&m)).unwrap_or(false);
        #[cfg(feature = "debug-mount")]
        if target_raw.starts_with("/proc/self/fd/") || source_raw == "/" {
            klog::write_raw(b"[MNTBIND2] ns=");
            klog::write_dec_u64(ns);
            klog::write_raw(b" target_parent=");
            klog::write_dec_u64(target_parent_mnt);
            klog::write_raw(b" target_ok=");
            klog::write_dec_u64(if target_ok { 1 } else { 0 });
            klog::write_raw(b" target_render=");
            klog::write_raw(target.as_bytes());
            klog::write_raw(b"\n");
        }
        if !target_ok {
            return -(Errno::Einval.as_i32() as i64);
        }
        // Linux `do_add_mount` keys the target on `(parent vfsmount, dentry)`.
        // The resolver already supplied that pair, so never re-derive placement
        // from the dentry's global parent chain.
        let bind_res = {
            let r = vfs::mount::register_bind_clone_under(target_parent_mnt, target_d.clone(), source_mnt, source_d.clone());
            let _ = vfs::mount::propagate_mount(&target_d);
            r
        };
        if let Err(e) = bind_res {
            return crate::namei_common::errno_from_vfs(e);
        }
        // Linux `do_loopback` creates the bind via `clone_mnt(old, dentry, 0)`
        // (flag 0, NOT CL_MAKE_SHARED): a bind is NEVER a peer of its source.
        // Shared-ness propagates ONLY from the destination, handled above by
        // `attach_recursive_mnt`/`propagate_mount`. Do NOT join the source's
        // peer group — that made the service rootfs SHARED and EINVAL'd
        // pivot_root (systemd `make-rslave /` + open_tree bind must stay private).
        // MS_REC: also clone every mount nested under `source` to the
        // matching path under `target` (recursive bind, docs/16§6).
        if flags & MS_REC != 0 {
            let _ = vfs::mount::bind_submounts_rec_at(Some(source_mnt), &source_d, &target_d, Some(target_parent_mnt));
        }
        let _ = ns;
        return 0;
    }

    // Propagation (MS_SHARED/PRIVATE/SLAVE/UNBINDABLE) retunes an
    // EXISTING mount in place — systemd's early setup issues
    // `mount(NULL,"/",NULL,MS_REC|MS_SHARED)`. Record the type on the
    // target mount (surfaced in /proc/mountinfo); peer-propagation
    // *event* delivery rides a follow-up. MS_REC recursive retune is
    // also a follow-up. Changing propagation of a non-mount → EINVAL.
    if flags & MS_PROPAGATION != 0 {
        // Linux `do_change_type`: identify the mount the walk CROSSED INTO
        // (`path->mnt`), then run the admission ladder. `path_mounted(path)` —
        // the resolved dentry IS that mount's root — is the first rung, and a
        // failure there is EINVAL: retuning propagation of something that is
        // not a mount root must not report success. This shim previously
        // swallowed every refusal (`let _ = set_propagation(...)`) and returned
        // 0, so a typo'd or not-yet-mounted target looked like a retune that
        // took effect.
        let vp = match crate::pathresolve::resolve_path_raw(&target_raw, false) {
            Ok(p) => p, Err(e) => return crate::namei_common::errno_from_vfs(e),
        };
        let at_mount_root = vfs::mount::root_dentry_for_mount_id(vp.mnt_id())
            .map(|r| alloc::sync::Arc::ptr_eq(vp.dentry(), &r)).unwrap_or(false);
        let m = vfs::mount::mount_by_id(vp.mnt_id());
        let facts = vfs::mount::ChangeTypeFacts {
            at_mount_root,
            // `may_change_propagation`'s `is_mounted()` rung: the mount must
            // still belong to a live namespace — and `check_mnt` additionally
            // scopes it to the CALLER's, which is the namespace `may_mount`
            // already granted authority over.
            in_namespace: m.as_ref().map(|m| vfs::mount::check_mnt(m)).unwrap_or(false),
            // `ns_capable(ns->user_ns, CAP_SYS_ADMIN)` over that same namespace.
            ns_capable: crate::mount_perm::may_mount_or_eperm().is_none(),
        };
        let req = match vfs::mount::change_type_check(flags, &facts) {
            Ok(r) => r, Err(e) => return crate::namei_common::errno_from_vfs(e),
        };
        // MS_REC rides in `req.recurse` (systemd `make-rslave /` before
        // pivot_root: without the recursion the bind-cloned service rootfs
        // stays SHARED and pivot_root EINVALs).
        return match vfs::mount::change_type_by_id(vp.mnt_id(), req) {
            Ok(()) => 0,
            Err(e) => crate::namei_common::errno_from_vfs(e),
        };
    }
    // MS_MOVE: relocate the mount currently at `source` to `target`.
    // The mount tree is implicit (parent = longest-prefix mount_point),
    // so the move is a mount_point rewrite preserving mnt_id +
    // propagation; the new parent_id falls out of the recompute. Source
    // is the existing mount point (required, absolute).
    if flags & MS_MOVE != 0 {
        let source_raw = match read_user_path_required(source_p) { Ok(s) => s, Err(rv) => return rv };
        // Identify the SOURCE mount by the `mnt_id` the walk crossed into (Linux
        // `path->mnt`), not a re-derived dentry: the source resolves THROUGH the
        // moved mount onto its (shared) root, which can't map back to a mount.
        let src_vp = match crate::pathresolve::resolve_path_raw(&source_raw, false) {
            Ok(p) => p,
            Err(_) => return -(Errno::Einval.as_i32() as i64),
        };
        // Thread the walked destination parent mount id: `to` may sit in a bind
        // mount whose shared dentries make `parent_by_dentry` ambiguous, but the
        // final component must remain the mountpoint dentry rather than crossing
        // into an existing mount there (systemd PrivateDevices MS_MOVE to /dev).
        let mr = vfs::mount::move_mount_by_id_to_rendered(src_vp.mnt_id(), Some(target_mt.parent.mnt_id()), &target_mt.mountpoint, target.clone());
        return match mr {
            Ok(())                    => 0,
            Err(vfs::VfsError::Ebusy) => -(Errno::Ebusy.as_i32() as i64),
            Err(_)                    => -(Errno::Einval.as_i32() as i64),
        };
    }

    // New mount by fstype.
    let source = match read_optional_user_path(source_p) {
        Ok(s) => s, Err(rv) => return rv,
    };
    let fstype = match read_user_cstr_owned(fstype_p, 32)  { Ok(s) => s, Err(rv) => return rv };
    #[cfg(feature = "debug-boot")]
    if target.contains("credentials") {
        let ns = sched::live::current().and_then(sched::Task::mount_namespace_id).unwrap_or(0);
        klog::write_raw(b"[cred mount] fstype="); klog::write_raw(fstype.as_bytes());
        klog::write_raw(b" ns="); klog::write_dec_u64(ns);
        klog::write_raw(b" path="); klog::write_raw(target.as_bytes());
        klog::write_raw(b"\n");
    }
    let data = if data_p != 0 {
        match read_user_cstr_owned(data_p, MOUNT_DATA_MAX) {
            Ok(s) => s, Err(rv) => return rv,
        }
    } else {
        String::new()
    };
    // Linux `path_mount` → `do_new_mount(path, type, sb_flags, mnt_flags, ...)`:
    // the per-mount option mask derived from `flags` is stamped on the new mount
    // by `do_add_mount`. `flags` was dropped here, so every `mount -o
    // ro,nosuid,nodev,noexec` produced a rw/suid/dev/exec mount.
    mount_fstype_at(source.as_deref(), &fstype, &target, &target_mt.mountpoint,
        Some(target_mt.parent.mnt_id()), &data, flags)
}
