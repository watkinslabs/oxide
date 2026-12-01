//! Linux `swapon(2)` ABI shim; canonical state lives in `pmm::swap`.
#![cfg(target_os = "oxide-kernel")]

use syscall::{errno::Errno, SyscallArgs};

use crate::swap_abi::swapon_precheck;

/// `swapon(special, swap_flags)` — slot 167. Resolves a real block node or
/// swapfile and activates its canonical PMM swap area.
///
/// Argument order follows Linux's `SYSCALL_DEFINE2(swapon)`: the `swap_flags` validity
/// mask is applied BEFORE `capable(CAP_SYS_ADMIN)`, so an unprivileged caller
/// passing a bad flag gets EINVAL. Reversing the two turns every malformed
/// call from an unprivileged process into EPERM and hides the caller's bug.
/// # C: O(path + device pages + header I/O)
pub fn sys_swapon(args: &SyscallArgs) -> i64 {
    #[cfg(any(feature = "debug-boot", feature = "debug-swap"))]
    {
        klog::write_raw(b"[SWAPON] request flags=");
        klog::write_hex_u64(args.a1);
        klog::write_raw(b"\n");
    }
    let current = match sched::live::current() {
        Some(current) => current,
        None => return errno(Errno::Esrch),
    };
    let flags = match swapon_precheck(args.a1, current.has_cap(sched::cap::SYS_ADMIN)) {
        Ok(flags) => flags,
        Err(error) => return errno(error),
    };
    let path = match crate::namei_common::read_user_path(args.a0) {
        Ok(path) => path,
        Err(result) => return result,
    };
    let node = match crate::pathresolve::resolve_path_raw(&path, true) {
        Ok(node) => node,
        Err(error) => return crate::namei_common::errno_from_vfs(error),
    };
    let access = vfs::MAY_READ | vfs::MAY_WRITE;
    if matches!(node.inode().file_type(), vfs::FileType::BlockDev | vfs::FileType::CharDev)
        && !node.mount_pin().is_some_and(|pin| vfs::may_open_dev_mount(pin.mount()))
    {
        return errno(Errno::Eacces);
    }
    if let Err(error) = vfs::inode_permission(
        node.inode(),
        access,
        &crate::pathresolve::current_cred(),
    ) {
        return crate::namei_common::errno_from_vfs(error);
    }
    let discard = pmm::swap::SwapDiscard::from_swapon(
        flags.discard,
        flags.discard_once,
        flags.discard_pages,
    );
    let result = match node.inode().file_type() {
        vfs::FileType::BlockDev => {
            let disk = match block::registry::by_dev(node.inode().rdev()) {
                Some(disk) => disk,
                None => return errno(Errno::Enodev),
            };
            #[cfg(any(feature = "debug-boot", feature = "debug-swap"))]
            { klog::write_raw(b"[SWAPON] activate "); klog::write_raw(disk.name.as_bytes()); klog::write_raw(b"\n"); }
            pmm::swap::activate_registered_with_options(&disk.name, flags.priority, discard)
        }
        vfs::FileType::Regular => {
            let backing = match node.inode().swapfile_backing() {
                Ok(Some(backing)) => match backing.downcast::<pmm::swap::SwapFileBacking>() {
                    Ok(backing) => backing,
                    Err(_) => return errno(Errno::Eopnotsupp),
                },
                Ok(None) => return errno(Errno::Eopnotsupp),
                Err(error) => return crate::namei_common::errno_from_vfs(error),
            };
            #[cfg(any(feature = "debug-boot", feature = "debug-swap"))]
            { klog::write_raw(b"[SWAPON] activate "); klog::write_raw(backing.name.as_bytes()); klog::write_raw(b"\n"); }
            match backing.resume_device.clone() {
                Some(resume_device) => {
                    let geometry = pmm::swap::SwapFileGeometry {
                        device_name: resume_device,
                        pages: backing.resume_pages.clone(),
                        device: backing.raw_device.clone(),
                    };
                    pmm::swap::activate_file_with_options(backing.name.clone(), path,
                        backing.device.clone(), flags.priority, discard, geometry)
                }
                None => pmm::swap::activate_file_without_resume(backing.name.clone(), path,
                    backing.device.clone(), flags.priority, discard),
            }
        }
        // `claim_swapfile` accepts S_ISBLK and S_ISREG only.
        _ => return errno(Errno::Einval),
    };
    #[cfg(any(feature = "debug-boot", feature = "debug-swap"))]
    {
        klog::write_raw(b"[SWAPON] activate returned\n");
    }
    match result {
        Ok(_) => 0,
        Err(error) => swap_errno(error),
    }
}

/// # C: O(1)
fn errno(error: Errno) -> i64 { -(error.as_i32() as i64) }

/// Canonical PMM-swap errors translated at the Linux ABI boundary.
/// # C: O(1)
fn swap_errno(error: pmm::swap::SwapError) -> i64 {
    let code = match error {
        pmm::swap::SwapError::Busy => Errno::Ebusy,
        pmm::swap::SwapError::Inval => Errno::Einval,
        pmm::swap::SwapError::Io => Errno::Eio,
        pmm::swap::SwapError::NoMem => Errno::Enomem,
        pmm::swap::SwapError::NoSpace => Errno::Enospc,
        pmm::swap::SwapError::NoSuchArea => Errno::Enodev,
    };
    errno(code)
}
