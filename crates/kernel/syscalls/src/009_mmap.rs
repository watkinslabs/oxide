// 009 mmap — one syscall, one file (docs/53 §0). Moved verbatim from lib.rs.
#![cfg(target_os = "oxide-kernel")]

use syscall::SyscallArgs;
use syscall::errno::Errno;

struct DrmDumbBacking {
    pin: drm::dumb::DumbMmapPin,
}

impl vmm::FileBacking for DrmDumbBacking {
    fn read_at(&self, _off: u64, _dst: &mut [u8]) -> Result<usize, vmm::FileBackingError> {
        Err(vmm::FileBackingError::Io)
    }

    fn size_hint(&self) -> u64 { self.pin.size }

    fn ino(&self) -> u64 {
        0xD000_0000u64 | ((self.pin.card_id as u64) << 32) | self.pin.handle as u64
    }

    fn shared_frame(&self, off: u64) -> Result<Option<vmm::SharedFrame>, vmm::FileBackingError> {
        if (off & 0xfff) != 0 || off >= self.pin.size {
            return Ok(None);
        }
        Ok(Some(vmm::SharedFrame { pa: self.pin.pa + off, map_ref_held: false }))
    }
}

impl Drop for DrmDumbBacking {
    fn drop(&mut self) {
        drm::dumb::unpin_mmap(self.pin);
    }
}

/// `vm_file` of a host-visible blob mapping: the open DRM file plus one
/// reference on the blob object (Linux `drm_gem_vm_open`/`vm_close`).
struct DrmVramVmaOwner {
    _file: Option<vmm::VmaFileRef>,
    _obj: alloc::sync::Arc<dyn drm::VirtgpuVram>,
}

/// The errno a failed huge-page file build reports. `ENODEV` for a granule
/// this kernel has no pool for, `ENOMEM` for a pool that cannot promise the
/// pages, `ENOSPC` for an inode it could not build — the three the reference's
/// `hugetlb_file_setup` distinguishes.
/// # C: O(1)
fn huge_setup_errno(e: ::fs::hugetlbfs::HugetlbSetupError) -> Errno {
    use ::fs::hugetlbfs::HugetlbSetupError as E;
    match e { E::NoSuchSize => Errno::Enodev, E::NoMemory => Errno::Enomem, E::NoSpace => Errno::Enospc }
}

/// # C: O(log N_vmas)
pub fn kernel_mmap(args: &SyscallArgs) -> i64 {
    #[cfg(feature = "debug-syscost")]
    let setup_phase = crate::syscost_phase::Phase::start(crate::syscost_phase::PH_MMAP_SETUP);
    let fd     = args.a4 as i32;
    let mut offset = args.a5;
    let flags  = args.a3;
    use pmm::mmap_flags::{
        validate_file_access, MAP_ANON, MAP_SHARED, MAP_SHARED_VALIDATE, MAP_TYPE,
        PROT_EXEC, PROT_READ, PROT_WRITE,
    };
    let map_type = flags & MAP_TYPE;
    let shared = map_type == MAP_SHARED || map_type == MAP_SHARED_VALIDATE;
    // Linux `do_mmap`: "does the application expect PROT_READ to imply
    // PROT_EXEC?" — personality(READ_IMPLIES_EXEC) upgrades any readable
    // mapping to executable, except when the backing file lives on a noexec
    // mount (decided in the file branch below, where the mount is known).
    let mut prot = args.a2;
    let rier = (prot & PROT_READ) != 0
        && sched::live::current().map(|c| sched::personality::read_implies_exec(c)).unwrap_or(false);
    let mut may_prot = vmm::VmaProt::READ | vmm::VmaProt::WRITE | vmm::VmaProt::EXEC;
    // Properties the mapped FILE imposes on the VMA, independent of the flags
    // the caller passed.
    let mut file_vma_flags = vmm::VmaFlags::empty();
    // File-backed mmap: resolve fd, wrap as FileBacking, pass to glue_mmap.
    // A device exposing a contiguous physical range (e.g. /dev/fbN, the
    // framebuffer) is mapped straight to that PA (Linux remap_pfn_range) via
    // `phys_range` instead of a page-cache FileBacking. Anonymous → None/None.
    let mut backing: Option<alloc::sync::Arc<dyn vmm::FileBacking>> = None;
    let mut phys_range: Option<(u64, vmm::PhysCacheMode)> = None;
    // Linux `vm_file`: every fd-backed mapping retains the original open
    // description independently of how its pages are supplied.
    let mut vm_file: Option<vmm::VmaFileRef> = None;
    let mut seal_write_reservation: Option<vmm::WritableMapReservation> = None;
    // MAP_SHARED|MAP_ANON: Linux `shmem_zero_setup` — back the mapping with a
    // fresh ANONYMOUS tmpfs (shmem) inode so its frames are owned by one
    // object that parent + child alias across fork(2). The File-backed SHARED
    // fault/fork/teardown paths (mm-vmm) then share the frames (no COW split,
    // no W-strip), so writes are mutually visible — fixing the lost-write
    // corruption that COW-splitting MAP_SHARED|ANON caused. Offset is 0 (anon
    // inode starts empty, grows sparse + zero-filled on demand). MAP_PRIVATE|
    // MAP_ANON is unchanged: pure zero-fill COW (backing stays None).
    // Length the mapping really covers. A huge mapping is served by whole
    // leaves, so its length rounds up to whole huge pages before anything
    // places it (`ksys_mmap_pgoff`).
    let mut len = args.a1;
    // Flags as the placement layer sees them. `MAP_HUGETLB|MAP_ANON` clears
    // `MAP_ANON` below: the reference turns that request into a mapping of a
    // real file on the kernel-private hugetlbfs mount, and a mapping with a
    // backing file is a file mapping — calling it anonymous as well is the
    // contradiction the admission check exists to catch.
    let mut eff_flags = args.a3;
    if (flags & MAP_ANON) != 0 {
        // MAP_HUGETLB|MAP_ANON is not an anonymous mapping at all in the
        // reference: it builds a file on the kernel-private hugetlbfs mount
        // and maps that, so the pages come from the hugetlb pool and carry the
        // same accounting every other hugetlbfs page does.
        match crate::mmap_huge::anon_request(flags) {
            Err(e) => return -(e.as_i32() as i64),
            Ok(crate::mmap_huge::HugeRequest::Huge(size)) => {
                len = match crate::mmap_huge::huge_len(len, size) {
                    Ok(l) => l, Err(e) => return -(e.as_i32() as i64),
                };
                let log = size.shift();
                let inode = match ::fs::hugetlbfs::hugetlb_file_setup(
                    len, log, 0o777, 0, 0, true,
                ) {
                    Ok(i)  => i,
                    Err(e) => return -(huge_setup_errno(e).as_i32() as i64),
                };
                backing = Some(crate::mmap_file::anonymous_backing(
                    inode, crate::mmap_file::ANON_HUGEPAGE_NAME));
                offset = 0;
                eff_flags &= !MAP_ANON;
            }
            Ok(crate::mmap_huge::HugeRequest::None) => {
                if (flags & MAP_TYPE) == MAP_SHARED {
                    backing = Some(crate::mmap_file::anonymous_backing(
                        ::fs::tmpfs::tmpfs_anon_file(), crate::mmap_file::SHARED_ANON_NAME));
                    offset = 0;
                }
            }
        }
        if rier { prot |= PROT_EXEC; }
    } else {
        let cur = match sched::live::current() {
            Some(c) => c, None => return -(Errno::Ebadf.as_i32() as i64),
        };
        // SAFETY: running task on this CPU; preempt-off; sole reader of fd_table slot.
        // Borrow current->files as Linux does; this task cannot replace its
        // table while the syscall is executing.
        let fdt = match unsafe { cur.fd_table_ref() } {
            Some(t) => t.as_ref(), None => return -(Errno::Ebadf.as_i32() as i64),
        };
        let file = match fdt.get(fd as i32) {
            Ok(f) => f, Err(_) => return -(Errno::Ebadf.as_i32() as i64),
        };
        vm_file = Some(file.clone().into_vma_file());
        if let Err(e) = ::fs::inotify::check_mmap_perm(&file.inode(), offset, args.a1) {
            return -(e.as_i32() as i64);
        }
        let path_noexec = file.vfsmount()
            .map(|m| m.is_noexec() || m.sb().is_noexec())
            .unwrap_or(false);
        if rier && !path_noexec { prot |= PROT_EXEC; }
        if let Err(e) = validate_file_access(
            flags,
            prot,
            file.f_mode().contains(vfs::Fmode::READ),
            file.f_mode().contains(vfs::Fmode::WRITE),
            path_noexec,
            file.inode().is_swapfile(),
        ) {
            return e;
        }
        if shared && !file.f_mode().contains(vfs::Fmode::WRITE) {
            may_prot.remove(vmm::VmaProt::WRITE);
        }
        if path_noexec {
            may_prot.remove(vmm::VmaProt::EXEC);
        }
        let inode = file.inode();
        if let Err(e) = ::fs::selinux::perm::mmap_file(&inode,
            shared && prot & PROT_WRITE != 0, prot & PROT_EXEC != 0) {
            return crate::namei_common::errno_from_vfs(e);
        }
        if let Some(seals) = inode.fcntl_seals() {
            let keep_may_write = match crate::fcntl_seal::plan_write_sealed_mmap(
                seals.load(core::sync::atomic::Ordering::Acquire),
                shared,
                prot & PROT_WRITE != 0,
                may_prot.contains(vmm::VmaProt::WRITE),
            ) {
                Ok(keep) => keep,
                Err(error) => return -(error.as_i32() as i64),
            };
            if !keep_may_write {
                may_prot.remove(vmm::VmaProt::WRITE);
            } else if shared {
                seal_write_reservation = match inode.file_rmap().reserve_writable() {
                    Ok(reservation) => Some(reservation),
                    Err(_) => return -(Errno::Eperm.as_i32() as i64),
                };
            }
        }
        // Secret memory: its pages are absent from the kernel's linear map,
        // so they can be neither swapped nor dumped and there is no private
        // copy to make. The mapping must be shared, and it carries the locked
        // and never-dumped properties whether the caller asked or not — which
        // is also what charges it against the memlock limit below.
        if ::fs::secretmem::is_secretmem(inode) {
            match crate::secretmem::secretmem_mmap_prepare(shared) {
                Ok(f) => file_vma_flags |= f,
                Err(e) => return -(e.as_i32() as i64),
            }
        }
        // Character devices own mmap through the driver selected at open,
        // rather than through the current registry entry or a fault-time
        // probe. A backing that accepts the request receives the final VMA
        // range from VMM before it becomes visible to faults.
        if let Some(result) = vfs::opened_chrdev_mmap_backing(&file, offset) {
            let backing = match result {
                Ok(Some(backing)) => backing,
                Ok(None) => return -(Errno::Enodev.as_i32() as i64),
                Err(error) => return crate::namei_common::errno_from_vfs(error),
            };
            return match pmm::user_as::glue_mmap_with_file(args.a0, args.a1, prot, args.a3,
                                                fd as i64, offset, vm_file.clone(), Some(backing), None, None, None, may_prot, file_vma_flags) {
                Ok(va) => va as i64,
                Err(error) => error,
            };
        }
        // ALSA PCM: a card that needs every application-pointer move refuses
        // the control-page mapping here, as Linux does, so alsa-lib falls
        // back to SYNC_PTR.
        if let Some(Err(e)) = sound::mmap_admission(inode, offset) {
            return -(e.as_i32() as i64);
        }
        // virtio-gpu host3d blob: the cookie names a window in the device's
        // host-visible region (Linux `io_remap_pfn_range` with the caching
        // the host answered). The VMA's owner keeps the blob object — and so
        // its window — alive until the last fragment of the mapping retires.
        if let Some(result) = drm::node::vram_mmap_backing(inode, offset) {
            let window = match result { Ok(window) => window, Err(e) => return -(e.as_i32() as i64) };
            if (flags & MAP_SHARED) == 0 || args.a1 > window.size {
                return -(Errno::Einval.as_i32() as i64);
            }
            #[cfg(feature = "debug-present-lat")]
            {
                let comm = sched::live::current().map(|t| t.comm_bytes()).unwrap_or([0; 16]);
                let kind = match window.cache { drm::VramCache::Cached => 0, drm::VramCache::Uncached => 1, drm::VramCache::WriteCombine => 2 };
                let mut line = [0u8; klog::latwin::LINE_BYTES];
                let n = klog::latwin::format(&mut line, b"VRAM", klog::monotonic_ns().unwrap_or(0), &comm, kind, window.size);
                klog::write_raw(&line[..n]);
            }
            let cache = match window.cache {
                drm::VramCache::Cached => vmm::PhysCacheMode::WriteBack,
                drm::VramCache::Uncached => vmm::PhysCacheMode::Device,
                drm::VramCache::WriteCombine => vmm::PhysCacheMode::WriteCombine,
            };
            let owner = vmm::VmaFileRef::shared(alloc::sync::Arc::new(DrmVramVmaOwner {
                _file: vm_file.clone(), _obj: window.obj,
            }));
            return match pmm::user_as::glue_mmap_with_file(args.a0, args.a1, prot, args.a3, fd as i64, 0,
                Some(owner), None, Some((window.pa, cache)), None, None, may_prot, vmm::VmaFlags::empty()) {
                Ok(va) => va as i64,
                Err(rv) => rv,
            };
        }
        // DRM dumb buffers: the `offset` is a MODE_MAP_DUMB cookie that
        // selects the buffer. Pin the dumb handle for the VMA lifetime and map
        // it through the file-backed shared-frame path so PTE refs keep pages
        // alive until munmap/AS teardown.
        if let Some(pin) = drm::node::pin_mmap_backing(inode, offset) {
            if (flags & MAP_SHARED) == 0 || args.a1 > pin.size {
                drm::dumb::unpin_mmap(pin);
                return -(Errno::Einval.as_i32() as i64);
            }
            let drm_backing: alloc::sync::Arc<dyn vmm::FileBacking> =
                alloc::sync::Arc::new(DrmDumbBacking { pin });
            return match pmm::user_as::glue_mmap_with_file(args.a0, args.a1, prot, args.a3, fd as i64, 0, vm_file.clone(), Some(drm_backing), None, None, None, may_prot, vmm::VmaFlags::empty()) {
                Ok(va)  => va as i64,
                Err(rv) => rv,
            };
        }
        // io_uring fd: map the ring page (SQ/CQ/SQE all live in it) so userspace
        // shares the rings with the kernel. The ring is a REFCOUNTED kernel RAM
        // frame (alloc_object_frame), NOT device MMIO — so map it as a `kframe`
        // (VmaBacking::KernelFrame), which inc_ref's the frame for the lifetime
        // of the mapping. Mapping it as a phys range (remap_pfn_range) instead
        // left the frame's refcount/mapcount untouched, so closing the fd
        // (IoUring::Drop) freed the ring page while userspace still mapped it —
        // a free-while-mapped UAF whose stray ring writes corrupted the kalloc
        // heap (the root cause the corruption hunt traced, state.md).
        if let Some(backing) = crate::io_uring::mmap_backing(inode, offset) {
            if args.a1 > backing.len() { return -(Errno::Einval.as_i32() as i64); }
            let pages = match backing { crate::io_uring::MmapBacking::Pages { pages, .. } => pages };
            return match pmm::user_as::glue_mmap_with_file(args.a0, args.a1, prot, args.a3, fd as i64, 0, vm_file.clone(), None, None, None, Some(pages), may_prot, vmm::VmaFlags::empty()) {
                Ok(va)  => va as i64,
                Err(rv) => rv,
            };
        }
        // perf fd: the ring pages are REFCOUNTED kernel RAM, so they publish
        // through the file-backed shared-frame arm (one PTE reference per
        // page, released on unmap) — never a phys range, which counts none.
        if let Some(result) = crate::perf_mmap::backing(&file, offset, args.a1, prot, flags) {
            let perf_backing = match result { Ok(value) => value, Err(error) => return error };
            return match pmm::user_as::glue_mmap_with_file(args.a0, args.a1, prot, args.a3,
                                                fd as i64, offset, vm_file.clone(), Some(perf_backing), None, None, None, may_prot, vmm::VmaFlags::empty()) {
                Ok(va) => va as i64,
                Err(error) => error,
            };
        }
        if let Some(result) = crate::packet_mmap::backing(&file, offset, args.a1, flags) {
            let packet_backing = match result { Ok(value) => value, Err(error) => return error };
            return match pmm::user_as::glue_mmap_with_file(args.a0, args.a1, prot, args.a3,
                                                fd as i64, 0, vm_file.clone(), Some(packet_backing), None, None, None, may_prot, vmm::VmaFlags::empty()) {
                Ok(va) => va as i64,
                Err(error) => error,
            };
        }
        // Socket fd: a TCP socket maps a `TCP_ZEROCOPY_RECEIVE` window, whose
        // pages are REFCOUNTED RAM frames published through the file-backed
        // direct-frame arm (the fault installs one PTE reference per page, and
        // munmap/teardown release it). Never a phys range: that arm counts no
        // reference, so the owner releasing a page while userspace still maps
        // it would be a free-while-mapped UAF. Every other socket has no
        // mapping operation at all.
        if let Some(result) = crate::tcp_zerocopy::mmap_backing(&file, prot, args.a1) {
            let zc_backing = match result { Ok(value) => value, Err(error) => return error };
            return match pmm::user_as::glue_mmap_with_file(args.a0, args.a1, prot, args.a3,
                                                fd as i64, 0, vm_file.clone(), Some(zc_backing), None, None, None, may_prot, vmm::VmaFlags::empty()) {
                Ok(va) => va as i64,
                Err(error) => error,
            };
        }
        match sysfs::pci_resource_mmap_backing(inode) {
            Some(Ok((pa, len))) => {
                if offset.saturating_add(args.a1) > len { return -(Errno::Einval.as_i32() as i64); }
                phys_range = Some((pa, vmm::PhysCacheMode::Device));
            }
            Some(Err(error)) => return crate::namei_common::errno_from_vfs(error),
            None => match fbdev::devfs::mmap_backing(inode) {
            Some((pa, len, cache)) => {
                // The mapped window must fit within the device's backing.
                if offset.saturating_add(args.a1) > len {
                    return -(Errno::Einval.as_i32() as i64);
                }
                phys_range = Some((pa, cache));
            }
            None => {
                #[cfg(feature = "debug-atexit")]
                {
                    let ino = inode.ino();
                    if ino & 0xffff_ffff_0000_0000 == 0x6e54_0000_0000_0000 {
                        klog::write_raw(b"[DYNMMAP] tid=");
                        klog::write_dec_u64(sched::live::current().map(|c| c.tid as u64).unwrap_or(0));
                        klog::write_raw(b" ino=");
                        klog::write_hex_u64(ino);
                        klog::write_raw(b" hint=");
                        klog::write_hex_u64(args.a0);
                        klog::write_raw(b" len=");
                        klog::write_hex_u64(args.a1);
                        klog::write_raw(b" prot=");
                        klog::write_hex_u64(args.a2);
                        klog::write_raw(b" flags=");
                        klog::write_hex_u64(args.a3);
                        klog::write_raw(b" off=");
                        klog::write_hex_u64(offset);
                        klog::write_raw(b"\n");
                    }
                }
                // Linux `generic_file_mmap`/`generic_file_readonly_mmap` run
                // `file_accessed(file)` when the mapping is established, NOT on
                // each fault — this is also the only atime a mapped `execve`
                // image ever gets (the exec path never touches atime itself).
                vfs::file_accessed(&file);
                // The FILE decides whether this mapping is made of huge pages:
                // mapping a hugetlbfs file gives them whether or not the caller
                // said MAP_HUGETLB, and asking for MAP_HUGETLB on a file that
                // is not one is a contradiction.
                let huge = match crate::mmap_huge::file_request(flags, inode.huge_page_size()) {
                    Ok(h)  => h,
                    Err(e) => return -(e.as_i32() as i64),
                };
                len = match huge.len(len) { Ok(l) => l, Err(e) => return -(e.as_i32() as i64) };
                if huge.size().is_some() {
                    // `hugetlbfs_file_mmap`: the pages are committed HERE, so a
                    // mapping larger than the mount or the pool can hold fails
                    // at the call rather than at a fault nothing can handle.
                    if let Err(e) = ::fs::hugetlbfs::reserve_mapping(&inode, offset, len) {
                        return crate::namei_common::errno_from_vfs(e);
                    }
                }
                // The mapping remembers the name it was established under, so
                // a core dump can tell a debugger which object to reopen for
                // the pages it did not carry.
                let map_path = file.dentry().dentry_path(None);
                backing = match crate::mmap_file::InodeFileBacking::new(file, map_path.into_bytes()) {
                    Ok(b) => Some(b),
                    Err(e) => return crate::namei_common::errno_from_vfs(e),
                };
            },
        },
        }
    }
    // `perf_event_mmap(vma)` runs on the vma the reference has just installed,
    // so the record's name and identity are captured here, before the backing
    // is moved into the mapping.
    if (flags & MAP_ANON) != 0 && (prot & PROT_EXEC) != 0 && (prot & PROT_WRITE) != 0 {
        if selinux_runtime::check::process_permission("execmem").is_err() {
            return -(Errno::Eacces.as_i32() as i64);
        }
    }
    #[cfg(feature = "debug-syscost")]
    drop(setup_phase);
    #[cfg(feature = "debug-syscost")]
    let transaction_phase = crate::syscost_phase::Phase::start(
        crate::syscost_phase::PH_MMAP_TRANSACTION,
    );
    let result = pmm::user_as::glue_mmap_with_file(
        args.a0, len, prot, eff_flags, fd as i64, offset, vm_file, backing, phys_range,
        None, None, may_prot, file_vma_flags,
    );
    #[cfg(feature = "debug-syscost")]
    drop(transaction_phase);
    drop(seal_write_reservation);
    match result {
        Ok(va)  => {
            #[cfg(feature = "debug-atexit")]
            if fd >= 0 {
                klog::write_raw(b"[DYNMMAP] tid=");
                klog::write_dec_u64(sched::live::current().map(|c| c.tid as u64).unwrap_or(0));
                klog::write_raw(b" -> ");
                klog::write_hex_u64(va);
                klog::write_raw(b"\n");
            }
            va as i64
        },
        Err(rv) => rv,
    }
}
