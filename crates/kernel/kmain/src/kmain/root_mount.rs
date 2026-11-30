// Which filesystem the root device is mounted as, and mounting it.
//
// Linux's `mount_block_root` walks a candidate list and mounts the root as the
// first type that accepts the device; `rootfstype=` narrows and orders that
// list. The ORDER is decided in `cmdline::root_fstype`, which is ungated and
// hosted-tested. This module owns only the attempt: open the device as each
// candidate in turn and hand back the filesystem that opened, so the boot
// mount graph can graft it at `/` through the same `register_typed` every
// other mount uses.
//
use alloc::string::String;
use alloc::sync::Arc;

use crate::kmain::entry::step;

/// Report every block device the root could have been, then say the boot line
/// named none of them.
///
/// A bare "not found" leaves the reader unable to tell an unscanned partition
/// table from a misspelled label from a disk that never registered, and the
/// information to tell them apart is in the registry at exactly this moment.
/// Linux prints the same listing before it gives up on `root=`.
/// # C: O(disks + partitions)
#[cfg(target_os = "oxide-kernel")]
pub fn log_available_roots(spec: &[u8]) {
    use block::registry::rootreport as rr;
    // One LINE at a time, each rendered whole before it is emitted. Whole-line
    // emission is what keeps a report readable when more than one CPU is
    // writing; a buffer for the whole listing would be kilobytes of a 16 KiB
    // kernel stack, on a path that is already deep enough to be gated.
    let mut line = [0u8; rr::PART_LINE_MAX];
    let mut n = 0;
    for part in [&b"[ROOT] cannot resolve root="[..], spec, b"; available block devices:\n"] {
        let take = core::cmp::min(part.len(), line.len().saturating_sub(n));
        line[n..n + take].copy_from_slice(&part[..take]);
        n += take;
    }
    klog::write_raw(&line[..n]);
    for disk in block::registry::snapshot() {
        let n = rr::write_disk_line(&mut line, disk.name.as_bytes(),
            block::registry::size_512_sectors(disk.dev.capacity_blocks(), disk.dev.block_size()),
            disk.serial.as_deref().map(str::as_bytes));
        klog::write_raw(&line[..n]);
        for part in disk.partitions() {
            let n = rr::write_partition_line(&mut line, part.name.as_bytes(),
                part.start_lba, part.sectors,
                part.label.as_deref().map(str::as_bytes),
                part.uuid.as_deref().map(str::as_bytes));
            klog::write_raw(&line[..n]);
        }
    }
}

/// The mounted root: the filesystem to graft at `/` and the registered type
/// name to graft it under.
pub struct MountedRoot {
    pub sb: vfs::ActiveSuper,
    pub source: Option<Arc<str>>,
    pub fstype: &'static str,
}

/// The filesystem holding a volatile root's upper and work directories, kept
/// for the life of the kernel. The overlay's layer stack holds inodes of this
/// filesystem, not the filesystem itself, and the root is never unmounted.
#[cfg(target_os = "oxide-kernel")]
struct BootLayers { _lower: vfs::ActiveSuper, _upper: Arc<fs::tmpfs::TmpfsFs> }

#[cfg(target_os = "oxide-kernel")]
static ROOT_LAYERS: sync::Spinlock<Option<BootLayers>, sync::TaskList> =
    sync::Spinlock::new(None);

/// Root filesystem types this kernel can mount a block root as.
const EXT4: &[u8] = b"ext4";
const SQUASHFS: &[u8] = b"squashfs";

/// Mode of a volatile root's upper and work directories. They are the overlay's
/// private roots, not paths anything else walks, so they carry the directory
/// mode a filesystem root carries.
#[cfg(target_os = "oxide-kernel")]
const UPPER_MODE: u32 = 0o755;

/// Mount `dev` as the first candidate type that accepts it.
///
/// Candidates come from `rootfstype=` when the boot line carries one and from
/// `cmdline::root_fstype::DEFAULT_CANDIDATES` otherwise. A candidate this
/// kernel does not know is skipped rather than fatal, so a boot line naming a
/// type alongside one we have still boots.
///
/// # SAFETY: caller is the boot path post-allocator-up, before any other CPU
/// can observe the root.
/// # C: O(candidates x mount cost)
#[cfg(target_os = "oxide-kernel")]
pub unsafe fn mount_root_device(spec: &[u8], dev: Arc<dyn block::BlockDevice>, dev_t: u32) -> Option<MountedRoot> {
    let line = crate::boot_cmdline::get();
    let buf;
    let candidates: &[&[u8]] = match cmdline::root_fstype::root_fstypes_in(line) {
        Some((list, n)) => { buf = list; &buf[..n] }
        None => cmdline::root_fstype::DEFAULT_CANDIDATES,
    };
    for ty in candidates {
        // SAFETY: forwarded boot-entry contract — each attempt runs before the
        // root is published, so a candidate that fails leaves nothing visible.
        let Some(root) = (unsafe { try_mount_as(ty, spec, &dev, dev_t) }) else { continue };
        return Some(match cmdline::root_fstype::root_overlay_in(line) {
            Some(cmdline::root_fstype::RootOverlay::Tmpfs) =>
                step("rootovl::volatile", || volatile_over(&root)).unwrap_or(root),
            None => root,
        });
    }
    None
}

/// Compose an in-memory writable layer over the mounted root.
///
/// An immutable root carries no writable `/etc` or `/var`, which an init
/// system needs before it starts anything, so a live image pairs the image
/// with a tmpfs and mounts the overlay of the two. Linux does this in the
/// initramfs; there is none here, so the boot path does it.
///
/// A composition that fails leaves the root as it was rather than failing the
/// boot: an image mounted read-only reaches a shell, and an unbootable kernel
/// does not.
/// # C: O(1)
#[cfg(target_os = "oxide-kernel")]
fn volatile_over(root: &MountedRoot) -> Option<MountedRoot> {
    let lower = vfs::InodeHold::acquire(&root.sb.s_root_inode()?);
    let upper_fs = fs::tmpfs::TmpfsFs::new(String::from("rootovl"));
    let base = upper_fs.root_inode();
    let ctx = vfs::inode_ops::CreateCtx::root();
    let upper = base.i_op().mkdir(&base, "upper", UPPER_MODE, &ctx).ok()?;
    let work = base.i_op().mkdir(&base, "work", UPPER_MODE, &ctx).ok()?;
    let ovl = overlayfs::volatile_over(lower, upper, work).ok()?;
    let overlay = realize_root(overlayfs::FS_NAME, ovl, "/")?;
    // Overlay inodes retain their lower inodes, whose i_sb is weak. Pin the
    // lower mount to keep its device and journal live while the overlay is root.
    *ROOT_LAYERS.lock() = Some(BootLayers { _lower: vfs::ActiveSuper::acquire(root.sb.sb())?, _upper: upper_fs });
    Some(overlay)
}

/// One candidate attempt. `None` when this kernel has no such root filesystem
/// or the device does not carry one.
/// # SAFETY: see [`mount_root_device`].
/// # C: O(mount cost)
#[cfg(target_os = "oxide-kernel")]
unsafe fn try_mount_as(ty: &[u8], spec: &[u8], dev: &Arc<dyn block::BlockDevice>, dev_t: u32) -> Option<MountedRoot> {
    match ty {
        EXT4 => {
            let ty = vfs::fs::get_fs_type("ext4")?;
            let source = core::str::from_utf8(spec).ok()?;
            let flags = if dev.is_read_only() { vfs::superblock::SB_RDONLY } else { 0 };
            let sb = vfs::ActiveSuper::from_legacy_mount(||
                ext4::rootfs::Ext4Mount::get_tree_bdev(ty, dev.clone(), dev_t.into(), source.into(), "", flags)).ok()?;
            ext4::rootfs::publish_boot_root(&sb).ok()?;
            Some(MountedRoot { sb, source: Some(source.into()), fstype: "ext4" })
        }
        SQUASHFS => {
            let source = core::str::from_utf8(spec).unwrap_or("root");
            match step("squashfs::SquashFs::open", || squashfs::SquashFs::open(dev.clone(), source)) {
                Ok(fs) => realize_root("squashfs", fs, source),
                Err(_) => None,
            }
        }
        _ => None,
    }
}


#[cfg(target_os = "oxide-kernel")]
fn realize_root(fstype: &'static str, fs: Arc<dyn vfs::fs::FileSystem>, source: &str) -> Option<MountedRoot> {
    let ty = vfs::fs::get_fs_type(fstype)?;
    let sb = vfs::fs::active_superblock_from_filesystem(ty, fs, None, source.into(), 0).ok()?;
    Some(MountedRoot { sb, source: None, fstype })
}
