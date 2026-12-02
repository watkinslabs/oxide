//! DOS drive enumeration over a real VFS tree staged like the Windows image:
//! `/windows/c` is a directory, `/windows/z` links to `/`. Drives come from
//! the drive-root directory and resolve through the real path walk with the
//! Windows lookup policy, so the drive bitmap, the `\??` drive links and the
//! `Z:\` listing all answer from the one VFS registry.

use std::sync::Arc;
use vfs::fs::FileSystem;

#[path = "../../vfs/tests/common/mod.rs"]
mod mounts;
#[allow(dead_code)]
#[path = "../src/nt_dos_drive.rs"]
mod nt_dos_drive;

/// Root dentry of the staged tree; both the walk start and its `/`.
static ROOT: std::sync::OnceLock<Arc<vfs::Dentry>> = std::sync::OnceLock::new();

const DRIVE_C: u32 = 1 << 2;
const DRIVE_Z: u32 = 1 << 25;

fn init_page_pool() {
    use boot_info::{BootFramebuffer, BootInfo, BootMemKind, BootMemRegion};
    const BYTES: usize = 16 * 1024 * 1024;
    let layout = std::alloc::Layout::from_size_align(BYTES, 4096).unwrap();
    // SAFETY: this dedicated test process retains its aligned direct-map arena until exit.
    let base = unsafe { std::alloc::alloc_zeroed(layout) };
    assert!(!base.is_null());
    let region = BootMemRegion { base_pa: 0, len: BYTES as u64, kind: BootMemKind::Usable };
    let info = BootInfo { memmap_count: 1, memmap_ptr: &region, seed: [0; 32],
        boot_ns: 0, rsdp_pa: 0, hhdm_offset: base as u64, framebuffer: BootFramebuffer::EMPTY,
        dtb_pa: 0, dtb_len: 0, dtb_crc32: 0, bsp_lapic_id: 0, _pad: 0 };
    // SAFETY: one initializer, the descriptor is live for the call and the pool outlives the mapping.
    unsafe { pmm::setup::init_from_boot_info(&info).unwrap(); }
}

fn windows_flags() -> vfs::LookupFlags { vfs::LookupFlags { case_insensitive: true, ..Default::default() } }

fn walk(path: &str) -> vfs::KResult<vfs::VfsPath> {
    let root = ROOT.get().expect("fixture staged").clone();
    vfs::path_lookup_path(root.clone(), root, path, windows_flags())
}

/// The gated `\??` query's drive scan, driven over the fixture tree.
fn drive_mask() -> u32 {
    let Ok(root) = walk(nt_dos_drive::DRIVE_ROOT) else { return 0; };
    let names = nt_dos_drive::drive_root_names(root.inode());
    nt_dos_drive::drive_mask(names, |path| walk(path)
        .is_ok_and(|drive| drive.inode().file_type() == vfs::FileType::Directory))
}

fn names(dir: &vfs::Inode) -> Vec<String> {
    struct All(Vec<String>);
    impl vfs::DirEmit for All {
        fn emit(&mut self, name: &str, _: u64, _: vfs::FileType, _: u64) -> bool { self.0.push(name.into()); true }
    }
    let mut actor = All(Vec::new());
    let mut ctx = vfs::DirContext::new(0, &mut actor);
    dir.readdir(&mut ctx).unwrap();
    actor.0.sort();
    actor.0
}

/// One tmpfs tree, its root the walk root: the image's drive layout plus the entries a
/// drive scan must ignore (a non-letter name, a dangling letter link, a
/// letter that names a file).
fn stage(z_target: &[u8]) {
    init_page_pool();
    vfs::mount::set_current_ns_provider(mounts::current_namespace);
    mounts::set_current_namespace(mounts::namespace_for_key(7731));
    let ctx = vfs::CreateCtx::root();
    let fs = fs::tmpfs::TmpfsFs::new("root".into());
    let root = fs.root().unwrap();
    for top in ["etc", "usr", "windows"] { root.mkdir(top, 0o755, &ctx).unwrap(); }
    let drives = walk_inode(&root, "windows");
    drives.mkdir("c", 0o755, &ctx).unwrap();
    walk_inode(&drives, "c").mkdir("users", 0o755, &ctx).unwrap();
    drives.symlink_child("z", z_target, &ctx).unwrap();
    drives.symlink_child("q", b"/missing", &ctx).unwrap();
    drives.mkdir("unc", 0o755, &ctx).unwrap();
    drives.create_child("f", 0o644, &ctx).unwrap();
    let _ = ROOT.set(vfs::Dentry::new_root(root.inode().clone()));
}

fn walk_inode(dir: &Arc<vfs::Inode>, name: &str) -> Arc<vfs::Inode> {
    dir.lookup(name).unwrap().inode().clone()
}

/// The image stages Z: as a link to `/`: the bitmap carries C and Z only,
/// the `\??` listing adds one link per drive beside its published objects,
/// and `Z:\` (`/windows/z` after the DOS mapping) lists the Unix root.
#[test]
fn unix_root_drive_is_enumerated_and_browsable() {
    stage(b"/");
    let mask = drive_mask();
    assert_eq!(mask, DRIVE_C | DRIVE_Z, "drive bitmap {mask:#x}");

    let published = vec![("pipe".to_string(), "Directory".to_string()), ("C:".to_string(), "SymbolicLink".to_string())];
    let entries = nt_dos_drive::with_drive_links(published, mask);
    let listed: Vec<&str> = entries.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(listed, ["pipe", "C:", "Z:"]);
    assert!(entries.iter().skip(1).all(|(_, kind)| kind == nt_dos_drive::DRIVE_LINK_TYPE));
    assert!(nt_dos_drive::is_dos_devices_directory("\\??"));
    assert!(!nt_dos_drive::is_dos_devices_directory("\\DosDevices"));

    let z_root = walk("/windows/z").unwrap();
    assert_eq!(z_root.inode().file_type(), vfs::FileType::Directory);
    assert_eq!(names(z_root.inode()), ["etc", "usr", "windows"]);
    assert_eq!(walk("/windows/Z/windows/c/users").unwrap().inode().file_type(), vfs::FileType::Directory);
}

#[test]
fn drive_names_are_single_letters() {
    assert_eq!(nt_dos_drive::drive_index("c"), Some(2));
    assert_eq!(nt_dos_drive::drive_index("Z"), Some(25));
    assert_eq!(nt_dos_drive::drive_index("unc"), None);
    assert_eq!(nt_dos_drive::drive_index("1"), None);
    assert_eq!(nt_dos_drive::drive_link_name(25), "Z:");
    assert_eq!(nt_dos_drive::drive_path("z"), "/windows/z");
}
