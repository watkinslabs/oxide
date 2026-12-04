//! NT names of open files over a real VFS tree staged like the Windows
//! image: `/windows/c` is a directory, `/windows/z` links to `/`, and
//! `/windows/d` links to a directory below `/`. Drive roots and file paths
//! resolve through the real walk with the Windows lookup policy and render
//! through the mount-aware path renderer, as the gated adapter does.

use std::sync::Arc;
use vfs::fs::FileSystem;

#[path = "../../vfs/tests/common/mod.rs"]
mod mounts;
#[allow(dead_code)]
#[path = "../src/nt_dos_drive.rs"]
mod nt_dos_drive;
#[allow(dead_code)]
#[path = "../src/nt_mount_mgr.rs"]
mod nt_mount_mgr;
#[path = "../src/nt_file_name.rs"]
mod nt_file_name;

use nt_dos_drive::DriveRoot;
use nt_file_name::NameFit;

static ROOT: std::sync::OnceLock<Arc<vfs::Dentry>> = std::sync::OnceLock::new();
static STAGE: std::sync::Once = std::sync::Once::new();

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

fn walk(path: &str) -> vfs::KResult<vfs::VfsPath> {
    let root = ROOT.get().expect("fixture staged").clone();
    vfs::path_lookup_path(root.clone(), root, path, vfs::LookupFlags { case_insensitive: true, ..Default::default() })
}

fn child(dir: &Arc<vfs::Inode>, name: &str) -> Arc<vfs::Inode> { dir.lookup(name).unwrap().inode().clone() }

/// Root, Unix tree and drive root; plus drive entries a scan must ignore
/// (dangling letter link, letter naming a file, non-letter name).
fn stage() {
    STAGE.call_once(|| {
        init_page_pool();
        vfs::mount::set_current_ns_provider(mounts::current_namespace);
        mounts::set_current_namespace(mounts::namespace_for_key(7741));
        let ctx = vfs::CreateCtx::root();
        let fs = fs::tmpfs::TmpfsFs::new("root".into());
        let root = fs.root().unwrap();
        for top in ["etc", "srv", "windows"] { root.mkdir(top, 0o755, &ctx).unwrap(); }
        child(&root, "etc").create_child("hosts", 0o644, &ctx).unwrap();
        child(&root, "srv").mkdir("Data", 0o755, &ctx).unwrap();
        child(&child(&root, "srv"), "Data").create_child("Report.txt", 0o644, &ctx).unwrap();
        let drives = child(&root, "windows");
        drives.mkdir("c", 0o755, &ctx).unwrap();
        child(&drives, "c").mkdir("users", 0o755, &ctx).unwrap();
        child(&child(&drives, "c"), "users").create_child("Notes.txt", 0o644, &ctx).unwrap();
        drives.symlink_child("z", b"/", &ctx).unwrap();
        drives.symlink_child("d", b"/srv/Data", &ctx).unwrap();
        drives.symlink_child("q", b"/missing", &ctx).unwrap();
        drives.create_child("f", 0o644, &ctx).unwrap();
        drives.mkdir("unc", 0o755, &ctx).unwrap();
        let _ = ROOT.set(vfs::Dentry::new_root(root.inode().clone()));
    });
}

fn render(path: &vfs::VfsPath) -> Option<String> {
    let (rendered, reached) = vfs::mount::render_path_from_root(path, None);
    (reached && rendered.starts_with('/')).then_some(rendered)
}

/// The gated adapter's drive scan, driven over the fixture tree.
fn drive_roots() -> Vec<DriveRoot> {
    let names = nt_dos_drive::drive_root_names(walk(nt_dos_drive::DRIVE_ROOT).unwrap().inode());
    nt_dos_drive::drive_roots(names, |drive| {
        let dir = walk(drive).ok()?;
        if dir.inode().file_type() != vfs::FileType::Directory { return None; }
        render(&dir)
    })
}

/// Object name of the file opened by `path`, as `NtQueryObject` derives it.
fn object_name(path: &str) -> String {
    let unix = render(&walk(path).unwrap()).unwrap();
    nt_file_name::object_name(&unix, &drive_roots())
}

#[test]
fn drive_roots_resolve_through_links() {
    stage();
    let roots: Vec<(u8, String)> = drive_roots().into_iter().map(|root| (root.index, root.path)).collect();
    assert_eq!(roots, [(2, "/windows/c".into()), (3, "/srv/Data".into()), (25, "/".into())]);
}

/// The volume is the deepest drive root above the file, whichever drive
/// spelling opened it; Z: (`/`) covers the rest of the Unix tree.
#[test]
fn file_names_map_through_the_deepest_drive() {
    stage();
    assert_eq!(object_name("/windows/c/users/Notes.txt"), r"\??\C:\users\Notes.txt");
    assert_eq!(object_name("/windows/z/windows/c/users/Notes.txt"), r"\??\C:\users\Notes.txt");
    assert_eq!(object_name("/windows/c"), r"\??\C:\");
    assert_eq!(object_name("/windows/z/etc/hosts"), r"\??\Z:\etc\hosts");
    assert_eq!(object_name("/etc"), r"\??\Z:\etc");
    assert_eq!(object_name("/"), r"\??\Z:\");
    assert_eq!(object_name("/windows/z/srv/Data/Report.txt"), r"\??\D:\Report.txt");
    assert_eq!(object_name("/windows/d"), r"\??\D:\");
}

/// No drive above the path: the Unix spelling under `\??\unix`, which the
/// DOS path layer reopens as the same file.
#[test]
fn path_outside_every_drive_keeps_unix_name() {
    let roots = [DriveRoot { index: 2, path: "/windows/c".into() }];
    let name = nt_file_name::object_name("/etc/hosts", &roots);
    assert_eq!(name, r"\??\unix/etc/hosts");
    assert_eq!(nt_file_name::object_name("/windows/cc/x", &roots), r"\??\unix/windows/cc/x");
    assert_eq!(nt_file_name::object_name("/etc", &[]), r"\??\unix/etc");
}

/// An NT process started from a Unix task begins in that task's working
/// directory, DOS-spelled through the deepest drive and ending in a
/// separator; outside every drive it is the `\\?\unix` spelling, and a task
/// with no reachable directory starts in the Windows directory.
#[test]
fn initial_directory_is_the_unix_working_directory_on_its_drive() {
    stage();
    let roots = drive_roots();
    let start = |cwd: Option<&str>, roots: &[DriveRoot]| nt_file_name::initial_directory(cwd, roots, "C:\\windows\\");
    assert_eq!(start(Some("/windows/c/users"), &roots), r"C:\users\");
    assert_eq!(start(Some("/windows/c"), &roots), r"C:\");
    assert_eq!(start(Some("/srv/Data"), &roots), r"D:\");
    assert_eq!(start(Some("/etc"), &roots), r"Z:\etc\");
    assert_eq!(start(Some("/"), &roots), r"Z:\");
    let only_c = [DriveRoot { index: 2, path: "/windows/c".into() }];
    assert_eq!(start(Some("/home/user/games"), &only_c), r"\\?\unix\home\user\games\");
    assert_eq!(start(None, &roots), r"C:\windows\");
    assert_eq!(start(Some("relative"), &roots), r"C:\windows\");
}

/// A tie between drives sharing one root names the lowest letter.
#[test]
fn shared_root_names_lowest_letter() {
    let roots = [DriveRoot { index: 4, path: "/srv".into() }, DriveRoot { index: 25, path: "/srv".into() }];
    assert_eq!(nt_file_name::object_name("/srv/a", &roots), r"\??\E:\a");
}

#[test]
fn file_name_is_volume_relative() {
    assert_eq!(nt_file_name::volume_relative(r"\??\C:\users\Notes.txt"), r"\users\Notes.txt");
    assert_eq!(nt_file_name::volume_relative(r"\??\C:\"), r"\");
    assert_eq!(nt_file_name::volume_relative(r"\??\unix/etc/hosts"), "");
}

/// Name replies: below the class minimum is a length mismatch; a header
/// that fits with a short name area is an overflow carrying the bytes that fit.
#[test]
fn name_fit_matches_reply_classes() {
    assert_eq!(nt_file_name::fit_name(0, 16, 16, 30), NameFit::LengthMismatch);
    assert_eq!(nt_file_name::fit_name(16, 16, 16, 30), NameFit::Overflow { copied: 0 });
    assert_eq!(nt_file_name::fit_name(44, 16, 16, 30), NameFit::Overflow { copied: 28 });
    assert_eq!(nt_file_name::fit_name(46, 16, 16, 30), NameFit::Complete);
    assert_eq!(nt_file_name::fit_name(7, 8, 4, 10), NameFit::LengthMismatch);
    assert_eq!(nt_file_name::fit_name(9, 8, 4, 10), NameFit::Overflow { copied: 5 });
}

#[test]
fn unix_name_record_reports_size_on_overflow() {
    assert_eq!(nt_file_name::UNIX_NAME_INFORMATION, 1000);
    let (fit, record) = nt_file_name::unix_name_record("/etc/hosts", 3);
    assert_eq!((fit, record.len()), (NameFit::LengthMismatch, 0));
    let (fit, record) = nt_file_name::unix_name_record("/etc/hosts", 8);
    assert_eq!(fit, NameFit::Overflow { copied: 4 });
    assert_eq!(record, 10u32.to_ne_bytes());
    let (fit, record) = nt_file_name::unix_name_record("/etc/hosts", 14);
    assert_eq!(fit, NameFit::Complete);
    assert_eq!(&record[..4], &10u32.to_ne_bytes());
    assert_eq!(&record[4..], b"/etc/hosts");
}
