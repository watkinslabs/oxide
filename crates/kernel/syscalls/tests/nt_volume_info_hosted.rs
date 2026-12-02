//! Volume information of a file answered from the drive owner over a real
//! VFS tree: `/windows/a` and `/windows/c` are directories, `/windows/d`
//! links to `/windows/c`, `/windows/z` links to `/`. The serial and label a
//! file reports are the mount manager's QUERY_UNIX_DRIVE answer for the drive
//! whose root holds it, and a volume device name continued by a path opens
//! below that drive's root. Records are parsed as kernelbase parses them.

extern crate alloc;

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
#[allow(dead_code)]
#[path = "../src/nt_file_volume_abi.rs"]
mod nt_file_volume_abi;
#[allow(dead_code)]
#[path = "../src/nt_path.rs"]
mod nt_path;

use nt_mount_mgr as mm;
use nt_file_volume_abi as abi;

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

fn write_file(dir: &str, name: &str, bytes: &[u8]) {
    walk(dir).unwrap().inode().create_child(name, 0o644, &vfs::CreateCtx::root()).unwrap();
    let path = walk(&format!("{}/{name}", dir.trim_end_matches('/'))).unwrap();
    let file = vfs::file::open_file_path(&path, vfs::OpenFlags::O_RDWR, vfs::FileCred::root(), None).unwrap();
    assert_eq!(file.write(bytes).unwrap(), bytes.len());
}

fn stage() {
    STAGE.call_once(|| {
        init_page_pool();
        vfs::mount::set_current_ns_provider(mounts::current_namespace);
        mounts::set_current_namespace(mounts::namespace_for_key(7741));
        let ctx = vfs::CreateCtx::root();
        let fs = fs::tmpfs::TmpfsFs::new("root".into());
        let root = fs.root().unwrap();
        root.mkdir("windows", 0o755, &ctx).unwrap();
        let drives = root.lookup("windows").unwrap().inode().clone();
        for dir in ["a", "c"] { drives.mkdir(dir, 0o755, &ctx).unwrap(); }
        drives.symlink_child("d", b"/windows/c", &ctx).unwrap();
        drives.symlink_child("z", b"/", &ctx).unwrap();
        drives.symlink_child("q", b"/missing", &ctx).unwrap();
        let _ = ROOT.set(vfs::Dentry::new_root(root.inode().clone()));
        write_file("/windows/c", mm::LABEL_FILE, b"System \r\n");
        write_file("/", mm::SERIAL_FILE, b"  0x1234abcd\n");
        walk("/windows/c").unwrap().inode().mkdir("sub", 0o755, &ctx).unwrap();
        write_file("/windows/c/sub", "f.txt", b"x");
    });
}

/// The gated drive scan, driven over the fixture tree.
fn roots() -> Vec<nt_dos_drive::DriveRoot> {
    stage();
    let names = nt_dos_drive::drive_root_names(walk(nt_dos_drive::DRIVE_ROOT).unwrap().inode());
    nt_dos_drive::drive_roots(names, |path| {
        let dir = walk(path).ok()?;
        if dir.inode().file_type() != vfs::FileType::Directory { return None; }
        let (rendered, reached) = vfs::mount::render_path_from_root(&dir, None);
        reached.then_some(rendered)
    })
}

/// The gated volume-root file read: one read of at most `cap` bytes.
fn read_root_file(root: &str, name: &str, cap: usize) -> Option<Vec<u8>> {
    let path = walk(&format!("{}/{name}", root.trim_end_matches('/'))).ok()?;
    let file = vfs::file::open_file_path(&path, vfs::OpenFlags::O_RDONLY, vfs::FileCred::root(), None).ok()?;
    let mut bytes = vec![0u8; cap];
    let count = file.read(&mut bytes).ok()?;
    bytes.truncate(count);
    Some(bytes)
}

const STATUS_SUCCESS: u64 = 0;
const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;

fn unix_drive(letter: u8) -> Vec<u8> {
    let mut record = vec![0u8; 32];
    record[24..26].copy_from_slice(&u16::from(letter).to_le_bytes());
    record
}

fn u32_at(bytes: &[u8], at: usize) -> u32 { u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) }
fn label_of(bytes: &[u8]) -> String {
    String::from_utf16(&bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).take_while(|unit| *unit != 0).collect::<Vec<_>>()).unwrap()
}

/// Device of a directory on the fixture tree, as the gated walk answers it.
fn directory_device(path: &str) -> Option<u64> {
    let dir = walk(path).ok()?;
    (dir.inode().file_type() == vfs::FileType::Directory)
        .then(|| u64::from(vfs::generic_fillattr(dir.inode(), &vfs::IDENTITY).dev.raw()))
}

/// The gated `file_drive_info` composition over the fixture tree.
fn file_drive(path: &str) -> Option<mm::DriveInfo> {
    let roots = roots();
    let file_dev = u64::from(vfs::generic_fillattr(walk(path).unwrap().inode(), &vfs::IDENTITY).dev.raw());
    let index = nt_dos_drive::dos_device(path, file_dev, &roots, directory_device)?;
    Some(mm::drive_info(&mm::drive_volume(index, &roots)?, read_root_file))
}

#[test]
fn a_file_reports_the_serial_and_label_the_mount_manager_reports_for_its_drive() {
    stage();
    for (path, letter) in [("/windows/c/sub/f.txt", b'c'), ("/windows/c", b'c'), ("/windows", b'z'), ("/", b'z'), ("/windows/a", b'a')] {
        let reply = mm::ioctl(mm::IOCTL_MOUNTMGR_QUERY_UNIX_DRIVE, &unix_drive(letter), 1024, &roots(), read_root_file);
        assert_eq!(reply.status, mm::STATUS_SUCCESS);
        let out = reply.output;
        let label = label_of(&out[u16::from_le_bytes([out[30], out[31]]) as usize..]);
        let (status, record) = abi::volume_information(64, || file_drive(path));
        assert_eq!(status, STATUS_SUCCESS, "{path}");
        assert_eq!(u32_at(&record, 8), u32_at(&out, 12), "serial of {path}");
        assert_eq!(label_of(&record[18..]), label, "label of {path}");
        assert_eq!(record.len(), 18 + label.len() * 2, "Information of {path}");
        assert_eq!(record[16], 1, "NTFS volume supports objects");
    }
    let c = file_drive("/windows/c/sub/f.txt").unwrap();
    assert_eq!((c.serial, c.label.as_slice()), (0x4300_0000, "System".encode_utf16().collect::<Vec<_>>().as_slice()));
    assert_eq!(file_drive("/windows/c/sub").unwrap().serial, 0x4300_0000);
    assert_eq!(file_drive("/windows").unwrap().serial, 0x1234_abcd);
}

#[test]
fn the_deepest_drive_root_names_the_drive_and_no_device_boundary_is_crossed() {
    let roots = roots();
    let same = |_: &str| Some(1u64);
    assert_eq!(nt_dos_drive::dos_device("/windows/c/sub/f.txt", 1, &roots, same), Some(2), "D: shares C:'s root; lowest letter");
    assert_eq!(nt_dos_drive::dos_device("/windows/c/", 1, &roots, same), Some(2));
    assert_eq!(nt_dos_drive::dos_device("/etc/passwd", 1, &roots, same), Some(25));
    assert_eq!(nt_dos_drive::dos_device("/windows/a/f", 1, &roots, same), Some(0));
    let mounted = |dir: &str| Some(if dir.starts_with("/windows/c/mnt") { 2u64 } else { 1 });
    assert_eq!(nt_dos_drive::dos_device("/windows/c/mnt/f", 2, &roots, mounted), None, "a mount below the root is no drive");
    assert_eq!(nt_dos_drive::dos_device("/windows/c/f", 2, &roots, same), None, "file on another device");
    let skipped = |dir: &str| (dir != "/windows/c").then_some(1u64);
    assert_eq!(nt_dos_drive::dos_device("/windows/c/f", 1, &roots, skipped), Some(25), "a root that is no directory is skipped");
    assert_eq!(nt_dos_drive::dos_device("/x", 1, &[], same), None);
}

#[test]
fn volume_record_needs_the_fixed_size_and_cuts_the_label_to_the_room_left() {
    let drive = || Some(mm::DriveInfo { drive_type: mm::DRIVE_FIXED, fs_type: mm::MOUNTMGR_FS_TYPE_NTFS, serial: 0xdead_beef,
        label: "System".encode_utf16().collect() });
    assert_eq!(abi::volume_information(23, drive), (STATUS_INFO_LENGTH_MISMATCH, Vec::new()));
    let (status, cut) = abi::volume_information(24, drive);
    assert_eq!((status, cut.len(), u32_at(&cut, 12)), (STATUS_SUCCESS, 24, 6));
    assert_eq!(&cut[18..], &"Sys".encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>()[..]);
    let (_, odd) = abi::volume_information(25, drive);
    assert_eq!((odd.len(), u32_at(&odd, 12)), (25, 7), "the cut is in bytes");
    let (_, whole) = abi::volume_information(100, drive);
    assert_eq!((whole.len(), u32_at(&whole, 8), u32_at(&whole, 12), whole[16]), (30, 0xdead_beef, 12, 1));
    assert_eq!(&whole[0..8], &[0; 8], "no creation time");
    let fat = || Some(mm::DriveInfo { fs_type: mm::MOUNTMGR_FS_TYPE_FAT32, ..drive().unwrap() });
    assert_eq!(abi::volume_information(100, fat).1[16], 0);
    assert_eq!(abi::volume_information(100, || None), (STATUS_SUCCESS, vec![0; 18]), "a file on no drive answers an empty record");
}

#[test]
fn attribute_record_is_answered_from_the_filesystem_type() {
    let ntfs = || mm::MOUNTMGR_FS_TYPE_NTFS;
    assert_eq!(abi::attribute_information(15, ntfs), (STATUS_INFO_LENGTH_MISMATCH, Vec::new()));
    let (status, cut) = abi::attribute_information(16, ntfs);
    assert_eq!((status, cut.len(), u32_at(&cut, 8)), (STATUS_SUCCESS, 16, 4));
    let (_, whole) = abi::attribute_information(64, ntfs);
    assert_eq!((u32_at(&whole, 0), u32_at(&whole, 4), label_of(&whole[12..])), (0x0100_000a, 255, "NTFS".into()));
    let (_, cdfs) = abi::attribute_information(64, || mm::MOUNTMGR_FS_TYPE_ISO9660);
    assert_eq!((u32_at(&cdfs, 0), u32_at(&cdfs, 4), label_of(&cdfs[12..])), (0x0008_0000, 221, "CDFS".into()));
    let (_, udf) = abi::attribute_information(64, || mm::MOUNTMGR_FS_TYPE_UDF);
    assert_eq!((u32_at(&udf, 0), label_of(&udf[12..])), (0x0008_0005, "UDF".into()));
    let (_, fat32) = abi::attribute_information(64, || abi::fs_type_of_magic(0x4d44));
    assert_eq!((u32_at(&fat32, 0), label_of(&fat32[12..])), (2, "FAT32".into()));
    assert_eq!(abi::fs_type_of_magic(0x9660), mm::MOUNTMGR_FS_TYPE_ISO9660);
    assert_eq!(abi::fs_type_of_magic(0xef53), mm::MOUNTMGR_FS_TYPE_NTFS);
}

#[test]
fn a_volume_device_name_continued_by_a_path_opens_below_the_drive_root() {
    let roots = roots();
    let cases = [
        ("\\??\\Volume{00000000-0000-0000-0000-000000000043}\\", "\\??\\C:\\", "/windows/c"),
        ("\\??\\VOLUME{00000000-0000-0000-0000-000000000043}\\sub\\f.txt", "\\??\\C:\\sub\\f.txt", "/windows/c/sub/f.txt"),
        ("\\DosDevices\\Volume{00000000-0000-0000-0000-00000000005a}\\windows", "\\??\\Z:\\windows", "/windows/z/windows"),
        ("\\Device\\HarddiskVolume2\\", "\\??\\D:\\", "/windows/d"),
        ("\\device\\floppy0\\", "\\??\\A:\\", "/windows/a"),
    ];
    for (raw, spelled, path) in cases {
        assert!(nt_dos_drive::names_volume_device(raw), "{raw}");
        let drive = nt_dos_drive::volume_drive_path(raw, &roots).unwrap();
        assert_eq!(drive, spelled);
        assert_eq!(nt_path::normalize_path(&drive).as_deref(), Some(path));
        let opened = walk(path).unwrap();
        if spelled.ends_with(":\\") {
            let letter = spelled.as_bytes()[4] - b'A';
            let root = roots.iter().find(|root| root.index == letter).unwrap();
            assert_eq!(opened.inode().ino(), walk(&root.path).unwrap().inode().ino(), "{raw} opens the drive root");
        }
    }
    for bare in ["\\??\\Volume{00000000-0000-0000-0000-000000000043}", "\\Device\\HarddiskVolume1",
                 "\\Device\\HarddiskVolume10\\x", "\\??\\Volume{00000000-0000-0000-0000-000000000051}\\"] {
        assert_eq!(nt_dos_drive::volume_drive_path(bare, &roots), None, "{bare}");
    }
    assert!(!nt_dos_drive::names_volume_device("\\??\\C:\\x"));
    assert!(!nt_dos_drive::names_volume_device("\\Device\\NamedPipe\\x"));
}
