//! Mount point manager over a real VFS tree staged like the Windows image
//! plus a floppy and a second drive on C:'s root: `/windows/a` and
//! `/windows/c` are directories, `/windows/d` links to `/windows/c`,
//! `/windows/z` links to `/`. Drive roots come from the real walk, so every
//! reply is answered from the one VFS drive registry. Request and reply
//! records are built and parsed byte-for-byte as kernelbase builds them.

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

use nt_mount_mgr as mm;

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

fn ioctl(code: u32, input: &[u8], out_len: usize) -> mm::Reply {
    mm::ioctl(code, input, out_len, &roots(), read_root_file)
}

fn utf16(text: &str) -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() }
fn text(bytes: &[u8]) -> String {
    String::from_utf16(&bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect::<Vec<_>>()).unwrap()
}
fn u16_at(bytes: &[u8], at: usize) -> usize { u16::from_le_bytes([bytes[at], bytes[at + 1]]) as usize }
fn u32_at(bytes: &[u8], at: usize) -> usize { u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize }

/// MOUNTMGR_MOUNT_POINT request naming the given filters, payloads after it.
fn point_spec(link: Option<&str>, id: Option<&[u8]>, device: Option<&str>) -> Vec<u8> {
    let mut spec = vec![0u8; 24];
    for (at, bytes) in [(0, link.map(utf16)), (8, id.map(<[u8]>::to_vec)), (16, device.map(utf16))] {
        let Some(bytes) = bytes else { continue; };
        let offset = spec.len() as u32;
        spec[at..at + 4].copy_from_slice(&offset.to_le_bytes());
        spec[at + 4..at + 6].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
        spec.extend_from_slice(&bytes);
    }
    spec
}

/// (link, device, id) of each record of a MOUNTMGR_MOUNT_POINTS reply.
fn points(reply: &[u8]) -> Vec<(String, String, Vec<u8>)> {
    assert_eq!(u32_at(reply, 0), reply.len(), "Size is the bytes returned");
    (0..u32_at(reply, 4)).map(|index| {
        let record = 8 + 24 * index;
        let field = |at: usize| { let offset = u32_at(reply, record + at); &reply[offset..offset + u16_at(reply, record + at + 4)] };
        (text(field(0)), text(field(16)), field(8).to_vec())
    }).collect()
}

const VOLUME_C: &str = "\\??\\Volume{00000000-0000-0000-0000-000000000043}";

#[test]
fn every_drive_is_one_volume_numbered_per_kind_in_letter_order() {
    let volumes = mm::volumes(&roots());
    let summary: Vec<(u8, &str, &str)> = volumes.iter().map(|v| (v.index, v.device.as_str(), v.mount.as_str())).collect();
    assert_eq!(summary, [(0, "\\Device\\Floppy0", "/windows/a"), (2, "\\Device\\HarddiskVolume1", "/windows/c"),
        (3, "\\Device\\HarddiskVolume2", "/windows/c"), (25, "\\Device\\HarddiskVolume3", "/")]);
    assert_eq!(volumes[1].guid_link, VOLUME_C);
    assert_eq!(volumes[3].unique_id(), b"/\0\0\0");
    assert_eq!(volumes[1].unique_id(), b"/windows/c\0");
    assert_eq!(volumes[1].default_serial(), 0x4300_0000);
}

/// GetVolumeNameForVolumeMountPointW: the drive link's device, then every
/// mount point on that device; the GUID link comes first.
#[test]
fn query_points_by_device_answers_the_volume_guid_and_drive_link() {
    let reply = ioctl(mm::IOCTL_MOUNTMGR_QUERY_POINTS, &point_spec(None, None, Some("\\device\\harddiskvolume1")), 1024);
    assert_eq!(reply.status, mm::STATUS_SUCCESS);
    let id = b"/windows/c\0".to_vec();
    assert_eq!(points(&reply.output), [
        (VOLUME_C.to_string(), "\\Device\\HarddiskVolume1".to_string(), id.clone()),
        ("\\DosDevices\\C:".to_string(), "\\Device\\HarddiskVolume1".to_string(), id)]);

    // FindFirstVolumeW: an empty filter lists all eight points.
    let all = ioctl(mm::IOCTL_MOUNTMGR_QUERY_POINTS, &point_spec(None, None, None), 4096);
    assert_eq!(points(&all.output).len(), 8);
    // GetVolumePathNamesForVolumeNameW: link filter, then unique-id filter.
    let by_link = ioctl(mm::IOCTL_MOUNTMGR_QUERY_POINTS, &point_spec(Some("\\??\\VOLUME{00000000-0000-0000-0000-00000000005a}"), None, None), 1024);
    assert_eq!(points(&by_link.output)[0].1, "\\Device\\HarddiskVolume3");
    let by_id = ioctl(mm::IOCTL_MOUNTMGR_QUERY_POINTS, &point_spec(None, Some(b"/windows/c\0"), None), 1024);
    assert_eq!(points(&by_id.output).iter().map(|p| p.0.as_str()).collect::<Vec<_>>(),
        [VOLUME_C, "\\DosDevices\\C:", "\\??\\Volume{00000000-0000-0000-0000-000000000044}", "\\DosDevices\\D:"]);
    let none = ioctl(mm::IOCTL_MOUNTMGR_QUERY_POINTS, &point_spec(Some("\\DosDevices\\Q:"), None, None), 1024);
    assert_eq!((none.status, points(&none.output).len()), (mm::STATUS_SUCCESS, 0));
}

#[test]
fn query_points_reports_its_size_when_the_reply_does_not_fit_and_refuses_bad_records() {
    let spec = point_spec(None, None, Some("\\Device\\HarddiskVolume1"));
    let full = ioctl(mm::IOCTL_MOUNTMGR_QUERY_POINTS, &spec, 1024).output.len();
    let short = ioctl(mm::IOCTL_MOUNTMGR_QUERY_POINTS, &spec, 32);
    assert_eq!((short.status, short.output.len(), u32_at(&short.output, 0)), (mm::STATUS_BUFFER_OVERFLOW, 4, full));
    let exact = ioctl(mm::IOCTL_MOUNTMGR_QUERY_POINTS, &spec, full);
    assert_eq!((exact.status, exact.output.len()), (mm::STATUS_SUCCESS, full));
    assert_eq!(ioctl(mm::IOCTL_MOUNTMGR_QUERY_POINTS, &spec[..23], 1024).status, mm::STATUS_INVALID_PARAMETER);
    assert_eq!(ioctl(mm::IOCTL_MOUNTMGR_QUERY_POINTS, &spec, 31).status, mm::STATUS_INVALID_PARAMETER);
    let mut past = spec.clone();
    past[20..22].copy_from_slice(&((spec.len() - 23) as u16).to_le_bytes());
    assert_eq!(ioctl(mm::IOCTL_MOUNTMGR_QUERY_POINTS, &past, 1024).status, mm::STATUS_INVALID_PARAMETER);
    let mut wrap = spec;
    wrap[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(ioctl(mm::IOCTL_MOUNTMGR_QUERY_POINTS, &wrap, 1024).status, mm::STATUS_INVALID_PARAMETER);
}

/// struct mountmgr_unix_drive request for `letter`, unix_dev carried through.
fn unix_drive(letter: u16) -> Vec<u8> {
    let mut input = vec![0u8; 32];
    input[16..24].copy_from_slice(&0x0123_4567_89ab_cdefu64.to_le_bytes());
    input[24..26].copy_from_slice(&letter.to_le_bytes());
    input
}

/// GetDriveTypeW and the volume label/serial: type, files at the root, root path.
#[test]
fn query_unix_drive_answers_type_label_serial_and_root() {
    let reply = ioctl(mm::IOCTL_MOUNTMGR_QUERY_UNIX_DRIVE, &unix_drive(u16::from(b'C')), 1024);
    let out = &reply.output;
    assert_eq!(reply.status, mm::STATUS_SUCCESS);
    let label_at = u16_at(out, 30);
    let mount_at = u16_at(out, 26);
    assert_eq!((u32_at(out, 0), out.len()), (32 + 14 + 11, 32 + 14 + 11));
    assert_eq!((u32_at(out, 4), u32_at(out, 8), u32_at(out, 12)), (mm::DRIVE_FIXED as usize, 0, 0x4300_0000));
    assert_eq!(u64::from_le_bytes(out[16..24].try_into().unwrap()), 0x0123_4567_89ab_cdef);
    assert_eq!((u16_at(out, 24), u16_at(out, 28)), (b'c' as usize, 0));
    assert_eq!((label_at, text(&out[label_at..mount_at - 2])), (32, "System".to_string()));
    assert_eq!(&out[mount_at..], b"/windows/c\0");

    let z = ioctl(mm::IOCTL_MOUNTMGR_QUERY_UNIX_DRIVE, &unix_drive(u16::from(b'z')), 1024).output;
    assert_eq!((u32_at(&z, 12), u16_at(&z, 30), &z[u16_at(&z, 26)..]), (0x1234_abcd, 32, &b"/\0"[..]));
    assert_eq!(&z[32..34], [0, 0], "no label file: empty label");
    let a = ioctl(mm::IOCTL_MOUNTMGR_QUERY_UNIX_DRIVE, &unix_drive(u16::from(b'a')), 1024).output;
    assert_eq!((u32_at(&a, 4), u32_at(&a, 12)), (mm::DRIVE_REMOVABLE as usize, 0x4100_0000));
}

#[test]
fn query_unix_drive_overflows_short_buffers_and_refuses_bad_letters() {
    let short = ioctl(mm::IOCTL_MOUNTMGR_QUERY_UNIX_DRIVE, &unix_drive(u16::from(b'c')), 32);
    assert_eq!((short.status, short.output.len(), u32_at(&short.output, 0)), (mm::STATUS_BUFFER_OVERFLOW, 32, 57));
    assert_eq!((u16_at(&short.output, 26), u16_at(&short.output, 30)), (0, 0));
    let label_only = ioctl(mm::IOCTL_MOUNTMGR_QUERY_UNIX_DRIVE, &unix_drive(u16::from(b'c')), 50);
    assert_eq!((label_only.status, label_only.output.len(), u16_at(&label_only.output, 26)), (mm::STATUS_BUFFER_OVERFLOW, 46, 0));
    assert_eq!(ioctl(mm::IOCTL_MOUNTMGR_QUERY_UNIX_DRIVE, &unix_drive(u16::from(b'q')), 1024).status, mm::STATUS_NO_SUCH_DEVICE);
    assert_eq!(ioctl(mm::IOCTL_MOUNTMGR_QUERY_UNIX_DRIVE, &unix_drive(0), 1024).status, mm::STATUS_NO_SUCH_DEVICE);
    assert_eq!(ioctl(mm::IOCTL_MOUNTMGR_QUERY_UNIX_DRIVE, &unix_drive(u16::from(b'1')), 1024).status, mm::STATUS_INVALID_PARAMETER);
    assert_eq!(ioctl(mm::IOCTL_MOUNTMGR_QUERY_UNIX_DRIVE, &unix_drive(u16::from(b'c'))[..31], 1024).status, mm::STATUS_INVALID_PARAMETER);
}

fn target_name(name: &str) -> Vec<u8> {
    let mut input = (utf16(name).len() as u16).to_le_bytes().to_vec();
    input.extend_from_slice(&utf16(name));
    input
}

#[test]
fn dos_volume_path_names_the_drive_letter_of_any_volume_name() {
    for code in [mm::IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH, mm::IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATHS] {
        for name in ["\\Device\\HarddiskVolume3", "\\??\\Volume{00000000-0000-0000-0000-00000000005a}", "\\DosDevices\\Z:", "\\??\\z:"] {
            let reply = ioctl(code, &target_name(name), 64);
            assert_eq!((reply.status, u32_at(&reply.output, 0)), (mm::STATUS_SUCCESS, 8), "{name}");
            assert_eq!(&reply.output[4..], utf16("Z:\0\0").as_slice());
        }
        let short = ioctl(code, &target_name(VOLUME_C), 4);
        assert_eq!((short.status, short.output.len(), u32_at(&short.output, 0)), (mm::STATUS_BUFFER_OVERFLOW, 4, 8));
        assert_eq!(ioctl(code, &target_name("\\Device\\HarddiskVolume9"), 64).status, mm::STATUS_OBJECT_NAME_NOT_FOUND);
        let mut odd = target_name(VOLUME_C);
        odd[0] = 3;
        assert_eq!(ioctl(code, &odd, 64).status, mm::STATUS_INVALID_PARAMETER);
        assert_eq!(ioctl(code, &target_name(VOLUME_C)[..10], 64).status, mm::STATUS_INVALID_PARAMETER);
        assert_eq!(ioctl(code, &target_name(VOLUME_C), 3).status, mm::STATUS_INVALID_PARAMETER);
    }
}

#[test]
fn other_mount_manager_requests_are_not_supported() {
    const IOCTL_MOUNTMGR_CREATE_POINT: u32 = 0x6d_c000;
    const IOCTL_MOUNTMGR_DEFINE_UNIX_DRIVE: u32 = 0x6d_c080;
    for code in [IOCTL_MOUNTMGR_CREATE_POINT, IOCTL_MOUNTMGR_DEFINE_UNIX_DRIVE] {
        assert_eq!(ioctl(code, &[0; 64], 64), mm::Reply { status: mm::STATUS_NOT_SUPPORTED, output: Vec::new() });
    }
    assert_eq!((mm::IOCTL_MOUNTMGR_QUERY_POINTS, mm::IOCTL_MOUNTMGR_QUERY_UNIX_DRIVE), (0x6d_0008, 0x6d_4084));
    assert_eq!((mm::IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH, mm::IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATHS), (0x6d_0030, 0x6d_0034));
}

#[test]
fn label_and_serial_files_parse_as_text_and_hex() {
    assert_eq!(String::from_utf16(&mm::parse_label(b"Data \n\r ")).unwrap(), "Data");
    assert_eq!(mm::parse_label(&[b'x'; 300]).len(), 255);
    for (text, serial) in [(&b"\t0XdeadBEEF"[..], 0xdead_beef), (b"+1f", 0x1f), (b"-1", u32::MAX),
        (b"123456789abcdef01", u32::MAX), (b"1_0", 1), (b"0x", 0), (b"zz", 0), (b"100000001", 1)] {
        assert_eq!(mm::parse_serial(text), serial, "{text:?}");
    }
}
