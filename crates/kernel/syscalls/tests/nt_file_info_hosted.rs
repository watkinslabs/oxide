//! Stat fields of NT file and directory records over a real tmpfs tree: files
//! of 0, 1 and 5000 bytes plus a subdirectory under `/dir`. Records are parsed
//! at the offsets kernelbase reads for FindFirstFile / GetFileAttributesEx /
//! GetFileInformationByHandleEx: EndOfFile = st_size, AllocationSize =
//! st_blocks * 512, times = FILETIME of the inode times, attributes = the
//! inode's Windows attribute word; directories report zero sizes.

extern crate alloc;

use std::sync::Arc;
use vfs::fs::FileSystem;

#[allow(dead_code)]
#[path = "../src/nt_file_status.rs"]
mod nt_file_status;
#[allow(dead_code)]
#[path = "../src/nt_file_name_syntax.rs"]
mod nt_file_name_syntax;
#[allow(dead_code)]
#[path = "../src/nt_file_policy.rs"]
mod nt_file_policy;
#[allow(dead_code)]
#[path = "../src/nt_file_info.rs"]
mod nt_file_info;

use nt_file_info::NtFileStat;

static ROOT: std::sync::OnceLock<Arc<vfs::Dentry>> = std::sync::OnceLock::new();
static STAGE: std::sync::Once = std::sync::Once::new();
/// (name, bytes written) under `/dir`.
const FILES: [(&str, usize); 3] = [("empty.txt", 0), ("one.txt", 1), ("big.txt", 5000)];
const FILETIME_1970: i64 = 116_444_736_000_000_000;
const ATTRIBUTE_DIRECTORY: u32 = 0x10;
const ATIME: vfs::Timespec64 = vfs::Timespec64::new(1_700_000_001, 300);
const MTIME: vfs::Timespec64 = vfs::Timespec64::new(1_700_000_002, 456_789_100);
const CTIME: vfs::Timespec64 = vfs::Timespec64::new(1_700_000_003, 0);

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

fn walk(path: &str) -> vfs::VfsPath {
    let root = ROOT.get().expect("fixture staged").clone();
    vfs::path_lookup_path(root.clone(), root, path, vfs::LookupFlags::default()).unwrap()
}

fn stage() {
    STAGE.call_once(|| {
        init_page_pool();
        let ctx = vfs::CreateCtx::root();
        let fs = fs::tmpfs::TmpfsFs::new("root".into());
        let root = fs.root().unwrap();
        root.mkdir("dir", 0o755, &ctx).unwrap();
        let _ = ROOT.set(vfs::Dentry::new_root(root.inode().clone()));
        let dir = walk("/dir");
        dir.inode().mkdir("sub", 0o755, &ctx).unwrap();
        for (name, len) in FILES {
            dir.inode().create_child(name, 0o644, &ctx).unwrap();
            let file = vfs::file::open_file_path(&walk(&format!("/dir/{name}")), vfs::OpenFlags::O_RDWR,
                vfs::FileCred::root(), None).unwrap();
            assert_eq!(file.write(&vec![b'x'; len]).unwrap(), len);
            walk(&format!("/dir/{name}")).inode().set_times(Some(ATIME), Some(MTIME), CTIME).unwrap();
        }
    });
}

fn stat_of(path: &str) -> (vfs::Kstat, u32) {
    let entry = walk(path);
    (vfs::generic_fillattr(entry.inode(), &vfs::IDENTITY), entry.inode().windows_attributes().raw())
}

fn i64_at(bytes: &[u8], at: usize) -> i64 { i64::from_ne_bytes(bytes[at..at + 8].try_into().unwrap()) }
fn u32_at(bytes: &[u8], at: usize) -> u32 { u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap()) }

fn filetime_of(time: vfs::Timespec64) -> i64 { FILETIME_1970 + time.sec * 10_000_000 + i64::from(time.nsec / 100) }

/// (class, FileId offset) for every directory class carrying stat fields.
const DIRECTORY_CLASSES: [(u32, Option<usize>); 7] =
    [(1, None), (2, None), (3, None), (37, Some(96)), (38, Some(72)), (50, Some(64)), (63, Some(72))];

#[test]
fn directory_records_report_size_allocation_times_attributes_and_id() {
    stage();
    let dir_dev = stat_of("/dir").0.dev;
    for (class, id_at) in DIRECTORY_CLASSES {
        let layout = nt_file_policy::directory_info_layout(class).expect("class served");
        assert_eq!(layout.file_id, id_at, "class {class} FileId offset");
        for (name, len) in FILES {
            let (stat, attributes) = stat_of(&format!("/dir/{name}"));
            let mut record = vec![0u8; layout.header];
            NtFileStat::entry(&stat, attributes, dir_dev).put_directory(&mut record, layout.file_id);
            assert_eq!(i64_at(&record, 40), len as i64, "class {class} {name} EndOfFile");
            assert_eq!(i64_at(&record, 48), (stat.blocks * 512) as i64, "class {class} {name} AllocationSize");
            assert!(len == 0 || i64_at(&record, 48) >= len as i64, "class {class} {name} allocation covers data");
            assert_eq!(i64_at(&record, 8), filetime_of(stat.btime.unwrap_or(stat.mtime)), "CreationTime");
            assert_eq!(i64_at(&record, 16), filetime_of(stat.atime), "LastAccessTime");
            assert_eq!(i64_at(&record, 24), filetime_of(stat.mtime), "LastWriteTime");
            assert_eq!(i64_at(&record, 32), filetime_of(stat.ctime), "ChangeTime");
            assert_eq!(i64_at(&record, 24), FILETIME_1970 + 17_000_000_024_567_891, "class {class} {name} known mtime");
            assert_eq!(i64_at(&record, 16), FILETIME_1970 + 17_000_000_010_000_003, "class {class} {name} known atime");
            assert_eq!(u32_at(&record, 56), attributes, "class {class} {name} attributes");
            assert_eq!(u32_at(&record, 56) & ATTRIBUTE_DIRECTORY, 0);
            if let Some(at) = id_at { assert_eq!(i64_at(&record, at) as u64, stat.ino, "class {class} FileId"); }
            // The name fields belong to the emitter: the stat fill stays clear of them.
            assert_eq!(u32_at(&record, 60), 0, "class {class} FileNameLength untouched");
        }
        let (stat, attributes) = stat_of("/dir/sub");
        let mut record = vec![0u8; layout.header];
        NtFileStat::entry(&stat, attributes, dir_dev).put_directory(&mut record, layout.file_id);
        assert_eq!((i64_at(&record, 40), i64_at(&record, 48)), (0, 0), "class {class} directory sizes");
        assert_ne!(u32_at(&record, 56) & ATTRIBUTE_DIRECTORY, 0, "class {class} directory attribute");
    }
}

#[test]
fn an_entry_on_another_device_reports_file_id_zero() {
    stage();
    let (stat, attributes) = stat_of("/dir/one.txt");
    let other = vfs::Devt(stat.dev.0 ^ 1);
    let mut record = vec![0u8; 104];
    NtFileStat::entry(&stat, attributes, other).put_directory(&mut record, Some(96));
    assert_eq!(i64_at(&record, 96), 0);
    assert_eq!(i64_at(&record, 40), 1);
}

#[test]
fn per_file_classes_report_size_allocation_and_times() {
    stage();
    for (name, len) in FILES {
        let (stat, attributes) = stat_of(&format!("/dir/{name}"));
        let info = NtFileStat::new(&stat, attributes);
        let allocation = (stat.blocks * 512) as i64;
        let mut standard = [0u8; nt_file_info::STANDARD_SIZE];
        info.put_standard(&mut standard);
        assert_eq!((i64_at(&standard, 0), i64_at(&standard, 8)), (allocation, len as i64), "{name} standard");
        assert_eq!(u32_at(&standard, 16), stat.nlink);
        assert_eq!(standard[21], 0);
        let mut open = [0u8; nt_file_info::NETWORK_OPEN_SIZE];
        info.put_network_open(&mut open);
        assert_eq!((i64_at(&open, 32), i64_at(&open, 40)), (allocation, len as i64), "{name} network open");
        assert_eq!(i64_at(&open, 16), filetime_of(stat.mtime));
        assert_eq!(u32_at(&open, 48), attributes);
        let mut basic = [0u8; nt_file_info::BASIC_SIZE];
        info.put_basic(&mut basic);
        assert_eq!(&basic[..32], &open[..32], "{name} basic times");
        assert_eq!(u32_at(&basic, 32), attributes);
    }
    let (stat, attributes) = stat_of("/dir/sub");
    let mut standard = [0u8; nt_file_info::STANDARD_SIZE];
    NtFileStat::new(&stat, attributes).put_standard(&mut standard);
    assert_eq!((i64_at(&standard, 0), i64_at(&standard, 8), u32_at(&standard, 16), standard[21]), (0, 0, 1, 1));
}

#[test]
fn filetime_counts_100ns_ticks_from_1601() {
    assert_eq!(nt_file_info::filetime(vfs::Timespec64::new(0, 0)), FILETIME_1970);
    assert_eq!(nt_file_info::filetime(vfs::Timespec64::new(1, 250)), FILETIME_1970 + 10_000_002);
}

/// The gated adapter builds every record's stat fields through this owner:
/// directory records after the walk and before the user copy, and each
/// per-file class from `nt_stat`. Nothing else encodes a FILETIME or size.
#[test]
fn gated_adapter_routes_every_record_through_the_owner() {
    let file = include_str!("../src/nt_file.rs");
    let query = &file[file.find("fn query_directory_values").unwrap()..file.find("struct NameEmitter").unwrap()];
    let fill = query.find("fill_directory_stats(").expect("directory records stat-filled");
    let copy = query.find("copy_to_user(information, &emitter.bytes)").expect("record copy");
    assert!(fill < copy);
    assert!(file.contains(".put_directory(&mut emitter.bytes[offset..], emitter.layout.file_id)"));
    for class in ["info.put_basic(", "info.put_standard(", "info.put_network_open(", "nt_stat(vp.inode()).put_basic(",
        "nt_stat(vp.inode()).put_network_open("] {
        assert!(file.contains(class), "{class}");
    }
    assert!(!file.contains("fn filetime"), "a second FILETIME encoder");
    assert!(!file.contains("stat.size as i64"), "a size written outside the owner");
}
