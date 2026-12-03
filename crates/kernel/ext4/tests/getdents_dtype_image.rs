//! `getdents`/`getdents64` `d_type` honesty and cursor behaviour over a REAL
//! ext4 image, through the same `vfs::readdir_dots` driver the syscall shim
//! uses.
//!
//! ext4 stores a `d_type` byte per on-disk directory record, but ONLY when
//! `EXT4_FEATURE_INCOMPAT_FILETYPE` is set; without it byte 7 of a record is the
//! high half of `name_len` (always 0 for a name <= 255). Reading it regardless
//! reports `DT_UNKNOWN`-as-`DT_REG` for EVERY entry, subdirectories included, so
//! `find -type d`, `ls -F` and `fts` walk the wrong tree. The honest answer for
//! an image without the feature is `DT_UNKNOWN`, which `readdir(3)` resolves
//! with a `stat`.
//!
//! ext4 also carries `.` and `..` as real on-disk records, so it must opt OUT of
//! the VFS dot synthesis or every listing would show them twice.

extern crate alloc;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::dirent::{DT_DIR, DT_LNK, DT_REG, DT_UNKNOWN};
use vfs::{DType, DirEmit, FileType};

const IMAGE: &[u8] = include_bytes!("mini.img");
const SECTOR: u32 = 512;

fn build_disk() -> Arc<dyn BlockDevice> {
    let cap = (IMAGE.len() as u64) / (SECTOR as u64);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: cap as u32, buffer: IMAGE.to_vec(), ..Default::default() };
    disk.submit_sync(&mut req).unwrap();
    disk
}

#[derive(Debug)]
struct Rec { name: String, ino: u64, dt: u8, next: u64 }

struct Sink { recs: Vec<Rec>, cap: usize }

impl Sink {
    fn new() -> Self { Sink { recs: Vec::new(), cap: usize::MAX } }
    fn capped(cap: usize) -> Self { Sink { recs: Vec::new(), cap } }
    fn find(&self, name: &str) -> Option<&Rec> { self.recs.iter().find(|r| r.name == name) }
    fn names(&self) -> Vec<String> { self.recs.iter().map(|r| r.name.clone()).collect() }
}

impl DirEmit for Sink {
    fn emit(&mut self, name: &str, ino: u64, d_type: FileType, next_pos: u64) -> bool {
        self.emit_dt(name, ino, DType::from_file_type(d_type), next_pos)
    }
    fn emit_dt(&mut self, name: &str, ino: u64, d_type: DType, next_pos: u64) -> bool {
        if self.recs.len() >= self.cap { return false; }
        self.recs.push(Rec { name: name.into(), ino, dt: d_type.raw(), next: next_pos });
        true
    }
}

/// Populate `/dtypes` with one child per representable type and list it.
fn listing() -> (Arc<ext4::rootfs::Ext4Mount>, vfs::InodeHold, Sink) {
    let m = ext4::rootfs::Ext4Mount::open(build_disk()).unwrap();
    let st = m.state();
    let root = st.wrap_any_ino(2).expect("root inode");
    let dir = root.mkdir("dtypes", 0o755, &vfs::inode_ops::CreateCtx::root()).expect("mkdir");
    dir.mkdir("sub", 0o755, &vfs::inode_ops::CreateCtx::root()).expect("mkdir sub");
    dir.create_child("file", 0o644, &vfs::inode_ops::CreateCtx::root()).expect("create");
    dir.symlink_child("link", b"file", &vfs::inode_ops::CreateCtx::root()).expect("symlink");
    let mut sink = Sink::new();
    let (r, _end) = vfs::readdir_dots(&dirfile(&dir), dir.ino(), root.ino(), 0, &mut sink);
    r.expect("readdir");
    (m, dir, sink)
}

/// The on-disk `file_type` byte is decoded per entry: a directory reports
/// `DT_DIR`, a symlink `DT_LNK`, a regular file `DT_REG`. `mini.img` has
/// `EXT4_FEATURE_INCOMPAT_FILETYPE`, so nothing is `DT_UNKNOWN`.
/// The open description a `getdents` call carries. `readdir_dots` takes the
/// `struct file`, not the inode, because Linux `iterate_shared` does — a
/// backend with per-open cursor state (FUSE) needs it.
fn dirfile(inode: &vfs::InodeRef) -> vfs::FileRef {
    vfs::File::new_at(inode.clone(), vfs::Dentry::new_root(inode.clone()),
        vfs::OpenFlags::O_RDONLY, 0, vfs::FileCred::root()).expect("open directory")
}

/// Build the same transition ext4 performs in production: a small linear
/// directory grows until it is converted to an htree. Long names reach the
/// conversion without making this fixture needlessly large.
fn indexed_directory() -> (Arc<ext4::rootfs::Ext4Mount>, vfs::InodeHold,
                            vfs::InodeHold, vfs::FileRef, Vec<String>) {
    let m = ext4::rootfs::Ext4Mount::open(build_disk()).unwrap();
    let st = m.state();
    let root = st.wrap_any_ino(2).expect("root inode");
    let dir = root.mkdir("indexed", 0o755, &vfs::inode_ops::CreateCtx::root()).expect("mkdir");
    root.create_child("indexed-target", 0o644, &vfs::inode_ops::CreateCtx::root())
        .expect("target");
    let raw_dir = st.mount.lookup_path(b"/indexed").expect("raw directory");
    let raw_target = st.mount.lookup_path(b"/indexed-target").expect("raw target");
    let mut names = Vec::new();
    let mut converted_at = None;
    for i in 0..128 {
        let name = format!("entry-{i:03}-{}", "x".repeat(176));
        st.mount.dir_link(raw_dir, name.as_bytes(), raw_target, ext4::dir::DT_REG)
            .expect("link indexed fixture entry");
        st.mount.adjust_nlink(raw_target, 1).expect("target link count");
        names.push(name);
        let indexed = st.mount.read_inode(raw_dir).unwrap().i_flags & ext4::EXT4_INDEX_FL != 0;
        if indexed {
            let first = *converted_at.get_or_insert(i);
            if i >= first + 12 { break; }
        }
    }
    assert!(converted_at.is_some(), "fixture must cross linear-to-htree conversion");
    let file = dirfile(&dir);
    (m, root, dir, file, names)
}

#[test]
fn ext4_reports_the_on_disk_d_type_per_entry() {
    let (_m, _dir, sink) = listing();
    assert_eq!(sink.find("sub").expect("sub").dt, DT_DIR);
    assert_eq!(sink.find("file").expect("file").dt, DT_REG);
    assert_eq!(sink.find("link").expect("link").dt, DT_LNK);
    for r in &sink.recs {
        assert_ne!(r.dt, DT_UNKNOWN, "{}: this image has INCOMPAT_FILETYPE", r.name);
        assert_ne!(r.ino, 0, "{}: d_ino 0 reads as a deleted entry", r.name);
    }
}

/// `getdents` `d_ino` and `stat` `st_ino` must be the SAME number. ext4 wraps
/// every VFS inode number (`ext4_wrap_ino`), so emitting the raw on-disk number
/// from readdir made the two disagree on every entry — `find -inum`,
/// `getcwd(3)`'s `..`-walk fallback and tar/rsync hardlink detection all
/// compare them directly.
#[test]
fn d_ino_matches_the_st_ino_stat_reports() {
    let (_m, dir, sink) = listing();
    for name in ["sub", "file", "link"] {
        let child = dir.lookup(name).expect("lookup");
        assert_eq!(sink.find(name).expect(name).ino, child.ino(),
                   "{name}: getdents d_ino must equal stat st_ino");
    }
    assert_eq!(sink.find(".").expect(".").ino, dir.ino(), "'.' names this directory");
}

/// ext4's own `.`/`..` records are used; the VFS must not prepend a second
/// pair.
#[test]
fn ext4_supplies_its_own_dots_exactly_once() {
    let (_m, dir, sink) = listing();
    assert!(dir.dir_emits_dots(), "ext4 carries dots on disk");
    let names = sink.names();
    assert_eq!(names.iter().filter(|n| *n == ".").count(), 1, "{names:?}");
    assert_eq!(names.iter().filter(|n| *n == "..").count(), 1, "{names:?}");
    assert_eq!(&names[0], ".", "'.' leads the listing");
    assert_eq!(&names[1], "..");
    assert_eq!(sink.find(".").unwrap().dt, DT_DIR);
    assert_eq!(sink.find("..").unwrap().dt, DT_DIR);
}

/// Every record's `d_off` is a resume cookie: seeking to it and re-reading
/// yields exactly the entries after it — no replay, no skip.
#[test]
fn d_off_cookies_resume_at_the_next_entry() {
    let (m, _dir, all) = listing();
    let st = m.state();
    let root = st.wrap_any_ino(2).expect("root");
    let dir = st.lookup_inode_any(b"/dtypes").expect("lookup /dtypes");
    let full = all.names();
    assert!(full.len() >= 5, "dots + three children: {full:?}");

    let cookies: Vec<u64> = all.recs.iter().map(|r| r.next).collect();
    assert!(cookies.windows(2).all(|w| w[0] < w[1]), "cookies increase: {cookies:?}");

    for split in 0..full.len() {
        let mut rest = Sink::new();
        let (r, _) = vfs::readdir_dots(&dirfile(&dir), dir.ino(), root.ino(), all.recs[split].next, &mut rest);
        r.expect("readdir resume");
        assert_eq!(rest.names(), full[split + 1..], "resume from {}", all.recs[split].next);
    }
}

/// Paginating with a buffer that holds two records at a time returns the whole
/// directory exactly once — the `getdents` loop `ls` actually runs.
#[test]
fn paginated_listing_is_complete_and_duplicate_free() {
    let (m, _d, all) = listing();
    let st = m.state();
    let root = st.wrap_any_ino(2).expect("root");
    let dir = st.lookup_inode_any(b"/dtypes").expect("lookup /dtypes");

    let mut seen: Vec<String> = Vec::new();
    let mut pos = 0u64;
    loop {
        let mut page = Sink::capped(2);
        let (r, end) = vfs::readdir_dots(&dirfile(&dir), dir.ino(), root.ino(), pos, &mut page);
        r.expect("readdir page");
        if page.recs.is_empty() { break; }
        seen.extend(page.names());
        assert!(end > pos, "a page that emitted records must advance the cursor");
        pos = end;
    }
    assert_eq!(seen, all.names(), "paginated read equals the single-shot read");
    let mut sorted = seen.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), seen.len(), "no entry twice: {seen:?}");
}

#[test]
fn indexed_readdir_uses_hash_order_and_hash_cookies() {
    let (_m, root, dir, file, expected) = indexed_directory();
    let mut all = Sink::new();
    let (r, end) = vfs::readdir_dots(&file, dir.ino(), root.ino(), 0, &mut all);
    r.expect("indexed readdir");
    assert_eq!(end, 0x7fff_ffff_ffff_ffff, "64-bit htree EOF cookie");
    assert_eq!(&all.names()[..2], &[String::from("."), String::from("..")]);
    assert!(all.recs.iter().map(|entry| entry.next).collect::<Vec<_>>()
        .windows(2).all(|pair| pair[0] <= pair[1]), "hash cookies are ordered");
    let mut actual = all.names()[2..].to_vec();
    actual.sort();
    let mut expected = expected;
    expected.sort();
    assert_eq!(actual, expected, "every indexed leaf entry appears exactly once");
}

#[test]
fn indexed_readdir_paginates_one_open_description_without_replay() {
    let (_m, root, dir, file, expected) = indexed_directory();
    let mut seen = Vec::new();
    let mut pos = 0;
    loop {
        let mut page = Sink::capped(1);
        let (r, end) = vfs::readdir_dots(&file, dir.ino(), root.ino(), pos, &mut page);
        r.expect("indexed page");
        if page.recs.is_empty() {
            assert_eq!(end, 0x7fff_ffff_ffff_ffff);
            break;
        }
        seen.extend(page.names());
        pos = end;
    }
    let mut actual = seen[2..].to_vec();
    actual.sort();
    let mut expected = expected;
    expected.sort();
    assert_eq!(actual, expected);
    assert_eq!(seen.iter().filter(|name| name.as_str() == ".").count(), 1);
    assert_eq!(seen.iter().filter(|name| name.as_str() == "..").count(), 1);
}

#[test]
fn indexed_llseek_uses_hash_space_and_resets_continuation() {
    let (_m, root, dir, file, _expected) = indexed_directory();
    let mut first = Sink::capped(3);
    let (r, cookie) = vfs::readdir_dots(&file, dir.ino(), root.ino(), 0, &mut first);
    r.expect("first indexed page");
    assert_eq!(file.seek(vfs::SeekFrom::Start, 0), Ok(0));
    let mut replay = Sink::capped(3);
    let (r, replay_cookie) = vfs::readdir_dots(&file, dir.ino(), root.ino(), 0, &mut replay);
    r.expect("replay after seek");
    assert_eq!(replay.names(), first.names(), "seek invalidates per-open continuation");
    assert_eq!(replay_cookie, cookie);

    assert_eq!(file.seek(vfs::SeekFrom::Start, cookie as i64), Ok(cookie));
    let mut resumed = Sink::capped(1);
    let (r, _) = vfs::readdir_dots(&file, dir.ino(), root.ino(), cookie, &mut resumed);
    r.expect("resume from hash cookie");
    assert!(!resumed.recs.is_empty());
    assert_eq!(file.seek(vfs::SeekFrom::End, 0), Ok(0x7fff_ffff_ffff_ffff));
    assert_eq!(file.seek(vfs::SeekFrom::Start, -1), Err(vfs::VfsError::Einval));
    assert_eq!(file.seek(vfs::SeekFrom::Data, 0), Err(vfs::VfsError::Einval));
}

/// Without `EXT4_FEATURE_INCOMPAT_FILETYPE` byte 7 is not a type at all, so the
/// honest answer is `DT_UNKNOWN` for every entry rather than a fabricated
/// `DT_REG` that hides subdirectories from `find`.
#[test]
fn a_filetype_less_image_reports_dt_unknown_not_dt_reg() {
    use ext4::dir::dirent_dtype;
    // With the feature: the byte is decoded.
    assert_eq!(dirent_dtype(true, ext4::dir::DT_DIR).raw(), DT_DIR);
    assert_eq!(dirent_dtype(true, ext4::dir::DT_REG).raw(), DT_REG);
    assert_eq!(dirent_dtype(true, ext4::dir::DT_LNK).raw(), DT_LNK);
    // `EXT4_FT_UNKNOWN`, and any out-of-range byte, is DT_UNKNOWN.
    assert_eq!(dirent_dtype(true, 0).raw(), DT_UNKNOWN);
    assert_eq!(dirent_dtype(true, 200).raw(), DT_UNKNOWN);
    // Without the feature, EVERY byte is DT_UNKNOWN — including the values that
    // would otherwise decode to a directory.
    for b in 0u8..=8 {
        assert_eq!(dirent_dtype(false, b).raw(), DT_UNKNOWN,
                   "byte {b} is name_len's high half, not a type");
    }
}

#[test]
fn open_removed_directory_returns_enoent_before_reading_ext4_dots() {
    let m = ext4::rootfs::Ext4Mount::open(build_disk()).unwrap();
    let root = m.state().wrap_any_ino(2).unwrap();
    let ctx = vfs::inode_ops::CreateCtx::root();
    let dir = root.mkdir("removed-dir", 0o755, &ctx).unwrap();
    let held = dirfile(&dir);
    assert!(dir.dir_emits_dots());
    {
        let _parent = root.inode_lock();
        root.rmdir_with_victim("removed-dir", &dir).unwrap();
    }
    let mut sink = Sink::new();
    assert_eq!(vfs::readdir_dots(&held, dir.ino(), root.ino(), 0, &mut sink),
               (Err(vfs::VfsError::Enoent), 0));
    assert!(sink.recs.is_empty());
    let path = vfs::VfsPath::from_file(&held);
    assert_eq!(vfs::vfs_create_at(&path, "new", 0o600, &ctx).err(), Some(vfs::VfsError::Enoent));
}
