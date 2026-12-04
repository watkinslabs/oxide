//! Shared syscall observations for ext4 publication and lifetime.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use support::{line, report, Verdict};

const PROBE: &str = "filesystem_publication";
const EXT4_MAGIC: u64 = 0xef53;
const RENAME_EXCHANGE: u32 = 2;

struct Scratch(PathBuf);

impl Scratch {
    fn new(parent: &Path) -> io::Result<Self> {
        let path = parent.join(format!("oxide-publication-{}", std::process::id()));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

fn fs_magic(path: &Path) -> io::Result<u64> {
    let path = c_path(path)?;
    // SAFETY: zeroed statfs is writable and path is a live NUL-terminated string.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers remain valid for the complete statfs call.
    if unsafe { libc::statfs(path.as_ptr(), &mut stat) } != 0 { return Err(io::Error::last_os_error()); }
    Ok(stat.f_type as u64)
}

fn block_size(path: &Path) -> io::Result<usize> {
    let path = c_path(path)?;
    // SAFETY: zeroed statvfs is writable and path is a live NUL-terminated string.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers remain valid for the complete statvfs call.
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 { return Err(io::Error::last_os_error()); }
    usize::try_from(stat.f_bsize).map_err(|_| io::Error::from_raw_os_error(libc::EOVERFLOW))
}

fn durable_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create(true).truncate(true).open(path)?;
    file.write_all(data)?;
    file.sync_all()
}

fn append_and_replacement(base: &Path) -> io::Result<()> {
    let path = base.join("append");
    let size = block_size(base)?;
    let mut expected = Vec::new();
    let mut file = OpenOptions::new().write(true).create(true).truncate(true).open(&path)?;
    for index in 0..5u8 {
        let data = vec![index + 1; size];
        file.write_all(&data)?;
        file.sync_all()?;
        expected.extend_from_slice(&data);
    }
    drop(file);
    let mut actual = Vec::new();
    File::open(&path)?.read_to_end(&mut actual)?;
    if actual != expected { return Err(io::Error::from_raw_os_error(libc::EIO)); }

    let old = base.join("old");
    let incoming = base.join("incoming");
    durable_file(&old, b"old-owner")?;
    durable_file(&incoming, b"new-owner")?;
    let mut retained = File::open(&old)?;
    fs::rename(&incoming, &old)?;
    let mut old_data = Vec::new();
    retained.read_to_end(&mut old_data)?;
    if old_data != b"old-owner" || retained.metadata()?.nlink() != 0 {
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    let mut new_data = Vec::new();
    File::open(&old)?.read_to_end(&mut new_data)?;
    if new_data != b"new-owner" { return Err(io::Error::from_raw_os_error(libc::EIO)); }
    Ok(())
}

fn set_xattr(path: &Path, name: &str, value: &[u8]) -> io::Result<()> {
    let path = c_path(path)?;
    let name = CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: path, name, and value remain live and sized for the complete call.
    if unsafe { libc::setxattr(path.as_ptr(), name.as_ptr(), value.as_ptr().cast(), value.len(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn get_xattr(path: &Path, name: &str) -> io::Result<Vec<u8>> {
    let path = c_path(path)?;
    let name = CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: path and name remain live; null value requests the exact size.
    let len = unsafe { libc::getxattr(path.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
    if len < 0 { return Err(io::Error::last_os_error()); }
    let mut value = vec![0u8; len as usize];
    // SAFETY: value exposes exactly len writable bytes for this attribute read.
    let got = unsafe { libc::getxattr(path.as_ptr(), name.as_ptr(), value.as_mut_ptr().cast(), value.len()) };
    if got != len { return Err(io::Error::last_os_error()); }
    Ok(value)
}

fn remove_xattr(path: &Path, name: &str) -> io::Result<()> {
    let path = c_path(path)?;
    let name = CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: path and name remain live for the complete removexattr call.
    if unsafe { libc::removexattr(path.as_ptr(), name.as_ptr()) } != 0 { return Err(io::Error::last_os_error()); }
    Ok(())
}

fn list_xattrs(path: &Path) -> io::Result<Vec<String>> {
    let path = c_path(path)?;
    // SAFETY: path remains live; null list requests the exact byte count.
    let len = unsafe { libc::listxattr(path.as_ptr(), std::ptr::null_mut(), 0) };
    if len < 0 { return Err(io::Error::last_os_error()); }
    let mut list = vec![0u8; len as usize];
    // SAFETY: list exposes exactly len writable bytes for the attribute names.
    let got = unsafe { libc::listxattr(path.as_ptr(), list.as_mut_ptr().cast(), list.len()) };
    if got != len { return Err(io::Error::last_os_error()); }
    Ok(list.split(|byte| *byte == 0).filter(|name| !name.is_empty())
        .map(|name| String::from_utf8_lossy(name).into_owned()).collect())
}

fn concurrent_attributes(base: &Path) -> io::Result<()> {
    let path = base.join("attributes");
    durable_file(&path, b"xattr-owner")?;
    for generation in 0..8u8 {
        let barrier = Arc::new(Barrier::new(4));
        let mut workers = Vec::new();
        for index in 0..4u8 {
            let path = path.clone();
            let barrier = barrier.clone();
            workers.push(std::thread::spawn(move || {
                barrier.wait();
                set_xattr(&path, &format!("user.oxide.{index}"), &[generation, index].repeat(64))
            }));
        }
        for worker in workers {
            worker.join().map_err(|_| io::Error::from_raw_os_error(libc::EIO))??;
        }
        for index in 0..4u8 {
            if get_xattr(&path, &format!("user.oxide.{index}"))? != [generation, index].repeat(64) {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
        }
    }
    File::open(&path)?.sync_all()?;
    for index in 0..4u8 { remove_xattr(&path, &format!("user.oxide.{index}"))?; }
    if list_xattrs(&path)?.iter().any(|name| name.starts_with("user.oxide.")) {
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    Ok(())
}

fn directory_exchange(base: &Path) -> io::Result<()> {
    let left = base.join("left");
    let right = base.join("right");
    fs::create_dir(&left)?;
    fs::create_dir(&right)?;
    let directory = left.join("directory");
    let file = right.join("file");
    fs::create_dir(&directory)?;
    durable_file(&directory.join("child"), b"directory-owner")?;
    durable_file(&file, b"file-owner")?;
    let before = (fs::metadata(&left)?.nlink(), fs::metadata(&right)?.nlink());
    let directory_c = c_path(&directory)?;
    let file_c = c_path(&file)?;
    // SAFETY: both path strings remain live and AT_FDCWD selects their absolute paths.
    if unsafe { libc::renameat2(libc::AT_FDCWD, directory_c.as_ptr(), libc::AT_FDCWD, file_c.as_ptr(), RENAME_EXCHANGE) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if directory.is_dir() || !file.is_dir() || fs::metadata(&left)?.nlink() != before.0 - 1
        || fs::metadata(&right)?.nlink() != before.1 + 1
        || fs::metadata(file.join(".."))?.ino() != fs::metadata(&right)?.ino() {
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    let mut child = Vec::new();
    File::open(file.join("child"))?.read_to_end(&mut child)?;
    let mut exchanged = Vec::new();
    File::open(directory)?.read_to_end(&mut exchanged)?;
    if child != b"directory-owner" || exchanged != b"file-owner" {
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    Ok(())
}

fn run(parent: &Path) -> Verdict {
    let scratch = match Scratch::new(parent) {
        Ok(scratch) => scratch,
        Err(error) => return Verdict::Fail(format!("scratch errno={}", error.raw_os_error().unwrap_or(libc::EIO))),
    };
    for (name, case) in [
        ("append_and_replacement", append_and_replacement as fn(&Path) -> io::Result<()>),
        ("concurrent_attributes", concurrent_attributes),
        ("directory_exchange", directory_exchange),
    ] {
        let path = scratch.0.join(name);
        if let Err(error) = fs::create_dir(&path).and_then(|_| case(&path)) {
            return Verdict::Fail(format!("{name} errno={}", error.raw_os_error().unwrap_or(libc::EIO)));
        }
    }
    if let Err(error) = File::open(&scratch.0).and_then(|directory| directory.sync_all()) {
        return Verdict::Fail(format!("directory-fsync errno={}", error.raw_os_error().unwrap_or(libc::EIO)));
    }
    Verdict::Pass("append-replace xattr-concurrency directory-exchange".into())
}

fn main() -> std::process::ExitCode {
    let mut directory = PathBuf::from("/var/tmp");
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--directory" {
            let Some(value) = args.next() else { return report(PROBE, Verdict::Fail("missing directory".into())); };
            directory = value.into();
        } else { return report(PROBE, Verdict::Fail("unknown argument".into())); }
    }
    match fs_magic(&directory) {
        Ok(EXT4_MAGIC) => report(PROBE, run(&directory)),
        Ok(magic) => { line(&format!("{PROBE}: SKIP filesystem_magic=0x{magic:x}")); std::process::ExitCode::from(77) }
        Err(error) => report(PROBE, Verdict::Fail(format!("statfs errno={}", error.raw_os_error().unwrap_or(libc::EIO)))),
    }
}
