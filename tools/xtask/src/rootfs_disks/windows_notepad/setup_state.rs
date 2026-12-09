//! The machine state a completed machine setup leaves (`31x§2`): the system
//! drive and the machine configuration directory, read out of a root image
//! that `windows_setup_image` set up and merged into the runtime tree. An
//! image carrying it boots set up: the per-boot installer finds its record
//! current and installs nothing. Applications' own files stay theirs: their
//! install directories and system-folder modules are left out, as are the
//! registry services' lock files.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::tree::{Kind, Node, Tree};

/// Setup outputs, as `windows_setup_image` captures them.
pub(super) const ROOTS: [&str; 2] = [winlayout::DOS_DRIVE_C, winlayout::MACHINE_CONFIG_DIR];
/// A registry service's store lock, held only while it runs.
const LOCK_SUFFIX: &str = ".oxide-registry.lock";
const TYPE_MASK: u32 = 0o170000;
const DIR_TYPE: u32 = 0o040000;
const FILE_TYPE: u32 = 0o100000;
const LINK_TYPE: u32 = 0o120000;

/// One `ls -p` record: `(name, mode with type, uid, gid)`. # C: O(line)
pub(super) fn parse_record(line: &str) -> Option<(String, u32, u32, u32)> {
    let fields: Vec<&str> = line.split('/').collect();
    if fields.len() < 7 || !fields[0].is_empty() { return None; }
    let name = fields[5];
    if name.is_empty() || name == "." || name == ".." { return None; }
    Some((name.to_string(), u32::from_str_radix(fields[2], 8).ok()?, fields[3].parse().ok()?, fields[4].parse().ok()?))
}

/// Whether setup-state path `path` is left out of the layout. # C: O(excluded)
pub(super) fn excluded(path: &str, app_dirs: &[String], owned_modules: &[String]) -> bool {
    if path.ends_with(LOCK_SUFFIX) { return true; }
    if app_dirs.iter().any(|dir| path == dir || path.starts_with(&format!("{dir}/"))) { return true; }
    path.strip_prefix(&format!("{}/", winlayout::SYSTEM32)).is_some_and(|name| owned_modules.iter().any(|own| own.eq_ignore_ascii_case(name)))
}

/// `ls -p` every directory in `dirs` in one debugfs run; each directory's records. # C: O(entries)
fn list(image: &Path, dirs: &[String], work: &Path) -> Result<Vec<(String, Vec<(String, u32, u32, u32)>)>, u8> {
    let script = work.join("list.debugfs");
    fs::write(&script, dirs.iter().map(|dir| format!("ls -p \"{dir}\"\n")).collect::<String>()).map_err(|_| 1u8)?;
    let output = Command::new("debugfs").arg("-f").arg(&script).arg(image).stderr(Stdio::piped()).output().map_err(|_| 1u8)?;
    let text = String::from_utf8_lossy(&output.stdout);
    let mut out: Vec<(String, Vec<(String, u32, u32, u32)>)> = Vec::new();
    for line in text.lines() {
        if let Some(dir) = line.strip_prefix("debugfs: ls -p ") { out.push((dir.trim_matches('"').to_string(), Vec::new())); continue; }
        if let (Some(last), Some(record)) = (out.last_mut(), parse_record(line)) { last.1.push(record); }
    }
    if out.len() != dirs.len() { eprintln!("xtask windows-runtime: listed {} of {} setup directories in {}", out.len(), dirs.len(), image.display()); return Err(2); }
    Ok(out)
}

/// Merge the setup state of set-up root image `image` into `tree`; the
/// record must be the install of `inf_mtime`. Returns the nodes merged.
/// # C: O(setup state bytes)
pub(super) fn merge(tree: &mut Tree, image: &Path, inf_mtime: u64, app_dirs: &[String], owned_modules: &[String], work: &Path) -> Result<usize, u8> {
    let _ = fs::remove_dir_all(work);
    fs::create_dir_all(work).map_err(|_| 1u8)?;
    for root in ROOTS {
        let into = work.join("content").join(root.trim_start_matches('/'));
        let parent = into.parent().ok_or(2u8)?;
        fs::create_dir_all(parent).map_err(|_| 1u8)?;
        let status = Command::new("debugfs").args(["-R", &format!("rdump \"{root}\" \"{}\"", parent.display())]).arg(image).stdout(Stdio::null()).stderr(Stdio::null()).status();
        if !matches!(status, Ok(status) if status.success()) || !into.is_dir() { eprintln!("xtask windows-runtime: {root} not readable from {}", image.display()); return Err(2); }
    }
    let record = fs::read_to_string(work.join("content").join(winlayout::MACHINE_CONFIG_DIR.trim_start_matches('/')).join(crate::windows_setup_image::record::RECORD)).ok();
    if !crate::windows_setup_image::record::current(record.as_deref(), inf_mtime) {
        eprintln!("xtask windows-runtime: {} is not set up for this runtime's wine.inf (record {:?}, mtime {inf_mtime})", image.display(), record.as_deref().map(str::trim));
        return Err(2);
    }
    let mut merged = 0usize;
    let mut level: Vec<String> = ROOTS.iter().map(|root| root.to_string()).collect();
    while !level.is_empty() {
        let mut next = Vec::new();
        for (dir, records) in list(image, &level, work)? {
            for (name, mode, uid, gid) in records {
                let path = format!("{dir}/{name}");
                if excluded(&path, app_dirs, owned_modules) { continue; }
                if uid != 0 { eprintln!("xtask windows-runtime: setup left {path} owned by uid {uid}"); return Err(2); }
                let host: PathBuf = work.join("content").join(path.trim_start_matches('/'));
                let kind = match mode & TYPE_MASK {
                    DIR_TYPE => { next.push(path.clone()); Kind::Dir }
                    FILE_TYPE => Kind::File(host),
                    LINK_TYPE => Kind::Link(fs::read_link(&host).map_err(|_| 2u8)?.to_string_lossy().into_owned()),
                    other => { eprintln!("xtask windows-runtime: setup left {path} of type {other:o}"); return Err(2); }
                };
                tree.put(Node { path, kind, mode: mode & 0o7777, gid });
                merged += 1;
            }
        }
        level = next;
    }
    Ok(merged)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_parse_and_lock_files_and_application_files_stay_out() {
        assert_eq!(parse_record("/14/100644/0/10/f (x)/1/"), Some(("f (x)".into(), 0o100644, 0, 10)));
        assert_eq!(parse_record("/13/040755/0/0/.//"), None);
        assert_eq!(parse_record("debugfs: ls -p /"), None);
        let apps = vec!["/windows/c/Program Files/DOOM Retro".to_string()];
        let owned = vec!["d3d9.dll".to_string()];
        assert!(excluded("/var/lib/oxide/windows/machine.oxide-registry.lock", &apps, &owned));
        assert!(excluded("/windows/c/Program Files/DOOM Retro", &apps, &owned) && excluded("/windows/c/Program Files/DOOM Retro/doomretro.exe", &apps, &owned));
        assert!(!excluded("/windows/c/Program Files/DOOM Retro Extra", &apps, &owned));
        assert!(excluded("/windows/c/windows/system32/D3D9.dll", &apps, &owned));
        assert!(!excluded("/windows/c/windows/system32/drivers/d3d9.dll", &apps, &owned));
        assert!(!excluded("/var/lib/oxide/windows/machine.db", &apps, &owned));
    }

    /// A set-up image merges into the tree, replacing the copy setup rewrote;
    /// an image whose record is not this runtime's install is refused.
    #[test]
    fn a_set_up_image_merges_and_a_stale_record_is_refused() {
        let dir = std::env::temp_dir().join(format!("oxide-setup-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir); fs::create_dir_all(&dir).unwrap();
        let image = dir.join("root.img");
        fs::File::create(&image).unwrap().set_len(16 * 1024 * 1024).unwrap();
        assert!(Command::new("mkfs.ext4").args(["-q", "-F"]).arg(&image).status().unwrap().success());
        let (record, module) = (dir.join("record"), dir.join("module"));
        fs::write(&record, "1800000000\n").unwrap();
        fs::write(&module, b"MZ set up").unwrap();
        let mut seed = String::new();
        for path in ["/windows", "/windows/c", "/windows/c/windows", "/windows/c/windows/system32", "/windows/c/Program Files", "/windows/c/Program Files/Game", "/var", "/var/lib", "/var/lib/oxide", "/var/lib/oxide/windows"] { seed.push_str(&format!("mkdir \"{path}\"\n")); }
        seed.push_str(&format!("sif /windows/c/windows/system32 gid 10\nwrite {} /var/lib/oxide/windows/.update-timestamp\n", record.display()));
        for path in ["/windows/c/windows/system32/kernel32.dll", "/windows/c/Program Files/Game/game.exe", "/var/lib/oxide/windows/machine.oxide-registry.lock", "/var/lib/oxide/windows/machine.db"] { seed.push_str(&format!("write {} \"{path}\"\n", module.display())); }
        let script = dir.join("seed.debugfs");
        fs::write(&script, seed).unwrap();
        assert!(Command::new("debugfs").arg("-w").arg("-f").arg(&script).arg(&image).output().unwrap().status.success());
        let mut tree = Tree::default();
        tree.file("/windows/c/windows/system32/kernel32.dll", dir.join("stale"), 0o644);
        let apps = vec!["/windows/c/Program Files/Game".to_string()];
        assert_eq!(merge(&mut tree, &image, 1_799_999_999, &apps, &[], &dir.join("work")), Err(2), "a record of another wine.inf is refused");
        merge(&mut tree, &image, 1_800_000_000, &apps, &[], &dir.join("work")).unwrap();
        let kernel32 = tree.get("/windows/c/windows/system32/kernel32.dll").unwrap();
        assert!(matches!(&kernel32.kind, Kind::File(host) if fs::read(host).unwrap() == b"MZ set up"), "setup's copy replaces the staged one");
        assert_eq!(tree.nodes.iter().filter(|node| node.path == "/windows/c/windows/system32/kernel32.dll").count(), 1);
        assert_eq!(tree.get("/windows/c/windows/system32").unwrap().gid, 10);
        assert!(tree.get("/var/lib/oxide/windows/machine.db").is_some() && tree.get("/var/lib/oxide/windows/.update-timestamp").is_some());
        assert!(tree.get("/var/lib/oxide/windows/machine.oxide-registry.lock").is_none());
        assert!(tree.get("/windows/c/Program Files").is_some() && tree.get("/windows/c/Program Files/Game").is_none());
        fs::remove_dir_all(&dir).unwrap();
    }
}
