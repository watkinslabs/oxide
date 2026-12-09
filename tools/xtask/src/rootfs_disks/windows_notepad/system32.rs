//! Machine `system32` (`31x§2`): a real root-owned directory holding a copy
//! of every runtime module, the tree the setup install's wildcard copy
//! leaves. The kernel lays out the runtime module for any runtime-marked file
//! there (`31p§3`), so a copy never shadows the runtime and the install can
//! rewrite it without reaching the runtime directory. A module an
//! application installs into the system folder is that application's file:
//! the system folder holds no runtime copy of it.
use std::fs;
use std::path::Path;
use std::process::Command;

use super::catalog::parse_listing;
use super::tree::Tree;

pub(super) const SYSTEM32: &str = winlayout::SYSTEM32;
/// The machine directory's administrators grant (`31x§2`): root-owned,
/// group `wheel`, group-writable, setgid and sticky, as machine setup leaves it.
pub(super) const DIR_MODE: u32 = 0o3775;
pub(super) const DIR_GID: u32 = 10;
const FILE_MODE: u32 = 0o644;
/// An image the exec door runs carries the execute bit (`31e§1`).
const EXE_MODE: u32 = 0o755;

/// Add the directory and a copy of each module in host catalog `catalog`
/// except the `owned` names; return the modules added. # C: O(catalog)
pub(super) fn add(tree: &mut Tree, catalog: &Path, owned: &[String]) -> Result<Vec<String>, u8> {
    let mut names: Vec<String> = fs::read_dir(catalog).map_err(|_| { eprintln!("xtask windows-runtime: no catalog at {}", catalog.display()); 2u8 })?
        .filter_map(|entry| entry.ok()).filter(|entry| entry.file_type().map(|kind| kind.is_file()).unwrap_or(false))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| !owned.iter().any(|own| own.eq_ignore_ascii_case(name))).collect();
    names.sort();
    if names.is_empty() { eprintln!("xtask windows-runtime: {} holds no runtime modules", catalog.display()); return Err(2); }
    tree.dir(SYSTEM32, DIR_MODE, DIR_GID);
    for name in &names { tree.file(&format!("{SYSTEM32}/{name}"), catalog.join(name), file_mode(name)); }
    Ok(names)
}

/// Mode of one staged module: executables run, libraries do not. # C: O(name)
pub(super) fn file_mode(name: &str) -> u32 {
    if name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(".exe") { EXE_MODE } else { FILE_MODE }
}

/// Whether `image`'s system folder is a directory holding every one of `names`. # C: O(directory)
pub(super) fn verify(image: &Path, names: &[String]) -> Result<(), u8> {
    let directory = debugfs_output(image, &format!("stat {SYSTEM32}")).is_some_and(|text| text.contains("Type: directory"));
    let staged = debugfs_output(image, &format!("ls -p {SYSTEM32}")).map(|text| parse_listing(&text)).unwrap_or_default();
    if !directory || names.iter().any(|name| !staged.contains(name)) {
        eprintln!("xtask rootfs: {SYSTEM32} is not a directory holding every runtime module");
        return Err(2);
    }
    Ok(())
}

fn debugfs_output(image: &Path, request: &str) -> Option<String> {
    let output = Command::new("debugfs").args(["-R", request]).arg(image).output().ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn catalog(dir: &Path) -> PathBuf {
        let catalog = dir.join("x86_64-windows");
        fs::create_dir_all(&catalog).unwrap();
        for name in ["kernel32.dll", "notepad.exe", "d3d9.dll"] { fs::write(catalog.join(name), b"MZ runtime module").unwrap(); }
        catalog
    }

    #[test]
    fn the_directory_is_root_owned_wheel_and_precedes_every_copy() {
        let dir = std::env::temp_dir().join(format!("oxide-system32-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut tree = Tree::default();
        let names = add(&mut tree, &catalog(&dir), &["D3D9.dll".to_string()]).unwrap();
        assert_eq!(names, ["kernel32.dll", "notepad.exe"], "an application's own system-folder module gets no runtime copy");
        assert_eq!((tree.nodes[0].path.as_str(), tree.nodes[0].mode, tree.nodes[0].gid), (SYSTEM32, 0o3775, 10));
        assert_eq!(tree.get(&format!("{SYSTEM32}/notepad.exe")).unwrap().mode, 0o755);
        assert_eq!(tree.get(&format!("{SYSTEM32}/kernel32.dll")).unwrap().mode, 0o644);
        let script = tree.script();
        let at = |line: &str| script.lines().position(|l| l == line).unwrap_or_else(|| panic!("missing {line}"));
        // A link where the directory belongs goes before anything is written through the path.
        assert!(at(&format!("rm \"{SYSTEM32}\"")) < at(&format!("mkdir \"{SYSTEM32}\"")));
        assert!(at(&format!("sif \"{SYSTEM32}\" mode 043775")) < at(&format!("rm \"{SYSTEM32}/kernel32.dll\"")));
        assert!(script.contains(&format!("sif \"{SYSTEM32}\" gid 10\n")));
        assert!(!script.contains("symlink"), "system32 must never again be a link to the runtime directory");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn staging_into_an_image_replaces_a_link_and_leaves_the_runtime_intact() {
        let dir = std::env::temp_dir().join(format!("oxide-system32-image-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir); fs::create_dir_all(&dir).unwrap();
        let catalog = catalog(&dir);
        let image = dir.join("root.img");
        fs::File::create(&image).unwrap().set_len(16 * 1024 * 1024).unwrap();
        assert!(Command::new("mkfs.ext4").args(["-q", "-F"]).arg(&image).status().unwrap().success());
        let runtime = "/usr/local/lib/oxide/windows/x86_64-windows";
        let mut seed = String::new();
        for path in ["/usr", "/usr/local", "/usr/local/lib", "/usr/local/lib/oxide", "/usr/local/lib/oxide/windows", runtime, "/windows", "/windows/c", "/windows/c/windows"] { seed.push_str(&format!("mkdir {path}\n")); }
        seed.push_str(&format!("write {} {runtime}/kernel32.dll\nsymlink {SYSTEM32} {runtime}\n", catalog.join("kernel32.dll").display()));
        let run = |text: &str| { let script = dir.join("request.debugfs"); fs::write(&script, text).unwrap(); assert!(Command::new("debugfs").arg("-w").arg("-f").arg(&script).arg(&image).output().unwrap().status.success()); };
        run(&seed);
        let mut tree = Tree::default();
        let names = add(&mut tree, &catalog, &[]).unwrap();
        for _ in 0..2 {
            run(&tree.script());
            verify(&image, &names).unwrap();
            let stat = debugfs_output(&image, &format!("stat {SYSTEM32}")).unwrap();
            assert!(stat.contains("Mode:  03775") && stat.contains("User:     0   Group:    10"), "{stat}");
            // The runtime directory still holds its module: nothing reached it through the old link.
            assert!(parse_listing(&debugfs_output(&image, &format!("ls -p {runtime}")).unwrap()) == ["kernel32.dll"]);
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
