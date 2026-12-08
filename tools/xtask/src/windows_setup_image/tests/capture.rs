use super::*;
use std::process::Command;

struct Scratch(PathBuf);
impl Drop for Scratch { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

/// A tree with every entry kind the capture recreates, archived by the host
/// `tar` in `format` with root ownership.
fn archive(format: &str) -> (Scratch, PathBuf) {
    let dir = std::env::temp_dir().join(format!("xtask-capture-{format}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let tree = dir.join("tree/windows/c");
    let long = "a-component-long-enough-that-the-whole-path-passes-one-hundred-bytes-of-header-name";
    fs::create_dir_all(tree.join("Program Files").join(long)).unwrap();
    fs::write(tree.join("Program Files").join(long).join("module.dll"), b"MZ module bytes").unwrap();
    fs::write(tree.join("win.ini"), b"[windows]\n").unwrap();
    fs::hard_link(tree.join("win.ini"), tree.join("system.ini")).unwrap();
    std::os::unix::fs::symlink("/root/Desktop", tree.join("Desktop")).unwrap();
    let tar = dir.join("capture.tar");
    let status = Command::new("tar").args(["--create", "--numeric-owner", "--owner=0", "--group=0", "--mode=go-w", &format!("--format={format}"), "--file"])
        .arg(&tar).arg("--directory").arg(dir.join("tree")).arg("windows/c").status().unwrap();
    assert!(status.success());
    (Scratch(dir), tar)
}

fn check(format: &str) {
    let (scratch, tar) = archive(format);
    let contents = scratch.0.join("contents");
    let (commands, count) = plan(&tar, &contents).unwrap();
    assert_eq!(count, 7, "{commands}");
    let long = "/windows/c/Program Files/a-component-long-enough-that-the-whole-path-passes-one-hundred-bytes-of-header-name";
    assert!(commands.contains(&format!("mkdir \"{long}\"\n")), "{commands}");
    let module = format!("{long}/module.dll");
    let line = commands.lines().find(|line| line.starts_with("write ") && line.ends_with(&format!("\"{module}\""))).unwrap();
    let host = line.split('"').nth(1).unwrap();
    assert_eq!(fs::read(host).unwrap(), b"MZ module bytes");
    assert!(commands.contains(&format!("sif \"{module}\" mode 0100644\nsif \"{module}\" uid 0\nsif \"{module}\" gid 0\n")));
    assert!(commands.contains("rm \"/windows/c/Desktop\"\nsymlink \"/windows/c/Desktop\" \"/root/Desktop\"\n"));
    let copy = commands.lines().find(|line| line.starts_with("write ") && line.ends_with("\"/windows/c/system.ini\"")).unwrap();
    assert_eq!(fs::read(copy.split('"').nth(1).unwrap()).unwrap(), b"[windows]\n", "a hard link is written as a copy");
    assert!(commands.contains("sif \"/windows/c\" mode 040755\n"));
}

#[test]
fn a_gnu_archive_recreates_every_entry() { check("gnu"); }

#[test]
fn a_posix_archive_recreates_every_entry() { check("posix"); }
