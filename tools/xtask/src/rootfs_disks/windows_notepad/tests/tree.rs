//! One tree, three writers: each writer carries every node with its mode and
//! group, and the debugfs and host writers produce the same layout.
use super::*;
use std::process::Command;

fn fixture(dir: &Path) -> Tree {
    let source = dir.join("module.dll");
    fs::write(&source, b"MZ module").unwrap();
    let mut tree = Tree::default();
    tree.dir("/windows", 0o755, 0);
    tree.dir("/windows/sys", 0o3775, 10);
    tree.file("/windows/sys/module.dll", source.clone(), 0o644);
    tree.file("/usr/lib/systemd/system/a.service", source.clone(), 0o644);
    tree.file("/etc/xdg/mimeapps.list", source, 0o644);
    tree.link("/windows/z", "/");
    tree
}

#[test]
fn the_file_list_carries_every_node_with_its_attributes() {
    let dir = std::env::temp_dir().join(format!("oxide-tree-list-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir); fs::create_dir_all(&dir).unwrap();
    let list = fixture(&dir).rpm_files().unwrap();
    assert_eq!(list, "%dir %attr(755,root,root) \"/windows\"\n%dir %attr(3775,root,wheel) \"/windows/sys\"\n\
        %attr(644,root,root) \"/windows/sys/module.dll\"\n%attr(644,root,root) \"/usr/lib/systemd/system/a.service\"\n\
        %config(noreplace) %attr(644,root,root) \"/etc/xdg/mimeapps.list\"\n\"/windows/z\"\n");
    let mut bad = Tree::default();
    bad.dir("/x", 0o755, 1000);
    assert!(bad.rpm_files().is_err(), "a group the list cannot name is refused");
    let mut glob = Tree::default();
    glob.dir("/x[1]", 0o755, 0);
    assert!(glob.rpm_files().is_err(), "a path the file list would expand is refused");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn debugfs_and_host_writers_lay_out_the_same_tree() {
    let dir = std::env::temp_dir().join(format!("oxide-tree-write-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir); fs::create_dir_all(&dir).unwrap();
    let tree = fixture(&dir);
    let host = dir.join("root");
    tree.export(&host).unwrap();
    assert_eq!(fs::metadata(host.join("windows/sys")).unwrap().permissions().mode() & 0o7777, 0o3775);
    assert_eq!(fs::read(host.join("windows/sys/module.dll")).unwrap(), b"MZ module");
    assert_eq!(fs::read_link(host.join("windows/z")).unwrap(), Path::new("/"));
    let image = dir.join("root.img");
    fs::File::create(&image).unwrap().set_len(16 * 1024 * 1024).unwrap();
    assert!(Command::new("mkfs.ext4").args(["-q", "-F"]).arg(&image).status().unwrap().success());
    let script = dir.join("tree.debugfs");
    fs::write(&script, tree.script()).unwrap();
    for _ in 0..2 {
        assert!(Command::new("debugfs").arg("-w").arg("-f").arg(&script).arg(&image).output().unwrap().status.success());
        let stat = |path: &str| String::from_utf8_lossy(&Command::new("debugfs").args(["-R", &format!("stat {path}")]).arg(&image).output().unwrap().stdout).into_owned();
        let sys = stat("/windows/sys");
        assert!(sys.contains("Type: directory") && sys.contains("Mode:  03775") && sys.contains("Group:    10"), "{sys}");
        // An unowned parent is created for the file beneath it.
        assert!(stat("/usr/lib/systemd/system/a.service").contains("Type: regular"));
        assert!(stat("/windows/z").contains("Type: symlink"));
    }
    fs::remove_dir_all(&dir).unwrap();
}
