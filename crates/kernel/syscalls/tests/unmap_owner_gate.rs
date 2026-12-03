//! User-mapping removal owner gate (KI-1364): removing a range from a live
//! address space must tear down its page-table leaves with the VMAs. The
//! VMM's VMA-only `munmap` leaves leaves and their frames mapped, so the next
//! mapping placed at that address reads the dead mapping's pages without a
//! fault. Every NT and exec caller goes through `nt_unmap::unmap_range`, whose
//! kernel arm is the PMM zap-and-detach; only its hosted arm may name the VMA
//! primitive. Scans production source with `//` comments removed.
use std::{fs, path::{Path, PathBuf}};

/// Source trees whose callers remove user mappings.
const TREES: &[&str] = &["src", "../exec/src"];
/// The one file allowed to call the VMA-only primitive: the owner's hosted arm.
const OWNER: &str = "nt_unmap.rs";

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() { if name != "tests" { files(&path, out); } }
        else if name.ends_with(".rs") && !name.starts_with("tests") && !name.ends_with("_tests.rs") { out.push(path); }
    }
}

/// Every `.munmap(` call outside the owner under `root`, as `path:line`.
fn violations(root: &Path) -> Vec<String> {
    let mut paths = Vec::new();
    files(root, &mut paths);
    let mut all = Vec::new();
    for path in paths {
        if path.file_name().is_some_and(|n| n == OWNER) { continue; }
        for (n, line) in fs::read_to_string(&path).unwrap().lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains(".munmap(") { all.push(format!("{}:{}", path.display(), n + 1)); }
        }
    }
    all
}

#[test]
fn every_user_unmap_goes_through_the_page_table_owner() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    for tree in TREES {
        let root = base.join(tree);
        assert!(root.is_dir(), "scanned tree missing");
        found.extend(violations(&root));
    }
    assert!(found.is_empty(), "VMA-only munmap outside the page-table owner: {found:?}");
}

#[test]
fn the_scan_sees_a_planted_call() {
    let dir = std::env::temp_dir().join(format!("unmap-owner-gate-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("planted.rs"), "fn f(mm: &M) { let _ = mm.munmap(a, b); // mm.munmap( in a comment\n}\n").unwrap();
    fs::write(dir.join(OWNER), "fn g(as_: &M) { as_.munmap(a, b) }\n").unwrap();
    fs::write(dir.join("commented.rs"), "// let _ = mm.munmap(a, b);\n").unwrap();
    let found = violations(&dir);
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].ends_with("planted.rs:1"));
}
