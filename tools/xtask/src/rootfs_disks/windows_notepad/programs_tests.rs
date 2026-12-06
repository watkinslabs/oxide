use super::*;

fn mkfs(dir: &Path) -> PathBuf {
    let image = dir.join("root.img");
    fs::File::create(&image).unwrap().set_len(16 * 1024 * 1024).unwrap();
    assert!(Command::new("mkfs.ext4").args(["-q", "-F"]).arg(&image).status().unwrap().success());
    image
}

fn stat(image: &Path, path: &str) -> String {
    String::from_utf8_lossy(&Command::new("debugfs").arg("-R").arg(format!("stat \"{path}\"")).arg(image).output().unwrap().stdout).into_owned()
}

/// Each program has its build script in the tree, installs under
/// `C:\Program Files` and gets an entry that runs its own installed file.
#[test]
fn each_program_builds_from_the_tree_and_runs_its_installed_file() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for &(id, name, script, program, install, categories) in PROGRAMS {
        assert!(root.join(script).is_file(), "{script}");
        assert!(install.starts_with(r"C:\Program Files\") && program.ends_with(".exe"), "{install} {program}");
        let app = app(id, name, program, install, categories);
        let (file, text) = desktop_entry(&app, &app.entries[0]);
        assert_eq!(file, format!("oxide-{id}-{}.desktop", program.trim_end_matches(".exe")));
        assert!(text.contains(&format!("\nExec=\"{}/{program}\"\n", drive_path(install).unwrap())), "{text}");
        assert!(text.contains(&format!("\nName={name}\n")) && text.contains(&format!("\nCategories={categories}\n")), "{text}");
    }
    assert_eq!(PROGRAMS.iter().map(|row| row.0).collect::<Vec<_>>(), ["d3d12clear"]);
}

/// A built program installs root-owned and executable with its built bytes;
/// a script that fails to build fails the staging.
#[test]
fn built_program_installs_executable_and_a_failed_build_fails() {
    let dir = std::env::temp_dir().join(format!("oxide-programs-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("good.sh"), "printf 'MZ fixture program' > \"$1\"\n").unwrap();
    fs::write(dir.join("bad.sh"), "exit 1\n").unwrap();
    let image = mkfs(&dir);
    let rows = [("fixture", "Fixture Test", "good.sh", "fixture.exe", r"C:\Program Files\Fixture Test", "Game;")];
    let staged = stage_from(&image, &rows, &dir, &mut Theme::at(dir.join("theme"), vec![48])).unwrap();
    assert_eq!(staged.desktops.iter().map(|(_, name)| name.as_str()).collect::<Vec<_>>(), ["oxide-fixture-fixture.desktop"]);
    let text = stat(&image, "/windows/c/Program Files/Fixture Test/fixture.exe");
    assert!(text.contains("Type: regular") && text.contains("Mode:  0755") && text.contains("User:     0   Group:     0"), "{text}");
    let out = dir.join("dumped.exe");
    assert!(Command::new("debugfs").arg("-R").arg(format!("dump \"/windows/c/Program Files/Fixture Test/fixture.exe\" {}", out.display())).arg(&image).output().unwrap().status.success());
    assert_eq!(fs::read(&out).unwrap(), b"MZ fixture program");
    let broken = [("broken", "Broken", "bad.sh", "broken.exe", r"C:\Program Files\Broken", "Game;")];
    assert_eq!(stage_from(&image, &broken, &dir, &mut Theme::at(dir.join("theme"), vec![48])), Err(2));
    assert!(!stat(&image, "/windows/c/Program Files/Broken").contains("Type:"), "a failed build installs nothing");
    fs::remove_dir_all(&dir).unwrap();
}

/// The D3D12 test builds with the mingw-w64 toolchain into a 64-bit GUI PE
/// that imports Direct3D 12 and DXGI from the system folder. A console image
/// started from the desktop gets a console window of its own, which would
/// take the lines its start redirects.
#[test]
fn d3d12_test_builds_into_an_x86_64_pe_importing_d3d12_and_dxgi() {
    if Command::new(COMPILER).arg("--version").output().is_err() { eprintln!("{COMPILER} absent: skipping"); return; }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let out = std::env::temp_dir().join(format!("oxide-d3d12clear-{}.exe", std::process::id()));
    assert!(Command::new("bash").arg(root.join(PROGRAMS[0].2)).arg(&out).status().unwrap().success());
    let image = fs::read(&out).unwrap();
    fs::remove_file(&out).unwrap();
    assert_eq!(&image[..2], b"MZ");
    let pe = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
    assert_eq!(&image[pe..pe + 4], b"PE\0\0");
    // COFF machine x86-64, optional header magic PE32+.
    assert_eq!(u16::from_le_bytes([image[pe + 4], image[pe + 5]]), 0x8664);
    assert_eq!(u16::from_le_bytes([image[pe + 24], image[pe + 25]]), 0x20b);
    // Optional header Subsystem (offset 68): IMAGE_SUBSYSTEM_WINDOWS_GUI.
    assert_eq!(u16::from_le_bytes([image[pe + 24 + 68], image[pe + 24 + 69]]), 2);
    let text = String::from_utf8_lossy(&image).to_ascii_lowercase();
    assert!(text.contains("d3d12.dll") && text.contains("dxgi.dll"), "imports");
}
