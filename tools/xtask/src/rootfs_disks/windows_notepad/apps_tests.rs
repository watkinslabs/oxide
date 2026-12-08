use super::*;

#[test]
fn manifest_lists_each_app_once_with_provenance_and_an_entry() {
    let apps = parse(MANIFEST).unwrap();
    let ids: Vec<&str> = apps.iter().map(|app| app.id.as_str()).collect();
    assert_eq!(ids, ["notepad-plus-plus", "7-zip", "putty", "sumatrapdf", "irfanview", "dxvk", "vkd3d-proton", "vkquake", "librequake", "doomretro", "freedoom", "puzzles"]);
    let layers = ["dxvk", "vkd3d-proton"];
    for app in &apps {
        assert!(!app.license.is_empty() && !app.version.is_empty(), "{app:?}");
        let system = layers.contains(&app.id.as_str());
        assert!(if system { app.install == r"C:\windows\system32" } else { app.install.starts_with(r"C:\Program Files\") }, "{app:?}");
        // DXVK and vkd3d-proton are DLL sets installed into the system folder; LibreQuake and Freedoom are game data.
        assert_eq!(app.entries.is_empty(), ["dxvk", "vkd3d-proton", "librequake", "freedoom"].contains(&app.id.as_str()), "{} program entries", app.id);
    }
    let dxvk = apps.iter().find(|app| app.id == "dxvk").unwrap();
    assert_eq!(dxvk.root.as_deref(), Some("dxvk-2.7.1/x64"));
    // DXVK's modules load instead of the builtin Direct3D modules, as its installer records.
    assert_eq!(dxvk.load_order.as_deref(), Some("native"));
    // vkd3d-proton's 64-bit Direct3D 12 modules, recorded native as its installer does.
    let vkd3d = apps.iter().find(|app| app.id == "vkd3d-proton").unwrap();
    assert_eq!((vkd3d.root.as_deref(), vkd3d.load_order.as_deref()), (Some("vkd3d-proton-3.0.1/x64"), Some("native")));
    assert!(vkd3d.archive.ends_with(".tar.zst") && vkd3d.url.ends_with(&format!("/v{}/{}", vkd3d.version, vkd3d.archive)), "{vkd3d:?}");
    assert!(apps.iter().all(|app| layers.contains(&app.id.as_str()) || app.load_order.is_none()));
    // The game data installs as the engine's id1 game directory.
    let data = apps.iter().find(|app| app.id == "librequake").unwrap();
    assert_eq!((data.root.as_deref(), data.install.as_str()), (Some("lite/id1"), r"C:\Program Files\vkQuake\id1"));
    assert!(apps.iter().all(|app| ["dxvk", "vkd3d-proton", "librequake", "freedoom"].contains(&app.id.as_str()) || app.root.is_none()));
    // Freedoom's IWADs install beside DOOM Retro, whose entry names one from its start folder.
    let freedoom = apps.iter().find(|app| app.id == "freedoom").unwrap();
    let doom = apps.iter().find(|app| app.id == "doomretro").unwrap();
    assert_eq!((freedoom.root.as_deref(), freedoom.install.as_str()), (Some("freedoom-0.13.0"), doom.install.as_str()));
    assert_eq!(doom.entries[0].args, ["-iwad", "freedoom2.wad", "-config", "oxide.cfg"]);
    assert!(apps.iter().filter(|app| app.id != "doomretro").all(|app| app.entries.iter().all(|entry| entry.args.is_empty())));
    // Notepad++ is staged as installed: settings in the account's %APPDATA%.
    let npp = &apps[0];
    assert_eq!(npp.omit, ["doLocalConf.xml"]);
    assert!(apps[1..].iter().all(|app| app.omit.is_empty()));
}

#[test]
fn malformed_rows_are_refused() {
    let good = "app|x|X|1|MIT|https://example.invalid/x.zip|x.zip|0000000000000000000000000000000000000000000000000000000000000000|C:\\Program Files\\X\n";
    assert!(parse(good).is_ok());
    assert_eq!(parse(&format!("{good}omit|x|sub/a.xml\n")).unwrap()[0].omit, ["sub/a.xml"]);
    assert_eq!(parse(&format!("{good}root|x|pkg-1/x64\n")).unwrap()[0].root.as_deref(), Some("pkg-1/x64"));
    let system = good.replace("C:\\Program Files\\X", "C:\\windows\\system32");
    assert_eq!(parse(&format!("{system}override|x|native\n")).unwrap()[0].load_order.as_deref(), Some("native"));
    assert_eq!(parse(&format!("{system}override|x|n,b\n")).unwrap()[0].load_order.as_deref(), Some("n,b"));
    for bad in [format!("{good}override|x|native\n"), format!("{system}override|y|native\n"), format!("{system}override|x|\n"), format!("{system}override|x|disabled\n"),
        format!("{system}override|x|n,b,n\n"), format!("{system}override|x|n b\n"), format!("{system}override|x|native\noverride|x|builtin\n"), format!("{system}override|x|n|b\n")] {
        assert!(parse(&bad).is_err(), "accepted {bad}");
    }
    assert_eq!(parse(&format!("{good}entry|x|X|x.exe|Game;|-iwad d/f.wad +set=1\n")).unwrap()[0].entries[0].args, ["-iwad", "d/f.wad", "+set=1"]);
    for bad in [good.replace("|MIT|", "|"), good.replace("https://", "http://"), good.replace("|x.zip|0", "|d/x.zip|0"), good.replace("|0000", "|ABCD"),
        good.replace("C:\\Program Files\\X", "Program Files\\X"), good.replace("Files\\X", "Files\\..\\X"), format!("{good}{good}"),
        format!("{good}entry|y|Y|y.exe|Game;\n"), format!("{good}entry|x|X|sub\\x.exe|Game;\n"), format!("{good}entry|x|X|x.exe|Game\n"),
        format!("{good}omit|y|a.xml\n"), format!("{good}omit|x|\n"), format!("{good}omit|x|../a.xml\n"), format!("{good}omit|x|d\\a.xml\n"),
        format!("{good}omit|x|/a.xml\n"), format!("{good}omit|x|a.xml\nomit|x|a.xml\n"), format!("{good}omit|x|a.xml|b\n"),
        format!("{good}root|y|x64\n"), format!("{good}root|x|\n"), format!("{good}root|x|../x64\n"), format!("{good}root|x|a\\x64\n"),
        format!("{good}root|x|x64\nroot|x|x32\n"), format!("{good}root|x|x64|b\n"),
        format!("{good}entry|x|X|x.exe|Game;|\n"), format!("{good}entry|x|X|x.exe|Game;|a  b\n"), format!("{good}entry|x|X|x.exe|Game;| a\n"),
        format!("{good}entry|x|X|x.exe|Game;|%f\n"), format!("{good}entry|x|X|x.exe|Game;|a\\b\n"), format!("{good}entry|x|X|x.exe|Game;|\"a b\"\n"),
        format!("{good}entry|x|X|x.exe|Game;|a;b\n"), format!("{good}entry|x|X|x.exe|Game;|a|b\n")] {
        assert!(parse(&bad).is_err(), "accepted {bad}");
    }
}

#[test]
fn override_lines_name_each_top_level_module() {
    let files: Vec<String> = ["dxgi.dll", "D3D11.DLL", "readme.txt", "sub/x.dll", ".dll"].iter().map(|f| f.to_string()).collect();
    assert_eq!(override_lines("native", &files), ["d3d11=native", "dxgi=native"]);
}

#[test]
fn drive_paths_name_the_drive_letter_directory() {
    assert_eq!(drive_path(r"C:\Program Files\Notepad++").as_deref(), Some("/windows/c/Program Files/Notepad++"));
    assert_eq!(drive_path(r"d:\x\y.exe").as_deref(), Some("/windows/d/x/y.exe"));
    for bad in [r"C:", r"C:\", r"C:x", r"1:\x", r"C:\a\\b", r"C:\a\..\b", r"\\server\share"] { assert_eq!(drive_path(bad), None, "{bad}"); }
}

#[test]
fn desktop_entries_exec_the_installed_program_file() {
    let mut files = Vec::new();
    for app in parse(MANIFEST).unwrap() {
        for entry in &app.entries {
            let (file, text) = desktop_entry(&app, entry);
            let exec = text.lines().find_map(|line| line.strip_prefix("Exec=")).unwrap();
            // The program's own file, quoted (install paths hold spaces), then the row's arguments.
            let (program, args) = exec.strip_prefix('"').and_then(|rest| rest.split_once('"')).unwrap();
            assert_eq!(program, format!("{}/{}", drive_path(&app.install).unwrap(), entry.program));
            assert_eq!(args, entry.args.iter().map(|arg| format!(" {arg}")).collect::<String>(), "{exec}");
            assert!(!exec.contains("windows-notepad-smoke") && !exec.contains('\\'), "{exec}");
            assert!(text.contains(&format!("\nName={}\n", entry.name)) && text.contains("\nTerminal=false\n"), "{text}");
            assert!(text.contains(&format!("\nPath={}\n", drive_path(&app.install).unwrap())), "{text}");
            files.push(file);
        }
    }
    let count = files.len(); files.sort(); files.dedup();
    assert_eq!(files.len(), count, "desktop entry file names collide");
    assert!(files.contains(&"oxide-notepad-plus-plus-notepad--.desktop".to_string()), "{files:?}");
    let doom = parse(MANIFEST).unwrap().into_iter().find(|app| app.id == "doomretro").unwrap();
    let (file, text) = desktop_entry(&doom, &doom.entries[0]);
    assert_eq!(file, "oxide-doomretro-doomretro.desktop");
    assert!(text.contains("\nExec=\"/windows/c/Program Files/DOOM Retro/doomretro.exe\" -iwad freedoom2.wad -config oxide.cfg\n"), "{text}");
}

/// A host icon theme beside the fixture with one application size.
fn theme(dir: &Path) -> Theme { Theme::at(dir.join("theme"), vec![48]) }

fn mkfs(dir: &Path) -> PathBuf {
    let image = dir.join("root.img");
    fs::File::create(&image).unwrap().set_len(16 * 1024 * 1024).unwrap();
    assert!(Command::new("mkfs.ext4").args(["-q", "-F"]).arg(&image).status().unwrap().success());
    image
}

fn stat(image: &Path, path: &str) -> String {
    String::from_utf8_lossy(&Command::new("debugfs").arg("-R").arg(format!("stat \"{path}\"")).arg(image).output().unwrap().stdout).into_owned()
}

/// A cached archive installs root-owned under its spaced `Program Files`
/// path with its bytes intact; an absent archive skips; a wrong digest fails.
#[test]
fn cached_archive_installs_root_owned_and_digest_mismatch_fails() {
    if Command::new("7z").arg("i").output().is_err() { eprintln!("7z absent: skipping install fixture"); return; }
    let dir = std::env::temp_dir().join(format!("oxide-apps-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let tree = dir.join("tree");
    fs::create_dir_all(tree.join("plug ins/deep")).unwrap();
    // The program carries a 48-px icon; staging writes it into the theme and its entry names it.
    let icon = super::super::icon_fixture::dib(48, 32, &[], |_, _| 0xff00_00ff, |_, _| false);
    let program = super::super::icon_fixture::pe(&[(3, vec![(1, icon)]), (14, vec![(1, super::super::icon_fixture::group(&[(48, 32, 1)]))])]);
    fs::write(tree.join("app.exe"), &program).unwrap();
    fs::write(tree.join("portable.xml"), b"<portable/>").unwrap();
    fs::write(tree.join("plug ins/deep/x y.dll"), b"MZ fixture dll").unwrap();
    // A private archive mode must not reach the image: staging owns the mode.
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(tree.join("plug ins/deep/x y.dll"), fs::Permissions::from_mode(0o600)).unwrap();
    let cache = dir.join("cache");
    fs::create_dir_all(cache.join("fixture-1.0")).unwrap();
    let archive = cache.join("fixture-1.0/fixture.zip");
    assert!(Command::new("7z").arg("a").arg("-tzip").arg(&archive).arg(".").current_dir(&tree).stdout(std::process::Stdio::null()).status().unwrap().success());
    let digest = sha256(&archive).unwrap();
    let manifest = format!("app|fixture|Fixture|1.0|MIT|https://example.invalid/fixture.zip|fixture.zip|{digest}|C:\\Program Files\\Fixture App\nentry|fixture|Fixture|app.exe|Game;\nomit|fixture|portable.xml\napp|absent|Absent|2|MIT|https://example.invalid/a.zip|a.zip|{digest}|C:\\Program Files\\Absent\nentry|absent|Absent|a.exe|Game;\n");
    let image = mkfs(&dir);
    let mut icons = theme(&dir);
    let desktops = stage_from(&image, &manifest, &cache, &mut icons).unwrap().desktops;
    assert_eq!(desktops.iter().map(|(_, name)| name.as_str()).collect::<Vec<_>>(), ["oxide-fixture-app.desktop"]);
    assert!(fs::read_to_string(&desktops[0].0).unwrap().ends_with("\nIcon=oxide-fixture-app\n"), "entry names the program's icon");
    assert_eq!(icons.added(), ["48x48/apps/oxide-fixture-app.png"]);
    assert!(dir.join("theme/48x48/apps/oxide-fixture-app.png").is_file());
    for (path, kind) in [("/windows/c/Program Files/Fixture App", "directory"), ("/windows/c/Program Files/Fixture App/plug ins/deep", "directory"), ("/windows/c/Program Files/Fixture App/plug ins/deep/x y.dll", "regular")] {
        let text = stat(&image, path);
        let mode = if kind == "regular" { "Mode:  0644" } else { "Mode:  0755" };
        assert!(text.contains(&format!("Type: {kind}")) && text.contains(mode) && text.contains("User:     0   Group:     0"), "{path}: {text}");
    }
    let out = dir.join("dumped.dll");
    assert!(Command::new("debugfs").arg("-R").arg(format!("dump \"/windows/c/Program Files/Fixture App/plug ins/deep/x y.dll\" {}", out.display())).arg(&image).output().unwrap().status.success());
    assert_eq!(fs::read(&out).unwrap(), b"MZ fixture dll");
    assert!(!stat(&image, "/windows/c/Program Files/Absent").contains("Type:"), "absent archive must install nothing");
    assert!(!stat(&image, "/windows/c/Program Files/Fixture App/portable.xml").contains("Type:"), "omitted file must not be installed");
    // Restaging the portable layout, then the installed one, removes the file again.
    let portable = manifest.replace("omit|fixture|portable.xml\n", "");
    stage_from(&image, &portable, &cache, &mut theme(&dir)).unwrap();
    assert!(stat(&image, "/windows/c/Program Files/Fixture App/portable.xml").contains("Type: regular"));
    stage_from(&image, &manifest, &cache, &mut theme(&dir)).unwrap();
    assert!(!stat(&image, "/windows/c/Program Files/Fixture App/portable.xml").contains("Type:"), "restaging must remove an omitted file");
    let stale = manifest.replace("omit|fixture|portable.xml", "omit|fixture|gone.xml");
    assert_eq!(stage_from(&image, &stale, &cache, &mut theme(&dir)), Err(2), "an omit row naming no archive file is stale");
    // Restaging over an existing install replaces it in place.
    assert_eq!(stage_from(&image, &manifest, &cache, &mut theme(&dir)).unwrap().desktops.len(), 1);
    let wrong = manifest.replacen(&digest, &"0".repeat(64), 1);
    assert_eq!(stage_from(&image, &wrong, &cache, &mut theme(&dir)), Err(2));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn compressed_tar_archives_extract_with_tar_and_others_with_7z() {
    for (name, program) in [("dxvk-3.2.tar.gz", "tar"), ("x.TGZ", "tar"), ("vkd3d-proton-3.0.1.tar.zst", "tar"), ("x.zip", "7z"), ("x-x64.exe", "7z"), ("x.gz", "7z"), ("x.zst", "7z")] {
        let command = extract_command(Path::new(name), Path::new("out"));
        assert_eq!(command.get_program(), program, "{name}");
    }
    let tar = extract_command(Path::new("/cache/a.tar.gz"), Path::new("/o"));
    assert_eq!(tar.get_args().collect::<Vec<_>>(), ["-xzf", "/cache/a.tar.gz", "-C", "/o"]);
    let zst = extract_command(Path::new("/cache/a.tar.zst"), Path::new("/o"));
    assert_eq!(zst.get_args().collect::<Vec<_>>(), ["--zstd", "-xf", "/cache/a.tar.zst", "-C", "/o"]);
}

/// A zstd tar laid out as a vkd3d-proton release installs only its x64
/// Direct3D 12 modules into the system folder, each with the native order.
#[test]
fn zstd_tar_layer_installs_its_x64_modules_into_the_system_folder() {
    let dir = std::env::temp_dir().join(format!("oxide-apps-zst-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let tree = dir.join("tree");
    for (path, bytes) in [("layer-1/x64/d3d12.dll", &b"MZ x64 d3d12"[..]), ("layer-1/x64/d3d12core.dll", b"MZ x64 core"), ("layer-1/x86/d3d12.dll", b"MZ x86 d3d12"), ("layer-1/setup.sh", b"#!/bin/sh\n")] {
        fs::create_dir_all(tree.join(path).parent().unwrap()).unwrap();
        fs::write(tree.join(path), bytes).unwrap();
    }
    let cache = dir.join("cache");
    fs::create_dir_all(cache.join("layer-1")).unwrap();
    let archive = cache.join("layer-1/layer-1.tar.zst");
    assert!(Command::new("tar").arg("--zstd").arg("-cf").arg(&archive).arg("-C").arg(&tree).arg("layer-1").status().unwrap().success());
    let digest = sha256(&archive).unwrap();
    let manifest = format!("app|layer|Layer|1|LGPL-2.1-or-later|https://example.invalid/layer-1.tar.zst|layer-1.tar.zst|{digest}|C:\\windows\\system32\nroot|layer|layer-1/x64\noverride|layer|native\n");
    let image = mkfs(&dir);
    let staged = stage_from(&image, &manifest, &cache, &mut theme(&dir)).unwrap();
    assert_eq!(staged.overrides, ["d3d12=native", "d3d12core=native"]);
    let out = dir.join("dumped.dll");
    assert!(Command::new("debugfs").arg("-R").arg(format!("dump /windows/c/windows/system32/d3d12.dll {}", out.display())).arg(&image).output().unwrap().status.success());
    assert_eq!(fs::read(&out).unwrap(), b"MZ x64 d3d12");
    assert!(stat(&image, "/windows/c/windows/system32/d3d12core.dll").contains("Type: regular"));
    assert!(!stat(&image, "/windows/c/windows/system32/setup.sh").contains("Type:"), "only the x64 directory installs");
    fs::remove_dir_all(&dir).unwrap();
}

/// The pinned vkd3d-proton release, when the host cache holds it, passes its
/// digest and installs the manifest's x64 modules with their native order.
#[test]
fn cached_vkd3d_proton_release_installs_from_the_manifest_rows() {
    let cache = std::env::var_os(CACHE_ENV).map(PathBuf::from).unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(DEFAULT_CACHE));
    let vkd3d = parse(MANIFEST).unwrap().into_iter().find(|app| app.id == "vkd3d-proton").unwrap();
    if !cache.join(format!("{}-{}", vkd3d.id, vkd3d.version)).join(&vkd3d.archive).is_file() { eprintln!("vkd3d-proton archive not cached: skipping"); return; }
    let rows: String = MANIFEST.lines().filter(|line| line.split('|').nth(1) == Some("vkd3d-proton")).map(|line| format!("{line}\n")).collect();
    assert_eq!(rows.lines().count(), 3, "app, root and override rows");
    let dir = std::env::temp_dir().join(format!("oxide-apps-vkd3d-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let image = mkfs(&dir);
    let staged = stage_from(&image, &rows, &cache, &mut theme(&dir)).unwrap();
    assert_eq!(staged.overrides, ["d3d12=native", "d3d12core=native"]);
    for module in ["d3d12.dll", "d3d12core.dll"] {
        let text = stat(&image, &format!("/windows/c/windows/system32/{module}"));
        assert!(text.contains("Type: regular") && text.contains("Mode:  0644"), "{module}: {text}");
    }
    fs::remove_dir_all(&dir).unwrap();
}

/// A gzip tar whose `root` row names one architecture directory installs only
/// that directory's contents; a root the archive lacks fails the staging.
#[test]
fn root_row_installs_one_archive_directory_from_a_gzip_tar() {
    let dir = std::env::temp_dir().join(format!("oxide-apps-root-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let tree = dir.join("tree");
    for (path, bytes) in [("pkg-1/x64/d3d11.dll", &b"MZ x64 d3d11"[..]), ("pkg-1/x64/dxgi.dll", b"MZ x64 dxgi"), ("pkg-1/x32/d3d11.dll", b"MZ x32 d3d11")] {
        fs::create_dir_all(tree.join(path).parent().unwrap()).unwrap();
        fs::write(tree.join(path), bytes).unwrap();
    }
    let cache = dir.join("cache");
    fs::create_dir_all(cache.join("pkg-1")).unwrap();
    let archive = cache.join("pkg-1/pkg-1.tar.gz");
    assert!(Command::new("tar").arg("-czf").arg(&archive).arg("-C").arg(&tree).arg("pkg-1").status().unwrap().success());
    let digest = sha256(&archive).unwrap();
    let manifest = format!("app|pkg|Pkg|1|Zlib|https://example.invalid/pkg-1.tar.gz|pkg-1.tar.gz|{digest}|C:\\Program Files\\Pkg\nroot|pkg|pkg-1/x64\n");
    let image = mkfs(&dir);
    assert_eq!(stage_from(&image, &manifest, &cache, &mut theme(&dir)).unwrap(), Staged::default());
    let out = dir.join("dumped.dll");
    assert!(Command::new("debugfs").arg("-R").arg(format!("dump \"/windows/c/Program Files/Pkg/d3d11.dll\" {}", out.display())).arg(&image).output().unwrap().status.success());
    assert_eq!(fs::read(&out).unwrap(), b"MZ x64 d3d11");
    assert!(stat(&image, "/windows/c/Program Files/Pkg/dxgi.dll").contains("Type: regular"));
    for absent in ["/windows/c/Program Files/Pkg/x64", "/windows/c/Program Files/Pkg/x32", "/windows/c/Program Files/Pkg/pkg-1"] {
        assert!(!stat(&image, absent).contains("Type:"), "{absent} must not be installed");
    }
    assert_eq!(stage_from(&image, &manifest.replace("pkg-1/x64", "pkg-1/arm64"), &cache, &mut theme(&dir)), Err(2), "a root the archive lacks is stale");
    // Installed into the system folder with an override row, each installed module takes the order.
    let layer = manifest.replace("C:\\Program Files\\Pkg", "C:\\windows\\system32") + "override|pkg|native\n";
    let staged = stage_from(&image, &layer, &cache, &mut theme(&dir)).unwrap();
    assert_eq!(staged.overrides, ["d3d11=native", "dxgi=native"]);
    assert!(staged.desktops.is_empty());
    assert!(stat(&image, "/windows/c/windows/system32/d3d11.dll").contains("Type: regular"));
    fs::remove_dir_all(&dir).unwrap();
}

/// An app installed into the system folder re-owns only its own files: the
/// folder keeps the machine tree's owner and administrators grant (`31x§2`).
#[test]
fn installing_into_system32_leaves_the_folder_grant_alone() {
    let s32 = super::super::system32::SYSTEM32;
    let into = install_script(s32, Path::new("/tmp/tree"), &[], &["d3d11.dll".into()], &[]);
    assert!(!into.contains(&format!("sif \"{s32}\" ")), "{into}");
    assert!(into.contains(&format!("sif \"{s32}/d3d11.dll\" mode 0100644")), "{into}");
    let elsewhere = install_script("/windows/c/Program Files/App", Path::new("/tmp/tree"), &[], &[], &[]);
    assert!(elsewhere.contains("sif \"/windows/c/Program Files/App\" mode 040755"), "{elsewhere}");
}
