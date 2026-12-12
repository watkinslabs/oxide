use super::*;

fn stat(image: &Path, path: &str) -> String {
    String::from_utf8_lossy(&Command::new("debugfs").arg("-R").arg(format!("stat \"{path}\"")).arg(image).output().unwrap().stdout).into_owned()
}

/// Every shipped config is loaded by its app's entry and keeps default bindings.
#[test]
fn shipped_configs_are_loaded_by_their_entries() {
    let apps = apps::parse(apps::MANIFEST).unwrap();
    for cfg in CONFIGS { assert!(apps.iter().any(|app| loaded_by(app, cfg)), "{cfg:?}"); }
    let doom = apps.iter().find(|app| app.id == "doomretro").unwrap();
    assert_eq!(doom.entries[0].args, ["-iwad", "freedoom2.wad", "-config", "oxide.cfg", "-savedir", "freedoom2"]);
    assert!(CONFIGS.iter().any(|cfg| cfg.app == "doomretro" && cfg.text.lines().any(|line| line == "vid_showfps on")));
}

/// A name with the full-settings suffix (any case) would reset every binding;
/// a path or an entry not passing the file does not load it.
#[test]
fn full_settings_name_path_or_unnamed_file_is_rejected() {
    let doom = apps::parse(apps::MANIFEST).unwrap().into_iter().find(|app| app.id == "doomretro").unwrap();
    let ok = CONFIGS[0];
    assert!(loaded_by(&doom, &ok));
    for file in ["doomretro.cfg", "oxide-DoomRetro.CFG", "sub/oxide.cfg"] {
        let mut app = doom.clone();
        for entry in &mut app.entries { for arg in &mut entry.args { if arg == ok.file { *arg = file.into(); } } }
        assert!(!loaded_by(&app, &Config { file, ..ok }), "{file}");
    }
    let mut bare = doom.clone();
    bare.entries[0].args.truncate(2);
    assert!(!loaded_by(&bare, &ok));
}

/// The config installs root-owned in the application profile template with its text;
/// an uninstalled program gets none; a config no entry loads fails staging.
#[test]
fn config_seeds_application_profile_only_for_installed_program() {
    let dir = std::env::temp_dir().join(format!("oxide-app-config-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let image = dir.join("root.img");
    fs::File::create(&image).unwrap().set_len(16 * 1024 * 1024).unwrap();
    assert!(Command::new("mkfs.ext4").args(["-q", "-F"]).arg(&image).status().unwrap().success());
    let digest = "0".repeat(64);
    let manifest = format!("app|game|Game|1|MIT|https://example.invalid/g.zip|g.zip|{digest}|C:\\Program Files\\Game Dir\nentry|game|Game|game.exe|Game;|-config game.cfg\n");
    let cfg = Config { app: "game", file: "game.cfg", text: "vid_showfps on\n" };
    let path = "/usr/local/share/oxide/windows-app-profile/AppData/Local/game/game.cfg";
    stage_from(&image, &manifest, &[cfg], &dir.join("work")).unwrap();
    assert!(!stat(&image, path).contains("Type:"), "uninstalled program gets no config");
    fs::write(dir.join("game.exe"), b"MZ").unwrap();
    fs::write(dir.join("game.cfg"), b"old").unwrap();
    let script = apps::install_script("/windows/c/Program Files/Game Dir", &dir, &[], &["game.exe".into(), "game.cfg".into()], &[]);
    fs::write(dir.join("exe.debugfs"), script).unwrap();
    assert!(Command::new("debugfs").arg("-w").arg("-f").arg(dir.join("exe.debugfs")).arg(&image).output().unwrap().status.success());
    stage_from(&image, &manifest, &[cfg], &dir.join("work")).unwrap();
    assert!(!stat(&image, "/windows/c/Program Files/Game Dir/game.cfg").contains("Type:"), "obsolete shared config remains");
    let text = stat(&image, path);
    assert!(text.contains("Type: regular") && text.contains("Mode:  0644") && text.contains("User:     0   Group:     0"), "{text}");
    let out = dir.join("dumped.cfg");
    assert!(Command::new("debugfs").arg("-R").arg(format!("dump \"{path}\" {}", out.display())).arg(&image).output().unwrap().status.success());
    assert_eq!(fs::read_to_string(&out).unwrap(), cfg.text);
    assert_eq!(stage_from(&image, &manifest.replace("|-config game.cfg", ""), &[cfg], &dir.join("work")), Err(2));
    fs::remove_dir_all(&dir).unwrap();
}
