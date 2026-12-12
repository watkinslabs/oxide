//! Settings files seeded through the Windows profile service, read through the
//! program's own configuration argument (an `entry` row's `-config <file>`).
//! DOOM Retro: a file named `doomretro.cfg` replaces every default control
//! binding before its lines apply, so a partial file must carry another name;
//! any other name overrides only the variables it lists.
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use super::apps::{self, App, Entry};

const LOCAL: &str = "AppData/Local";

/// Option an entry passes naming the settings file the program loads.
const CONFIG_ARG: &str = "-config";
const SAVE_DIR_ARG: &str = "-savedir";
/// Name suffix DOOM Retro treats as its full settings file (binding reset).
const FULL_CONFIG_SUFFIX: &str = "doomretro.cfg";

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Config { pub app: &'static str, pub file: &'static str, pub text: &'static str }

/// DOOM Retro shows its frame-rate counter (`vid_showfps`) from the first frame.
pub(super) const CONFIGS: &[Config] = &[Config { app: "doomretro", file: "oxide.cfg", text: "vid_showfps on\n" }];

/// Whether some entry of `app` loads `cfg` and the name keeps default
/// bindings (no full-settings suffix, a bare file name). # C: O(args)
pub(super) fn loaded_by(app: &App, cfg: &Config) -> bool {
    let partial = !cfg.file.to_ascii_lowercase().ends_with(FULL_CONFIG_SUFFIX) && !cfg.file.contains(['/', '\\']);
    partial && app.id == cfg.app && app.entries.iter().any(|entry| entry.args.windows(2).any(|pair| pair[0] == CONFIG_ARG && pair[1] == cfg.file))
}

/// GNU env -S expands the account inside one argument and execs the PE
/// without a shell. Escape quotes and dollars for desktop key decoding
/// and Exec parsing. The working directory still holds the program's data.
/// # C: O(configs * args)
pub(super) fn command(app: &App, entry: &Entry, program: &str) -> String {
    let mut args = entry.args.clone();
    let mut profile = false;
    for index in 1..args.len() {
        let Some(cfg) = CONFIGS.iter().find(|cfg| cfg.app == app.id) else { continue; };
        let arg = &args[index];
        match args[index - 1].as_str() {
            CONFIG_ARG if arg == cfg.file => {}
            SAVE_DIR_ARG if arg != "." && arg != ".." && !arg.contains('/') => {}
            _ => continue,
        }
        args[index] = format!("C:/users/${{USER}}/{LOCAL}/{}/{arg}", cfg.app);
        profile = true;
    }
    let mut cmd = format!("\"{program}\"");
    for arg in args { cmd.push(' '); cmd.push_str(&arg); }
    if !profile { return cmd; }
    let escaped = cmd.replace('"', "\\\\\"").replace('$', "\\\\$");
    format!("env -S \"{escaped}\"")
}

/// Stage each config whose program installed. # C: O(configs · debugfs)
pub(super) fn stage(image: &Path) -> Result<(), u8> { stage_from(image, apps::MANIFEST, CONFIGS, Path::new("target/smoke/app-config")) }

pub(super) fn stage_from(image: &Path, manifest: &str, configs: &[Config], work: &Path) -> Result<(), u8> {
    let apps = apps::parse(manifest).map_err(|_| 2u8)?;
    for cfg in configs {
        let Some(app) = apps.iter().find(|app| app.id == cfg.app) else { eprintln!("xtask rootfs: config {} names no app", cfg.file); return Err(2) };
        if !loaded_by(app, cfg) { eprintln!("xtask rootfs: no {} entry loads {} through {CONFIG_ARG}", app.name, cfg.file); return Err(2); }
        let install = apps::drive_path(&app.install).ok_or(2u8)?;
        // An app absent from the cache was skipped; its config is too.
        if !app.entries.iter().all(|entry| apps::is_regular(image, &format!("{install}/{}", entry.program))) { continue; }
        let profile = format!("{}/{LOCAL}/{}", winlayout::APP_PROFILE, cfg.app);
        let host = work.join(app.id.as_str());
        fs::create_dir_all(&host).map_err(|_| 1u8)?;
        fs::write(host.join(cfg.file), cfg.text).map_err(|_| 1u8)?;
        let script = host.join("install.debugfs");
        let mut requests = format!("rm \"{install}/{}\"\n", cfg.file);
        requests.push_str(&apps::install_script(&profile, &host, &[], &[cfg.file.to_string()], &[]));
        fs::write(&script, requests).map_err(|_| 1u8)?;
        let status = Command::new("debugfs").arg("-w").arg("-f").arg(&script).arg(image).stdout(Stdio::null()).stderr(Stdio::null()).status();
        if !matches!(status, Ok(status) if status.success()) || !apps::is_regular(image, &format!("{profile}/{}", cfg.file)) { eprintln!("xtask rootfs: {} config {} not staged", app.name, cfg.file); return Err(2); }
        eprintln!("xtask rootfs: staged {} config {}", app.name, cfg.file);
    }
    Ok(())
}

#[cfg(test)]
#[path = "app_config_tests.rs"]
mod tests;
