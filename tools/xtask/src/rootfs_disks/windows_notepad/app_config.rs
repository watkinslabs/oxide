//! Settings files staged beside an installed program, read through the
//! program's own configuration argument (an `entry` row's `-config <file>`).
//! DOOM Retro: a file named `doomretro.cfg` replaces every default control
//! binding before its lines apply, so a partial file must carry another name;
//! any other name overrides only the variables it lists. Relative paths
//! resolve against the entry's start folder, the install directory.
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use super::apps::{self, App};

/// Option an entry passes naming the settings file the program loads.
const CONFIG_ARG: &str = "-config";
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
        let host = work.join(app.id.as_str());
        fs::create_dir_all(&host).map_err(|_| 1u8)?;
        fs::write(host.join(cfg.file), cfg.text).map_err(|_| 1u8)?;
        let script = host.join("install.debugfs");
        fs::write(&script, apps::install_script(&install, &host, &[], &[cfg.file.to_string()], &[])).map_err(|_| 1u8)?;
        let status = Command::new("debugfs").arg("-w").arg("-f").arg(&script).arg(image).stdout(Stdio::null()).stderr(Stdio::null()).status();
        if !matches!(status, Ok(status) if status.success()) || !apps::is_regular(image, &format!("{install}/{}", cfg.file)) { eprintln!("xtask rootfs: {} config {} not staged", app.name, cfg.file); return Err(2); }
        eprintln!("xtask rootfs: staged {} config {}", app.name, cfg.file);
    }
    Ok(())
}

#[cfg(test)]
#[path = "app_config_tests.rs"]
mod tests;
