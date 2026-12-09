//! `xtask windows-runtime`: the runtime layout as a package build input,
//! beside the other exported artifacts. `<out>/root` is the tree, `files.list`
//! its `%files` list, `system-units`/`user-units` the units the package's
//! scriptlets preset, `wine-build-id` the catalog build the system folder
//! copies came from. `--setup-image` names a root image `windows_setup_image`
//! set up over the same runtime: its machine state ships in the layout, so the
//! image boots set up (`setup_state`).
//!
//!   xtask windows-runtime --setup-image <root img> [--catalog <x86_64-windows dir>] [--out <dir>]
//!
//! Defaults: the exported Wine artifact of the selected profile
//! (`OXIDE_WINE_PROFILE`, release) and `target/artifacts/windows-runtime/x86_64`.
use std::fs;
use std::path::{Path, PathBuf};

use super::runtime::{self, Scope};

const DEFAULT_OUT: &str = "target/artifacts/windows-runtime/x86_64";
const WINE_ARTIFACTS: &str = "target/artifacts/wine";
const BUILD_ID: &str = "wine-build-id";
/// The one runtime-tree gate, shared with the builder.
const VERIFIER: &str = "tools/wine-runtime-verify.sh";
const WORK: &str = "target/smoke/windows-runtime-export";

fn arg(rest: &[String], name: &str) -> Option<PathBuf> { rest.iter().position(|a| a == name).and_then(|i| rest.get(i + 1)).map(PathBuf::from) }

/// # C: O(cargo + catalog bytes)
pub(crate) fn cmd_windows_runtime(rest: &[String]) -> Result<(), u8> {
    let profile = std::env::var("OXIDE_WINE_PROFILE").unwrap_or_else(|_| "release".into());
    let catalog = arg(rest, "--catalog").unwrap_or_else(|| Path::new(WINE_ARTIFACTS).join(format!("x86_64-{profile}")).join("x86_64-windows"));
    let out = arg(rest, "--out").unwrap_or_else(|| PathBuf::from(DEFAULT_OUT));
    let build_id = catalog.parent().map(|root| root.join(BUILD_ID)).and_then(|stamp| fs::read_to_string(stamp).ok())
        .ok_or_else(|| { eprintln!("xtask windows-runtime: {} has no {BUILD_ID} beside it — export the Wine runtime first", catalog.display()); 2u8 })?;
    let Some(setup_image) = arg(rest, "--setup-image") else { eprintln!("xtask windows-runtime: --setup-image <root img> is required: a layout without setup state installs at every boot"); return Err(2) };
    // The system folder copies are this catalog's modules: it must be this
    // tree's runtime build, never a stale or stock one (KI-2300).
    let root = catalog.parent().ok_or(2u8)?;
    let verified = std::process::Command::new(VERIFIER).arg(root).status();
    if !matches!(verified, Ok(status) if status.success()) { eprintln!("xtask windows-runtime: {} fails {VERIFIER}", root.display()); return Err(2); }
    let inf = catalog.parent().map(|root| root.join("wine.inf")).ok_or(2u8)?;
    let inf_mtime = fs::metadata(&inf).and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs())
        .ok_or_else(|| { eprintln!("xtask windows-runtime: no {}", inf.display()); 2u8 })?;
    let owned = super::apps::system_folder_modules(super::apps::MANIFEST, &super::apps::cache())?;
    let mut layout = runtime::build(&catalog, &owned)?;
    let app_dirs = super::apps::install_dirs(super::apps::MANIFEST).map_err(|_| 2u8)?;
    let merged = super::setup_state::merge(&mut layout.tree, &setup_image, inf_mtime, &app_dirs, &owned, &Path::new(WORK).join("setup-state"))?;
    let _ = fs::remove_dir_all(&out);
    let fail = |error: String| { eprintln!("xtask windows-runtime: {error}"); 1u8 };
    layout.tree.export(&out.join("root")).map_err(fail)?;
    fs::write(out.join("files.list"), layout.tree.rpm_files().map_err(fail)?).map_err(|e| fail(e.to_string()))?;
    for (scope, name) in [(Scope::System, "system-units"), (Scope::User, "user-units")] {
        let units: String = runtime::ENABLED.iter().filter(|(of, ..)| *of == scope).map(|(_, unit, _)| format!("{unit}\n")).collect();
        fs::write(out.join(name), units).map_err(|e| fail(e.to_string()))?;
    }
    fs::write(out.join(BUILD_ID), build_id.trim()).map_err(|e| fail(e.to_string()))?;
    eprintln!("xtask windows-runtime: exported {} nodes ({} system folder modules, {} owned by applications, {merged} from setup state) to {}",
        layout.tree.nodes.len(), layout.system32.len(), owned.len(), out.display());
    Ok(())
}
