//! `xtask windows-runtime`: the runtime layout as a package build input,
//! beside the other exported artifacts. `<out>/root` is the tree, `files.list`
//! its `%files` list, `system-units`/`user-units` the units the package's
//! scriptlets preset, `wine-build-id` the catalog build the system folder
//! copies came from.
//!
//!   xtask windows-runtime [--catalog <x86_64-windows dir>] [--out <dir>]
//!
//! Defaults: the exported Wine artifact of the selected profile
//! (`OXIDE_WINE_PROFILE`, release) and `target/artifacts/windows-runtime/x86_64`.
use std::fs;
use std::path::{Path, PathBuf};

use super::runtime::{self, Scope};

const DEFAULT_OUT: &str = "target/artifacts/windows-runtime/x86_64";
const WINE_ARTIFACTS: &str = "target/artifacts/wine";
const BUILD_ID: &str = "wine-build-id";

fn arg(rest: &[String], name: &str) -> Option<PathBuf> { rest.iter().position(|a| a == name).and_then(|i| rest.get(i + 1)).map(PathBuf::from) }

/// # C: O(cargo + catalog bytes)
pub(crate) fn cmd_windows_runtime(rest: &[String]) -> Result<(), u8> {
    let profile = std::env::var("OXIDE_WINE_PROFILE").unwrap_or_else(|_| "release".into());
    let catalog = arg(rest, "--catalog").unwrap_or_else(|| Path::new(WINE_ARTIFACTS).join(format!("x86_64-{profile}")).join("x86_64-windows"));
    let out = arg(rest, "--out").unwrap_or_else(|| PathBuf::from(DEFAULT_OUT));
    let build_id = catalog.parent().map(|root| root.join(BUILD_ID)).and_then(|stamp| fs::read_to_string(stamp).ok())
        .ok_or_else(|| { eprintln!("xtask windows-runtime: {} has no {BUILD_ID} beside it — export the Wine runtime first", catalog.display()); 2u8 })?;
    let owned = super::apps::system_folder_modules(super::apps::MANIFEST, &super::apps::cache())?;
    let layout = runtime::build(&catalog, &owned)?;
    let _ = fs::remove_dir_all(&out);
    let fail = |error: String| { eprintln!("xtask windows-runtime: {error}"); 1u8 };
    layout.tree.export(&out.join("root")).map_err(fail)?;
    fs::write(out.join("files.list"), layout.tree.rpm_files().map_err(fail)?).map_err(|e| fail(e.to_string()))?;
    for (scope, name) in [(Scope::System, "system-units"), (Scope::User, "user-units")] {
        let units: String = runtime::ENABLED.iter().filter(|(of, ..)| *of == scope).map(|(_, unit, _)| format!("{unit}\n")).collect();
        fs::write(out.join(name), units).map_err(|e| fail(e.to_string()))?;
    }
    fs::write(out.join(BUILD_ID), build_id.trim()).map_err(|e| fail(e.to_string()))?;
    eprintln!("xtask windows-runtime: exported {} nodes ({} system folder modules, {} owned by applications) to {}",
        layout.tree.nodes.len(), layout.system32.len(), owned.len(), out.display());
    Ok(())
}
