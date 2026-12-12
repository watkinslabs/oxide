//! `xtask winetest-units` and `xtask winetest-report`.
//!
//! Result directory contract (written by the guest runner and the baseline
//! runner alike): `units.tsv` (manifest), `results.tsv`
//! (`module\tunit\trc\tseconds`), `logs/<module>/<unit>.log`.
use super::report::{build_side, render};
use super::units::{manifest_rows, test_exe_rel, testlist_rel, testlist_units};
use crate::cmds::parse_arg;
use std::path::{Path, PathBuf};

/// `--build <wine build dir> --modules a,b,... --out <units.tsv>`: inventory
/// the units of each module whose test executable exists.
/// # C: O(modules + units)
pub(crate) fn cmd_winetest_units(rest: &[String]) -> Result<(), u8> {
    let (Some(build), Some(mods), Some(out)) = (parse_arg(rest, "--build"), parse_arg(rest, "--modules"), parse_arg(rest, "--out")) else {
        eprintln!("usage: xtask winetest-units --build <dir> --modules a,b --out <units.tsv>"); return Err(2);
    };
    let build = PathBuf::from(build);
    let mut rows = String::new();
    for m in mods.split(',').map(str::trim).filter(|m| !m.is_empty()) {
        if !build.join(test_exe_rel(m)).is_file() { eprintln!("xtask winetest-units: missing {}", test_exe_rel(m)); return Err(1); }
        let src = std::fs::read_to_string(build.join(testlist_rel(m))).map_err(|e| { eprintln!("xtask winetest-units: {m}: {e}"); 1u8 })?;
        let units = testlist_units(&src);
        if units.is_empty() { eprintln!("xtask winetest-units: {m}: no units"); return Err(1); }
        rows.push_str(&manifest_rows(m, &units));
    }
    std::fs::write(&out, rows).map_err(|e| { eprintln!("xtask winetest-units: {out}: {e}"); 1u8 })
}

fn read(p: &Path) -> String { std::fs::read(p).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default() }

fn load(dir: &Path, manifest: &str) -> super::report::Side {
    build_side(manifest, &read(&dir.join("results.tsv")), |m, u| read(&dir.join("logs").join(m).join(format!("{u}.log"))))
}

/// `--oxide <dir> --baseline <dir> --out <md> [--status <text>]`.
/// # C: O(units + log bytes)
pub(crate) fn cmd_winetest_report(rest: &[String]) -> Result<(), u8> {
    let (Some(ox), Some(base), Some(out)) = (parse_arg(rest, "--oxide"), parse_arg(rest, "--baseline"), parse_arg(rest, "--out")) else {
        eprintln!("usage: xtask winetest-report --oxide <dir> --baseline <dir> --out <md> [--status <text>]"); return Err(2);
    };
    let (ox, base) = (PathBuf::from(ox), PathBuf::from(base));
    let manifest = read(&ox.join("units.tsv"));
    if manifest.is_empty() { eprintln!("xtask winetest-report: {}/units.tsv missing", ox.display()); return Err(1); }
    let status = parse_arg(rest, "--status").unwrap_or_else(|| "MEASURED.".into());
    let oxide = load(&ox, &manifest);
    let baseline = load(&base, &manifest);
    let md = render(&status, &oxide, &baseline);
    std::fs::write(&out, md).map_err(|e| { eprintln!("xtask winetest-report: {out}: {e}"); 1u8 })?;
    println!("xtask winetest-report: wrote {out}");
    if rest.iter().any(|arg| arg == "--require-pass") && !super::report::accepted(&oxide, &baseline) {
        eprintln!("winetest: acceptance failed, every Oxide unit must pass with evidence");
        return Err(1);
    }
    Ok(())
}
