//! Module manifest: Wine conformance-test matrix (`make winetest-x86`).
//! - `units`  — test-unit inventory from a Wine build tree (generated test list per module).
//! - `parse`  — one unit's captured output + exit status → outcome and counts.
//! - `report` — oxide vs baseline comparison rendered as the matrix markdown.
//! - `cmd`    — `xtask winetest-units` / `xtask winetest-report` argument + file IO.
mod cmd;
mod parse;
mod report;
mod units;
pub(crate) use cmd::{cmd_winetest_report, cmd_winetest_units};
