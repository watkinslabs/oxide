//! Oxide vs baseline comparison and the matrix markdown.
use super::parse::{classify, manifest_units, run_rows, Outcome, UnitResult};
use std::collections::BTreeMap;

/// Length a quoted failure sample is cut to in the report.
const SAMPLE_CHARS: usize = 160;
/// Ranked oxide-only rows printed.
const RANK_ROWS: usize = 60;

/// One side's results keyed by `(module, unit)`, units in manifest order.
#[derive(Debug, Default)]
pub(crate) struct Side { pub order: Vec<(String, String)>, pub units: BTreeMap<(String, String), UnitResult> }

// Wine's generated packing tests use C_ASSERT at compile time. They still
// have to run and print a clean summary on both systems. A zero count in
// any other unit, or a skip in place of a packing test, is not evidence.
fn unit_passed(key: &(String, String), result: &UnitResult, base: &Side) -> bool {
    if result.outcome != Outcome::Pass { return false; }
    if result.counts.executed > 0 { return true; }
    key.1 == "generated" && result.counts == Default::default() &&
        base.units.get(key).is_some_and(|r| r.outcome == Outcome::Pass && r.counts == Default::default())
}

/// # C: O(units log units)
pub(crate) fn accepted(side: &Side, base: &Side) -> bool {
    !side.units.is_empty() && side.units.len() == side.order.len() &&
        side.units.iter().all(|(key, result)| unit_passed(key, result, base))
}

/// Build a side from its manifest, runner rows and a log lookup.
/// Units the runner never reached are `NotRun`; rows outside the manifest are ignored.
/// # C: O(units + total log bytes)
pub(crate) fn build_side(manifest: &str, results: &str, log: impl Fn(&str, &str) -> String) -> Side {
    let mut side = Side { order: manifest_units(manifest), units: BTreeMap::new() };
    for k in &side.order { side.units.insert(k.clone(), UnitResult::not_run()); }
    for row in run_rows(results) {
        // Rows outside the manifest (e.g. a baseline run over a wider set) are not compared.
        let key = (row.module.clone(), row.unit.clone());
        if !side.units.contains_key(&key) { continue; }
        side.units.insert(key, classify(&row.unit, row.rc, &log(&row.module, &row.unit)));
    }
    side
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Tally { pub units: u64, pub pass: u64, pub fail: u64, pub crash: u64, pub timeout: u64, pub not_run: u64, pub checks: u64, pub failed_checks: u64 }

impl Tally {
    fn add(&mut self, r: &UnitResult) {
        self.units += 1; self.checks += r.counts.executed; self.failed_checks += r.counts.failures;
        match r.outcome { Outcome::Pass => self.pass += 1, Outcome::Fail => self.fail += 1, Outcome::Crash => self.crash += 1,
                          Outcome::Timeout => self.timeout += 1, Outcome::NotRun => self.not_run += 1 }
    }
}

/// Per-module tallies in first-seen module order.
/// # C: O(units)
pub(crate) fn module_tallies(side: &Side) -> Vec<(String, Tally)> {
    let mut out: Vec<(String, Tally)> = Vec::new();
    for key in &side.order {
        let Some(r) = side.units.get(key) else { continue };
        if !out.iter().any(|(m, _)| m == &key.0) { out.push((key.0.clone(), Tally::default())); }
        if let Some((_, t)) = out.iter_mut().find(|(m, _)| m == &key.0) { t.add(r); }
    }
    out
}

/// A unit that does worse on oxide than on the baseline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Regression { pub module: String, pub unit: String, pub oxide: Outcome, pub base: Outcome, pub extra_failed: u64, pub files: Vec<(String, u64)>, pub sample: Option<String> }

/// Units where oxide is worse: the baseline passes and oxide does not, or
/// oxide reports more failed checks. Ranked: lost units (crash, timeout,
/// not-run) before failing units, then by excess failed checks.
/// # C: O(units log units)
pub(crate) fn regressions(oxide: &Side, base: &Side) -> Vec<Regression> {
    let mut out = Vec::new();
    for key in &oxide.order {
        let (Some(o), Some(b)) = (oxide.units.get(key), base.units.get(key)) else { continue };
        if o.outcome == Outcome::Pass { continue; }
        let extra = o.counts.failures.saturating_sub(b.counts.failures);
        if b.outcome == Outcome::Pass || extra > 0 || (o.outcome != Outcome::Fail && o.outcome != b.outcome) {
            let mut files: Vec<(String, u64)> = o.fail_files.iter()
                .map(|(f, n)| (f.clone(), n.saturating_sub(*b.fail_files.get(f).unwrap_or(&0)))).filter(|(_, n)| *n > 0).collect();
            files.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            out.push(Regression { module: key.0.clone(), unit: key.1.clone(), oxide: o.outcome, base: b.outcome, extra_failed: extra, files, sample: o.first_failure.clone() });
        }
    }
    let lost = |o: Outcome| o != Outcome::Fail;
    out.sort_by(|a, b| lost(b.oxide).cmp(&lost(a.oxide)).then(b.extra_failed.cmp(&a.extra_failed)).then(a.module.cmp(&b.module)).then(a.unit.cmp(&b.unit)));
    out
}

fn cell(s: &str) -> String {
    let cut: String = s.chars().take(SAMPLE_CHARS).collect();
    cut.replace('|', "\\|").replace('`', "'")
}

fn pct(n: u64, d: u64) -> String { if d == 0 { "-".into() } else { format!("{:.0}%", n as f64 * 100.0 / d as f64) } }

/// Render the matrix markdown.
/// # C: O(units)
pub(crate) fn render(status: &str, oxide: &Side, base: &Side) -> String {
    let mut s = format!("# Wine conformance matrix\n\nStatus: {status}\n\n## 1\n\nPer module. Outcome per unit: pass = exit 0 + summary; fail = failed checks; crash = no parent summary or abnormal exit; timeout = per-unit deadline; not-run = never reached.\n\n");
    s.push_str("| Module | Units | oxide pass | fail | crash | timeout | not-run | oxide failed checks | base pass | fail | crash | timeout | base failed checks | oxide pass % | base pass % |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n");
    let bt = module_tallies(base);
    let (mut ot_all, mut bt_all) = (Tally::default(), Tally::default());
    for (m, o) in module_tallies(oxide) {
        let b = bt.iter().find(|(n, _)| n == &m).map(|(_, t)| *t).unwrap_or_default();
        s.push_str(&format!("| {m} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n", o.units, o.pass, o.fail, o.crash, o.timeout, o.not_run,
            o.failed_checks, b.pass, b.fail, b.crash, b.timeout, b.failed_checks, pct(o.pass, o.units), pct(b.pass, b.units)));
        for (all, t) in [(&mut ot_all, o), (&mut bt_all, b)] {
            all.units += t.units; all.pass += t.pass; all.fail += t.fail; all.crash += t.crash; all.timeout += t.timeout;
            all.not_run += t.not_run; all.checks += t.checks; all.failed_checks += t.failed_checks;
        }
    }
    let (o, b) = (ot_all, bt_all);
    s.push_str(&format!("| **total** | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n\n", o.units, o.pass, o.fail, o.crash, o.timeout, o.not_run,
        o.failed_checks, b.pass, b.fail, b.crash, b.timeout, b.failed_checks, pct(o.pass, o.units), pct(b.pass, b.units)));
    s.push_str(&format!("Checks executed: oxide {} / baseline {}.\n\n", o.checks, b.checks));
    for (name, side) in [("Oxide", oxide), ("Baseline", base)] {
        let skipped: u64 = side.units.values().map(|r| r.counts.skipped).sum();
        let empty = side.units.values().filter(|r| r.outcome == Outcome::Pass && r.counts.executed == 0).count();
        s.push_str(&format!("{name} reported {skipped} skips and {empty} successful exits with zero checks.\n\n"));
    }
    let regs = regressions(oxide, base);
    s.push_str(&format!("## 2\n\nOxide-only failures, ranked ({} units; lost units first, then by excess failed checks; top {RANK_ROWS}).\n\n", regs.len()));
    s.push_str("| # | Unit | oxide | base | +failed checks | files (+fails) | first oxide failure |\n|---|---|---|---|---|---|---|\n");
    for (i, r) in regs.iter().take(RANK_ROWS).enumerate() {
        let files: Vec<String> = r.files.iter().take(3).map(|(f, n)| format!("{f}:{n}")).collect();
        s.push_str(&format!("| {} | {}:{} | {} | {} | {} | {} | {} |\n", i + 1, r.module, r.unit, r.oxide.label(), r.base.label(), r.extra_failed,
            files.join(" "), r.sample.as_deref().map(cell).unwrap_or_default()));
    }
    s.push_str("\n## 3\n\nOxide-only units per module.\n\n| Module | lost (crash/timeout/not-run) | failing | units |\n|---|---|---|---|\n");
    let mut per: Vec<(String, u64, u64, Vec<String>)> = Vec::new();
    for r in &regs {
        if !per.iter().any(|p| p.0 == r.module) { per.push((r.module.clone(), 0, 0, Vec::new())); }
        let p = per.iter_mut().find(|p| p.0 == r.module).unwrap();
        if r.oxide == Outcome::Fail { p.2 += 1 } else { p.1 += 1 }
        p.3.push(format!("{}({})", r.unit, r.oxide.label()));
    }
    per.sort_by(|a, b| (b.1 + b.2).cmp(&(a.1 + a.2)).then(a.0.cmp(&b.0)));
    for (m, lost, failing, units) in per { s.push_str(&format!("| {m} | {lost} | {failing} | {} |\n", units.join(" "))); }
    s.push_str("\n## Acceptance failures\n\nIncludes failures shared with stock Wine and empty runtime tests. Generated packing tests use compile-time assertions and must return clean summaries on both systems.\n\n");
    s.push_str("| Unit | Oxide | Stock Wine | Oxide checks | Skipped |\n|---|---|---|---|---|\n");
    for (key, result) in &oxide.units {
        if unit_passed(key, result, base) { continue; }
        let (module, unit) = key;
        let verdict = if result.outcome == Outcome::Pass { "empty" } else { result.outcome.label() };
        let reference = base.units.get(key).map_or("not-run", |r| r.outcome.label());
        s.push_str(&format!("| {module}:{unit} | {verdict} | {reference} | {} | {} |\n", result.counts.executed, result.counts.skipped));
    }
    s.push_str("\n## Unit diagnostics\n\nEach cell shows ordinary failure lines / unexpected TODO successes / reported failures. Wine counts unexpected successes as failures. Logs can omit lines or end before a summary. Outcomes above still use Wine summaries and process status. A dash means the unit did not run.\n\n");
    s.push_str("| Unit | Oxide | Stock Wine |\n|---|---:|---:|\n");
    let diagnostics = |result: Option<&UnitResult>| match result {
        Some(r) if r.outcome != Outcome::NotRun => format!("{} / {} / {}", r.failed_lines, r.todo_successes, r.counts.failures),
        _ => "-".into(),
    };
    for key in &oxide.order {
        s.push_str(&format!("| {}:{} | {} | {} |\n", key.0, key.1,
            diagnostics(oxide.units.get(key)), diagnostics(base.units.get(key))));
    }
    s
}

#[cfg(test)]
#[path = "tests/report.rs"]
mod tests;
