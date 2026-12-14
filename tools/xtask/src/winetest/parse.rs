//! One conformance unit's result from its captured stdout/stderr and the
//! runner's exit status.
//!
//! Output contract of a conformance test executable:
//! - per check failure: `<file>:<line>: Test failed: <msg>`; a check passing
//!   inside a todo block prints `Test succeeded inside todo block` and counts
//!   as a failure too;
//! - per process at exit: `<pid>:<unit>:<elapsed> N tests executed (T marked as
//!   todo, F as flaky, X failures), S skipped.` — child processes the unit
//!   spawns print their own line before the parent's;
//! - the parent's exit status is its own `X` capped at 255.
//!
//! A deadline is known only from the runner's own line in the log: the exit
//! status cannot carry it, because a unit's status is its failure count and
//! 124 or 137 failures are ordinary results. The guest runner (`wtrun.exe`)
//! writes `wtrun: timeout`; coreutils `timeout --verbose` (the host baseline
//! and the guest backstop) writes `timeout: sending signal ...`.
use std::collections::BTreeMap;

/// Line `wtrun.exe` appends when it terminates a unit at its deadline.
pub(crate) const WTRUN_TIMEOUT: &str = "wtrun: timeout";
/// Line prefix coreutils `timeout --verbose` writes when its deadline fires.
pub(crate) const COREUTILS_TIMEOUT: &str = "timeout: sending signal ";
/// A unit's exit status is its failure count capped at this value.
pub(crate) const RC_FAILURE_CAP: u64 = 255;
const SUMMARY: &str = " tests executed (";
const FAILED: &str = " Test failed: ";
const TODO_PASS: &str = " Test succeeded inside todo block";
const FLAKY_TODO_PASS: &str = " Test succeeded inside flaky todo block";
const EXCEPTION: &str = "unhandled exception";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Outcome { Pass, Fail, Crash, Timeout, NotRun }

impl Outcome {
    /// # C: O(1)
    pub(crate) fn label(self) -> &'static str {
        match self { Self::Pass => "pass", Self::Fail => "fail", Self::Crash => "crash", Self::Timeout => "timeout", Self::NotRun => "not-run" }
    }
}

/// Totals from one or more summary lines.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Counts { pub executed: u64, pub todo: u64, pub flaky: u64, pub failures: u64, pub skipped: u64 }

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnitResult {
    pub outcome: Outcome,
    /// Sum over every summary line (parent + children).
    pub counts: Counts,
    pub exceptions: u32,
    /// Observed diagnostics, independent of summary counts and exit status.
    pub failed_lines: u64,
    pub todo_successes: u64,
    /// Failure lines per source file of the test.
    pub fail_files: BTreeMap<String, u64>,
    pub first_failure: Option<String>,
}

impl UnitResult {
    /// # C: O(1)
    pub(crate) fn not_run() -> Self {
        Self { outcome: Outcome::NotRun, counts: Counts::default(), exceptions: 0, failed_lines: 0,
            todo_successes: 0, fail_files: BTreeMap::new(), first_failure: None }
    }
}

/// Parse a summary line's counts; `None` when `line` is not one for `unit`.
/// # C: O(len(line))
pub(crate) fn summary_counts(line: &str, unit: &str) -> Option<Counts> {
    let at = line.find(SUMMARY)?;
    let head = &line[..at];
    let mut parts = head.splitn(3, ':');
    let _pid = parts.next()?;
    if parts.next()? != unit { return None; }
    let executed = head.rsplit(' ').next()?.parse().ok()?;
    let tail = &line[at + SUMMARY.len()..];
    let nums: Vec<u64> = tail.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).filter_map(|s| s.parse().ok()).collect();
    if nums.len() < 4 { return None; }
    Some(Counts { executed, todo: nums[0], flaky: nums[1], failures: nums[2], skipped: nums[3] })
}

/// Source file of a failure line (`file.c:12: Test failed: ...`).
/// # C: O(len(line))
fn failure_file(line: &str) -> Option<&str> {
    if !(line.contains(FAILED) || line.contains(TODO_PASS) || line.contains(FLAKY_TODO_PASS)) { return None; }
    let file = line.split(':').next()?;
    (!file.is_empty() && !file.contains(' ')).then_some(file)
}

/// Classify one unit.
/// # C: O(len(log))
pub(crate) fn classify(unit: &str, rc: i32, log: &str) -> UnitResult {
    let mut counts = Counts::default();
    let mut last: Option<Counts> = None;
    let mut exceptions = 0u32;
    let (mut failed_lines, mut todo_successes) = (0, 0);
    let mut fail_files = BTreeMap::new();
    let mut first_failure = None;
    for line in log.lines() {
        if let Some(c) = summary_counts(line, unit) {
            counts.executed += c.executed; counts.todo += c.todo; counts.flaky += c.flaky;
            counts.failures += c.failures; counts.skipped += c.skipped;
            last = Some(c);
        } else if let Some(f) = failure_file(line) {
            if line.contains(FAILED) { failed_lines += 1; } else { todo_successes += 1; }
            *fail_files.entry(f.to_string()).or_insert(0) += 1;
            if first_failure.is_none() { first_failure = Some(line.trim().to_string()); }
        } else if line.contains(EXCEPTION) {
            exceptions += 1;
            if first_failure.is_none() { first_failure = Some(line.trim().to_string()); }
        }
    }
    let timed_out = log.lines().any(|l| l.trim_end() == WTRUN_TIMEOUT || l.starts_with(COREUTILS_TIMEOUT));
    let outcome = if timed_out { Outcome::Timeout }
        else { match last {
            // The parent's summary is the last one; its exit status must be its own failure count.
            Some(c) if rc >= 0 && rc as u64 == c.failures.min(RC_FAILURE_CAP) =>
                if counts.failures > 0 || exceptions > 0 { Outcome::Fail } else { Outcome::Pass },
            _ => Outcome::Crash,
        } };
    UnitResult { outcome, counts, exceptions, failed_lines, todo_successes, fail_files, first_failure }
}

/// One `results.tsv` row: `module\tunit\trc\tseconds`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RunRow { pub module: String, pub unit: String, pub rc: i32, pub secs: u64 }

/// Parse runner rows; malformed lines are skipped.
/// # C: O(len(src))
pub(crate) fn run_rows(src: &str) -> Vec<RunRow> {
    src.lines().filter_map(|l| {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() < 3 { return None; }
        Some(RunRow { module: f[0].to_string(), unit: f[1].to_string(), rc: f[2].trim().parse().ok()?,
                      secs: f.get(3).and_then(|s| s.trim().parse().ok()).unwrap_or(0) })
    }).collect()
}

/// Parse manifest rows (`module\texe\tunit`) into `(module, unit)`.
/// # C: O(len(src))
pub(crate) fn manifest_units(src: &str) -> Vec<(String, String)> {
    src.lines().filter_map(|l| {
        let f: Vec<&str> = l.split('\t').collect();
        (f.len() >= 3).then(|| (f[0].to_string(), f[2].trim().to_string()))
    }).collect()
}

#[cfg(test)]
#[path = "tests/parse.rs"]
mod tests;
