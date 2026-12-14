use super::*;

#[test]
fn acceptance_requires_nonempty_passing_units_even_when_stock_wine_fails() {
    let accepted = |side: &Side| super::accepted(side, &base());
    assert!(!accepted(&Side::default()));
    assert!(!accepted(&base()));
    assert!(!accepted(&oxide()));
    let manifest = "ntdll\tntdll_test.exe\tatom\n";
    let rows = "ntdll\tatom\t0\t1\n";
    assert!(!accepted(&build_side(manifest, "", |_, _| unreachable!())));
    let empty = build_side(manifest, rows, |_, u| summary(u, 0, 0));
    assert!(!accepted(&empty));
    assert!(render("sample", &empty, &base()).contains("| ntdll:atom | empty |"));
    assert!(!accepted(&build_side(manifest, rows, |_, _| String::new())));
    assert!(accepted(&build_side(manifest, rows, |_, u| summary(u, 1, 0))));
}

#[test]
fn generated_packing_assertions_require_matching_clean_summaries() {
    let make = |n| build_side("user32\tu.exe\tgenerated\n", "user32\tgenerated\t0\t1\n", |_, u| summary(u, n, 0));
    assert!(accepted(&make(0), &make(0)));
    assert!(!accepted(&make(0), &make(1)));
    assert!(!accepted(&make(0), &Side::default()));
}

const MANIFEST: &str = "ntdll\tntdll_test.exe\tatom\nntdll\tntdll_test.exe\tfile\nntdll\tntdll_test.exe\tpath\nversion\tversion_test.exe\tinfo\n";

fn summary(unit: &str, n: u64, fails: u64) -> String {
    format!("0104:{unit}: {n} tests executed (0 marked as todo, 0 as flaky, {fails} failures), 0 skipped.\n")
}

fn logs(unit: &str, fails: u64) -> String {
    let mut s = String::new();
    for i in 0..fails { s.push_str(&format!("{unit}.c:{i}: Test failed: wrong | value\n")); }
    s + &summary(unit, 10, fails)
}

fn base() -> Side {
    build_side(MANIFEST, "ntdll\tatom\t0\t1\nntdll\tfile\t1\t1\nntdll\tpath\t0\t1\nversion\tinfo\t0\t1\n",
               |_, u| logs(u, if u == "file" { 1 } else { 0 }))
}

fn oxide() -> Side {
    // atom crashes, file fails more, path times out, version never reached.
    build_side(MANIFEST, "ntdll\tatom\t5\t1\nntdll\tfile\t3\t1\nntdll\tpath\t124\t60\n", |_, u| match u {
        "atom" => "atom.c:1: Test failed: before crash\n".into(),
        "file" => logs("file", 3),
        "path" => "wtrun: timeout\n".into(),
        _ => String::new(),
    })
}

#[test]
fn todo_successes_are_visible_without_changing_acceptance() {
    let side = build_side(MANIFEST, "ntdll\tfile\t3\t1\n", |_, u| {
        String::from("file.c:1: Test failed: wrong value\nfile.c:2: Test succeeded inside todo block\nfile.c:3: Test succeeded inside flaky todo block\n")
            + &summary(u, 10, 3)
    });
    assert_eq!(side.units[&("ntdll".into(), "file".into())].outcome, Outcome::Fail);
    let report = render("sample", &side, &base());
    assert!(report.contains("| ntdll:file | 1 / 2 / 3 | 1 / 0 / 1 |"));
    assert!(report.contains("| ntdll:atom | - | 0 / 0 / 0 |"));
}

#[test]
fn unreached_units_are_not_run() {
    let o = oxide();
    assert_eq!(o.units[&("version".into(), "info".into())].outcome, Outcome::NotRun);
    let t = module_tallies(&o);
    assert_eq!(t[0].0, "ntdll");
    assert_eq!((t[0].1.crash, t[0].1.fail, t[0].1.timeout), (1, 1, 1));
    assert_eq!(t[1].1.not_run, 1);
}

#[test]
fn regressions_rank_lost_units_first() {
    let r = regressions(&oxide(), &base());
    let names: Vec<&str> = r.iter().map(|r| r.unit.as_str()).collect();
    assert_eq!(names, vec!["atom", "path", "info", "file"]);
    let file = r.iter().find(|r| r.unit == "file").unwrap();
    assert_eq!((file.extra_failed, file.files.clone()), (2, vec![("file.c".into(), 2)]));
}

#[test]
fn equal_failures_on_both_sides_are_not_oxide_only() {
    let b = base();
    let same = build_side(MANIFEST, "ntdll\tatom\t0\t1\nntdll\tfile\t1\t1\nntdll\tpath\t0\t1\nversion\tinfo\t0\t1\n",
                          |_, u| logs(u, if u == "file" { 1 } else { 0 }));
    assert!(regressions(&same, &b).is_empty());
}

#[test]
fn render_escapes_pipes_and_totals() {
    let md = render("MEASURED", &oxide(), &base());
    assert!(md.contains("| ntdll | 3 | 0 | 1 | 1 | 1 | 0 | 3 | 2 | 1 | 0 | 0 | 1 | 0% | 67% |"), "{md}");
    assert!(md.contains("| **total** | 4 | 0 |"));
    assert!(md.contains("wrong \\| value"));
    assert!(md.contains("| ntdll | 2 | 1 |"));
}

#[test]
fn rows_outside_the_manifest_are_not_compared() {
    let side = build_side("ntdll\tntdll_test.exe\tatom\n", "ntdll\tatom\t0\t1\nuser32\tclass\t0\t1\n", |_, u| logs(u, 0));
    assert_eq!(side.order.len(), 1);
    assert_eq!(module_tallies(&side).len(), 1);
}
