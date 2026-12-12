//! Test-unit inventory. A conformance module's generated test list names
//! every unit as `{ "name", func_name }`; the runner executes `<exe> <unit>`.

/// Unit names declared by one module's generated test list, in file order.
/// # C: O(len(src))
pub(crate) fn testlist_units(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in src.lines() {
        let Some(rest) = line.trim_start().strip_prefix("{ \"") else { continue };
        let Some(end) = rest.find('"') else { continue };
        let name = &rest[..end];
        if !name.is_empty() && rest[end..].contains("func_") { out.push(name.to_string()); }
    }
    out
}

/// Test executable for `module`, relative to the build root.
/// # C: O(len(module))
pub(crate) fn test_exe_rel(module: &str) -> String {
    format!("{}/tests/x86_64-windows/{module}_test.exe", module_dir(module))
}

fn module_dir(module: &str) -> String {
    match module.strip_suffix(".exe") {
        // Wine keeps ntoskrnl.exe under dlls despite its suffix.
        Some(name) if module != "ntoskrnl.exe" => format!("programs/{name}"),
        _ => format!("dlls/{module}"),
    }
}

/// Generated test-list source for `module`, relative to the build root.
/// # C: O(len(module))
pub(crate) fn testlist_rel(module: &str) -> String { format!("{}/tests/testlist.c", module_dir(module)) }

/// Runner manifest rows: `module\texe\tunit`, one per unit.
/// # C: O(units)
pub(crate) fn manifest_rows(module: &str, units: &[String]) -> String {
    let exe = format!("{module}_test.exe");
    units.iter().map(|u| format!("{module}\t{exe}\t{u}\n")).collect()
}

#[cfg(test)]
#[path = "tests/units.rs"]
mod tests;
