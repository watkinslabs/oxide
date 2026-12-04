//! Pure path rules for the NT object-directory adapter.

use alloc::string::String;

/// Normalize an NT object path without consulting the namespace. # C: O(N)
pub fn normalize_path(path: &str) -> Option<String> {
    if path.is_empty() || !path.starts_with('\\') || path.contains('/') { return None; }
    if path == "\\" { return Some("\\".into()); }
    let mut result = String::from("\\");
    for component in path.split('\\').skip(1) {
        if component.is_empty() || component == "." || component == ".." { return None; }
        if result.len() > 1 { result.push('\\'); }
        result.push_str(component);
    }
    Some(result)
}

/// Join an OBJECT_ATTRIBUTES root directory with its relative name. # C: O(N)
pub fn join_path(root: Option<&str>, name: &str) -> Option<String> {
    if name.starts_with('\\') { return normalize_path(name); }
    if name.is_empty() || name.contains('/') { return None; }
    let root = normalize_path(root.unwrap_or("\\"))?;
    let mut result = root;
    for component in name.split('\\') {
        if component.is_empty() || component == "." || component == ".." { return None; }
        if result != "\\" { result.push('\\'); }
        result.push_str(component);
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_and_root_relative_paths_are_normalized() {
        assert_eq!(normalize_path("\\KnownDlls"), Some("\\KnownDlls".into()));
        assert_eq!(join_path(Some("\\"), "KnownDlls").as_deref(), Some("\\KnownDlls"));
        assert_eq!(join_path(Some("\\BaseNamedObjects"), "Child").as_deref(), Some("\\BaseNamedObjects\\Child"));
    }

    #[test]
    fn malformed_object_paths_are_rejected() {
        for path in ["", "KnownDlls", "\\", "\\A\\..\\B", "\\A/B"] {
            if path == "\\" { assert!(normalize_path(path).is_some()); }
            else { assert!(normalize_path(path).is_none(), "path must be rejected: {path}"); }
        }
    }
}
