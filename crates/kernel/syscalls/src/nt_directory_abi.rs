//! Pure path rules for the NT object-directory adapter.

use alloc::string::String;

/// A path element is empty: a doubled or trailing `\`.
pub const STATUS_OBJECT_NAME_INVALID: u64 = 0xc000_0033;
/// A rooted name is absolute, or an unrooted name is relative.
pub const STATUS_OBJECT_PATH_SYNTAX_BAD: u64 = 0xc000_003b;

/// Normalize an absolute NT object path without consulting the namespace:
/// only `\` separates elements, and `/`, `.` and `..` are name characters.
/// # C: O(N)
pub fn normalize_path(path: &str) -> Option<String> {
    if !path.starts_with('\\') { return None; }
    if path == "\\" { return Some("\\".into()); }
    if path[1..].split('\\').any(str::is_empty) { return None; }
    Some(path.into())
}

/// Join an `OBJECT_ATTRIBUTES` root directory path with its name. A rooted
/// name must be relative and an unrooted one absolute
/// (`STATUS_OBJECT_PATH_SYNTAX_BAD`); an empty element is
/// `STATUS_OBJECT_NAME_INVALID`. # C: O(N)
pub fn join_path(root: Option<&str>, name: &str) -> Result<String, u64> {
    let Some(root) = root else {
        if !name.starts_with('\\') { return Err(STATUS_OBJECT_PATH_SYNTAX_BAD); }
        return normalize_path(name).ok_or(STATUS_OBJECT_NAME_INVALID);
    };
    if name.starts_with('\\') { return Err(STATUS_OBJECT_PATH_SYNTAX_BAD); }
    if name.split('\\').any(str::is_empty) { return Err(STATUS_OBJECT_NAME_INVALID); }
    let mut result = normalize_path(root).ok_or(STATUS_OBJECT_NAME_INVALID)?;
    if result != "\\" { result.push('\\'); }
    result.push_str(name);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_and_root_relative_paths_are_joined() {
        assert_eq!(normalize_path("\\KnownDlls"), Some("\\KnownDlls".into()));
        assert_eq!(join_path(Some("\\"), "KnownDlls").as_deref(), Ok("\\KnownDlls"));
        assert_eq!(join_path(Some("\\BaseNamedObjects"), "Global\\Child").as_deref(), Ok("\\BaseNamedObjects\\Global\\Child"));
        assert_eq!(join_path(None, "\\BaseNamedObjects\\x").as_deref(), Ok("\\BaseNamedObjects\\x"));
    }

    /// An unrooted relative name and a rooted absolute one are both syntax
    /// errors; an empty element is an invalid name; `/`, `.` and `..` are
    /// characters of a name.
    #[test]
    fn root_and_name_shapes_decide_the_status() {
        assert_eq!(join_path(None, "Local\\App"), Err(STATUS_OBJECT_PATH_SYNTAX_BAD));
        assert_eq!(join_path(Some("\\BaseNamedObjects"), "\\App"), Err(STATUS_OBJECT_PATH_SYNTAX_BAD));
        assert_eq!(join_path(None, "\\A\\\\B"), Err(STATUS_OBJECT_NAME_INVALID));
        assert_eq!(join_path(Some("\\A"), "B\\"), Err(STATUS_OBJECT_NAME_INVALID));
        assert_eq!(join_path(Some("\\BaseNamedObjects"), "MyApp/1.0/..").as_deref(), Ok("\\BaseNamedObjects\\MyApp/1.0/.."));
        assert_eq!(normalize_path("KnownDlls"), None);
        assert_eq!(normalize_path("\\"), Some("\\".into()));
    }
}
