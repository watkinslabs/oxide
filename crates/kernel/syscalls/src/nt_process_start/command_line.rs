//! Image name and command line of a parentless process (`31e§5`): argv[0] is
//! replaced by the image's DOS path and the vector is quoted into one
//! command line that parses back into the same vector.

use alloc::{string::String, vec::Vec};

/// Longest command line, in UTF-16 units, a process may start with.
pub const MAX_COMMAND_LINE_UNITS: usize = 32_767;
const NT_DOS_DEVICES: &str = "\\??\\";
const WIN32_FILE_NAMESPACE: &str = "\\\\?\\";

/// DOS path of an NT file name: a drive name loses its `\??\` prefix, any
/// other keeps its name in the Win32 file namespace (`\\?\`). # C: O(name)
pub fn dos_path(nt_name: &str) -> String {
    let Some(rest) = nt_name.strip_prefix(NT_DOS_DEVICES) else { return String::from(nt_name) };
    if rest.as_bytes().get(1) == Some(&b':') { return String::from(rest); }
    let mut out = String::from(WIN32_FILE_NAMESPACE);
    out.push_str(rest);
    out
}

/// The vector the command line is built from: the image's DOS path, then
/// argv[1..] as text. # C: O(argv bytes)
pub fn image_argv(image: &str, argv: &[Vec<u8>]) -> Vec<String> {
    let mut out = Vec::with_capacity(argv.len().max(1));
    out.push(String::from(image));
    out.extend(argv.iter().skip(1).map(|arg| String::from_utf8_lossy(arg).into_owned()));
    out
}

/// Quote `argv` into one command line. The first argument, and any argument
/// that is empty or holds a space or tab, is quoted; a `"` is escaped with a
/// backslash and the backslashes before it doubled; backslashes before a
/// closing quote are doubled; other backslashes stay. `None` past
/// `MAX_COMMAND_LINE_UNITS`. # C: O(argv bytes)
pub fn build(argv: &[String]) -> Option<String> {
    let mut out = String::new();
    for (index, arg) in argv.iter().enumerate() {
        if index != 0 { out.push(' '); }
        let space = index == 0 || arg.is_empty() || arg.contains([' ', '\t']);
        let quote = arg.contains('"');
        if space { out.push('"'); }
        let mut backslashes = 0usize;
        if space || quote {
            for c in arg.chars() {
                if c == '\\' { backslashes += 1; } else {
                    if c == '"' { for _ in 0..=backslashes { out.push('\\'); } }
                    backslashes = 0;
                }
                out.push(c);
            }
        } else { out.push_str(arg); }
        if space {
            for _ in 0..backslashes { out.push('\\'); }
            out.push('"');
        }
    }
    (out.encode_utf16().count() < MAX_COMMAND_LINE_UNITS).then_some(out)
}
