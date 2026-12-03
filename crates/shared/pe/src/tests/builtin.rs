//! Runtime-module marks in the DOS stub and the lookup name they select.

use super::super::builtin::*;
use super::{image, OPT};
use alloc::vec::Vec;

const MARK_AT: usize = 64;

fn marked(mark: &[u8]) -> Vec<u8> { let mut b = image(); b[MARK_AT..MARK_AT + mark.len()].copy_from_slice(mark); b }

/// Export directory at RVA 0x1100 (file 0x500) naming `module`.
fn with_export_name(mut b: Vec<u8>, module: &[u8]) -> Vec<u8> {
    let dir = OPT + 112;
    b[dir..dir + 4].copy_from_slice(&0x1100u32.to_le_bytes()); b[dir + 4..dir + 8].copy_from_slice(&40u32.to_le_bytes());
    b[0x50c..0x510].copy_from_slice(&0x1180u32.to_le_bytes());
    b[0x580..0x580 + module.len()].copy_from_slice(module); b[0x580 + module.len()] = 0;
    b
}

#[test]
fn each_mark_is_read_from_the_bytes_after_the_dos_header() {
    assert_eq!(mark(&image()), Mark::Native);
    assert_eq!(mark(&marked(BUILTIN_MARK)), Mark::Builtin);
    assert_eq!(mark(&marked(PLACEHOLDER_MARK)), Mark::Placeholder);
}

#[test]
fn a_mark_needs_its_terminator_the_dos_magic_and_the_whole_window() {
    // Without the NUL the string is a prefix of something else, not the mark.
    let mut b = marked(BUILTIN_MARK); b[MARK_AT + BUILTIN_MARK.len() - 1] = b'X';
    assert_eq!(mark(&b), Mark::Native);
    let mut b = marked(PLACEHOLDER_MARK); b[0] = b'Z';
    assert_eq!(mark(&b), Mark::Native);
    // A file ending inside the 32-byte window carries no mark, even if the
    // string itself fits.
    let b = marked(BUILTIN_MARK);
    assert_eq!(mark(&b[..MARK_AT + 31]), Mark::Native);
    assert_eq!(mark(&b[..MARK_AT + 32]), Mark::Builtin);
}

#[test]
fn a_marked_file_is_looked_up_by_its_export_name_lowercased() {
    let b = with_export_name(marked(PLACEHOLDER_MARK), b"KERNEL32.dll");
    assert_eq!(lookup_name(&b, b"/windows/c/windows/system32/renamed.dll").as_deref(), Some(&b"kernel32.dll"[..]));
}

#[test]
fn a_file_without_exports_or_without_a_mark_is_looked_up_by_its_base_name() {
    let b = marked(PLACEHOLDER_MARK);
    assert_eq!(lookup_name(&b, b"/windows/c/windows/system32/User32.DLL").as_deref(), Some(&b"user32.dll"[..]));
    // An unmarked file's export name is not consulted.
    let b = with_export_name(image(), b"kernel32.dll");
    assert_eq!(lookup_name(&b, br"C:\windows\system32\mine.dll").as_deref(), Some(&b"mine.dll"[..]));
}

#[test]
fn a_non_ascii_name_names_no_runtime_module() {
    assert_eq!(lookup_name(&marked(PLACEHOLDER_MARK), "/windows/c/windows/system32/k\u{e9}rnel.dll".as_bytes()), None);
}

#[test]
fn a_side_by_side_copy_is_looked_up_by_the_module_it_was_built_as() {
    // Setup copies the v6 common-controls runtime module into its assembly
    // directory under the import's name; its export name selects the v6
    // runtime module, never the flat-name v5 one.
    let b = with_export_name(marked(BUILTIN_MARK), b"comctl32_v6.dll");
    let copy = br"C:\windows\winsxs\amd64_microsoft.windows.common-controls_6595b64144ccf1df_6.0.2600.2982_none_deadbeef\comctl32.dll";
    assert_eq!(lookup_name(&b, copy).as_deref(), Some(&b"comctl32_v6.dll"[..]));
}
