//! Windows NT path translation into the kernel VFS namespace.

extern crate alloc;
use alloc::string::String;

/// Lookup policy for every native Windows pathname walk. The VFS keeps the
/// dentry's stored name as its display spelling while its owning filesystem
/// applies the Unicode equivalence rule to the query.
/// # C: O(1)
pub(crate) fn windows_lookup_flags() -> vfs::LookupFlags {
    vfs::LookupFlags { case_insensitive: true, ..Default::default() }
}

/// Decode one NT `UNICODE_STRING` payload after the user copy. Unpaired
/// surrogates are malformed; valid pairs become one Rust scalar so the VFS
/// receives the supplied Unicode name.
pub(crate) fn decode_utf16(units: &[u16]) -> Option<String> {
    let mut output = String::new();
    let mut index = 0;
    while index < units.len() {
        let unit = units[index];
        let scalar = if (0xd800..=0xdbff).contains(&unit) {
            let next = *units.get(index + 1)?;
            if !(0xdc00..=0xdfff).contains(&next) { return None; }
            index += 1;
            0x1_0000 + (((unit - 0xd800) as u32) << 10) + (next - 0xdc00) as u32
        } else if (0xdc00..=0xdfff).contains(&unit) {
            return None;
        } else { unit as u32 };
        output.push(core::char::from_u32(scalar)?);
        index += 1;
    }
    Some(output)
}

/// Translate an absolute DOS/NT path to the Windows VFS root.
///
/// Drive-relative paths such as `C:foo` are deliberately rejected until the
/// runtime has a per-drive current-directory table.  Treating them as
/// `C:\\foo` would silently open a different file than Windows does.
pub fn normalize_path(raw: &str) -> Option<String> {
    if raw.chars().any(|c| c == '\0') { return None; }
    let path = raw.replace('\\', "/");
    let dos = path.strip_prefix("/??/").or_else(|| path.strip_prefix("/DosDevices/"));
    if let Some(unix) = dos.and_then(unix_namespace_path) { return lexical_normalize(&unix); }
    let path = dos.unwrap_or(&path);
    let path = if path.get(..4).is_some_and(|prefix| prefix.eq_ignore_ascii_case("UNC/")) {
        return normalize_unc(&path[4..]);
    } else if path.get(..8).is_some_and(|prefix| prefix.eq_ignore_ascii_case("//?/UNC/"))
        || path.get(..8).is_some_and(|prefix| prefix.eq_ignore_ascii_case("//./UNC/")) {
        return normalize_unc(&path[7..]);
    } else { path };
    if path.starts_with("//") { return normalize_unc(&path[2..]); }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        if !bytes[0].is_ascii_alphabetic() || bytes.get(2) != Some(&b'/') {
            return None;
        }
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let mut translated = String::from("/windows/");
        translated.push(drive);
        translated.push_str(&path[2..]);
        return lexical_normalize(&translated);
    }
    lexical_normalize(&path)
}

/// The DOS device `unix` names the Unix root: `\??\unix\etc` is `/etc`.
/// The device is matched without case; a name it only prefixes (`unixfoo`)
/// stays an ordinary DOS device. # C: O(path length)
fn unix_namespace_path(dos: &str) -> Option<String> {
    let device = dos.get(..UNIX_DEVICE.len())?;
    if !device.eq_ignore_ascii_case(UNIX_DEVICE) { return None; }
    let rest = &dos[UNIX_DEVICE.len()..];
    if !rest.starts_with('/') { return None; }
    Some(rest.into())
}

/// Whether absolute NT name `raw` names a DOS device that is no drive, UNC
/// or Unix path (`\??\HID#VID_045E&PID_028E#...#{guid}`): only the object
/// namespace resolves it, through the device link a driver published.
/// # C: O(path length)
pub fn names_dos_device_object(raw: &str) -> bool {
    raw.starts_with('\\') && normalize_path(raw).is_some_and(|path| !path.starts_with('/'))
}

/// DOS device whose subtree is the Unix namespace.
const UNIX_DEVICE: &str = "unix";

/// Translate an NT object name that has no `RootDirectory`.  NT object
/// attributes without a root name an absolute object, never the caller's
/// Linux current directory. # C: O(path length)
pub fn normalize_absolute_path(raw: &str) -> Option<String> {
    let path = normalize_path(raw)?;
    path.starts_with('/').then_some(path)
}

fn normalize_unc(path: &str) -> Option<String> {
    let mut components = path.split('/').filter(|part| !part.is_empty());
    let server = components.next()?;
    let share = components.next()?;
    if matches!(server, "." | "..") || matches!(share, "." | "..") { return None; }
    let suffix_parts = components.collect::<alloc::vec::Vec<_>>();
    let mut translated = String::from("/windows/unc/");
    translated.push_str(server);
    translated.push('/');
    translated.push_str(share);
    let suffix = suffix_parts.join("/");
    if !suffix.is_empty() {
        let suffix = lexical_normalize(&suffix)?;
        if suffix == ".." || suffix.starts_with("../") { return None; }
        if suffix != "." { translated.push('/'); translated.push_str(suffix.trim_start_matches('/')); }
    }
    Some(translated)
}

/// Render a canonical VFS path in the DOS spelling exposed by NT file
/// information replies.  The drive and UNC mounts are owned by this layer;
/// other absolute paths retain their root while adopting Windows separators.
pub fn render_windows_path(path: &str) -> Option<String> {
    if path.as_bytes().contains(&0) { return None; }
    if let Some(rest) = path.strip_prefix("/windows/unc/") {
        if rest.is_empty() { return None; }
        let mut output = String::from("\\\\");
        output.push_str(&rest.replace('/', "\\"));
        return Some(output);
    }
    if let Some(rest) = path.strip_prefix("/windows/") {
        let mut parts = rest.splitn(2, '/');
        let drive = parts.next()?;
        if drive.len() != 1 || !drive.as_bytes()[0].is_ascii_alphabetic() { return None; }
        let mut output = String::new();
        output.push(drive.as_bytes()[0].to_ascii_uppercase() as char);
        output.push(':');
        output.push('\\');
        if let Some(rest) = parts.next() { output.push_str(&rest.replace('/', "\\")); }
        return Some(output);
    }
    Some(path.replace('/', "\\"))
}

/// Translate one narrow NT loader path into the same canonical VFS name every
/// native file open uses. Loader candidate names come from `UNICODE_STRING`
/// units whose high byte is zero, so one byte is one code point; the DOS drive
/// mapping itself stays owned by `normalize_path`.
/// # C: O(path length)
// Sole production caller (dynamic.rs::FilesystemCatalog::probe) is
// x86-64-only; kept hosted-testable on every host arch.
#[cfg(any(test, target_arch = "x86_64"))]
pub fn normalize_narrow_path(raw: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    let mut text = String::with_capacity(raw.len());
    for byte in raw { text.push(*byte as char); }
    Some(normalize_absolute_path(&text)?.into_bytes())
}

/// Join a normalized relative NT name to a VFS directory path. Absolute names
/// remain rooted and therefore do not inherit the supplied directory. # C: O(path)
pub fn join_root_path(root: &str, relative: &str) -> Option<String> {
    if root.is_empty() || relative.is_empty() || relative.starts_with('/') { return None; }
    let mut joined = String::from(root);
    if !joined.ends_with('/') { joined.push('/'); }
    joined.push_str(relative);
    normalize_path(&joined)
}

/// Resolve an NT object name against its `RootDirectory` path. Absolute names
/// retain NT's root precedence; relative names require a directory root and
/// are joined through the canonical VFS path normalizer. # C: O(path)
pub fn resolve_object_path(root: Option<&str>, raw: &str) -> Option<String> {
    let path = normalize_path(raw)?;
    if path.starts_with('/') { return Some(path); }
    join_root_path(root?, &path)
}

fn lexical_normalize(path: &str) -> Option<String> {
    let absolute = path.starts_with('/');
    let drive_floor = if absolute && path.get(..9).is_some_and(|prefix| prefix.eq_ignore_ascii_case("/windows/")) {
        let rest = &path[9..];
        (rest.as_bytes().first().is_some_and(|drive| drive.is_ascii_alphabetic()) && rest.as_bytes().get(1) == Some(&b'/'))
            .then_some(2)
    } else { None };
    let mut parts: alloc::vec::Vec<&str> = alloc::vec::Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => match parts.last() {
                Some(last) if *last != ".." && drive_floor.is_none_or(|floor| parts.len() > floor) => { parts.pop(); }
                Some(_) if drive_floor.is_some_and(|floor| parts.len() <= floor) => return None,
                _ if !absolute => parts.push(".."),
                _ => {}
            },
            value => parts.push(value),
        }
    }
    let mut normalized = String::new();
    if absolute { normalized.push('/'); }
    for (index, part) in parts.iter().enumerate() {
        if index != 0 { normalized.push('/'); }
        normalized.push_str(part);
    }
    if normalized.is_empty() { normalized.push(if absolute { '/' } else { '.' }); }
    Some(normalized)
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use super::{join_root_path, names_dos_device_object, normalize_absolute_path, normalize_path, render_windows_path,
        resolve_object_path, windows_lookup_flags};

    /// A device interface path (`\\?\HID#...#{guid}` as `\??\HID#...`) is an
    /// object name, not a file path; drive, UNC, Unix, other absolute and
    /// root-relative names stay file paths.
    #[test]
    fn device_interface_names_resolve_in_the_object_namespace() {
        assert!(names_dos_device_object(r"\??\hid#vid_045e&pid_028e&xi_00#276&0000ffffffff028e045e&0&0&1#{6c53d5fd-6480-440f-b618-476750c5e1a6}"));
        assert!(names_dos_device_object(r"\DosDevices\MountPointManager"));
        for file in [r"\??\C:\windows\system32", r"\??\UNC\server\share\x", r"\??\unix\etc\hosts",
                     r"\Device\NamedPipe\x", r"windows\system32", r"\??\C:"] {
            assert!(!names_dos_device_object(file), "{file}");
        }
    }

    #[test]
    fn native_windows_lookup_uses_unicode_case_insensitive_vfs_policy() {
        let flags = windows_lookup_flags();
        assert!(flags.case_insensitive);
    }

    /// The names a runtime's own startup hands the kernel: its working
    /// directory, with and without the trailing separator its path builder
    /// leaves on, and the module candidates its loader walks. All of them
    /// reach the staged system directory, and the drive letter's spelling is
    /// not part of the name.
    #[test]
    fn runtime_startup_names_reach_the_staged_system_directory() {
        assert_eq!(normalize_path(r"\??\C:\windows"), Some(String::from("/windows/c/windows")));
        assert_eq!(normalize_path(r"\??\C:\windows\"), Some(String::from("/windows/c/windows")));
        assert_eq!(normalize_path(r"\??\C:\windows\system32\kernel32.dll"),
            Some(String::from("/windows/c/windows/system32/kernel32.dll")));
        assert_eq!(normalize_path(r"\??\c:\WINDOWS\SYSTEM32\ntdll.dll"),
            Some(String::from("/windows/c/WINDOWS/SYSTEM32/ntdll.dll")));
        assert_eq!(normalize_path(r"C:\windows\system32"),
            Some(String::from("/windows/c/windows/system32")));
        assert_eq!(render_windows_path("/windows/c/windows"), Some(String::from(r"C:\windows")));
    }

    #[test]
    fn maps_absolute_drive_paths_to_windows_root() {
        assert_eq!(normalize_path(r"C:\Games\Example\data.pak"),
            Some(String::from("/windows/c/Games/Example/data.pak")));
        assert_eq!(normalize_path(r"\??\D:\Temp\note.txt"),
            Some(String::from("/windows/d/Temp/note.txt")));
    }

    #[test]
    fn maps_dos_and_nt_unc_paths_to_one_canonical_vfs_root() {
        assert_eq!(normalize_path(r"\\server\Share\Games\data.pak"),
            Some(String::from("/windows/unc/server/Share/Games/data.pak")));
        assert_eq!(normalize_path(r"\??\UNC\server\Share\Games\data.pak"),
            Some(String::from("/windows/unc/server/Share/Games/data.pak")));
        assert_eq!(normalize_path(r"\\?\UNC\server\Share\Games\data.pak"),
            Some(String::from("/windows/unc/server/Share/Games/data.pak")));
        assert_eq!(normalize_path(r"\\server\Share\Games\.\Demo\..\data.pak"),
            Some(String::from("/windows/unc/server/Share/Games/data.pak")));
    }

    #[test]
    fn rejects_unc_paths_without_server_and_share() {
        assert_eq!(normalize_path(r"\\"), None);
        assert_eq!(normalize_path(r"\\server"), None);
        assert_eq!(normalize_path(r"\\server\..\data"), None);
    }

    #[test]
    fn preserves_non_drive_absolute_paths() {
        assert_eq!(normalize_path(r"\Device\Null"), Some(String::from("/Device/Null")));
        assert_eq!(normalize_path(r"\DosDevices\C:\"),
            Some(String::from("/windows/c")));
    }

    #[test]
    fn rejects_drive_relative_paths() {
        assert_eq!(normalize_path(r"C:relative.txt"), None);
        assert_eq!(normalize_path(r"1:\invalid"), None);
    }

    #[test]
    fn collapses_windows_dot_segments_without_escaping_the_drive_root() {
        assert_eq!(normalize_path(r"C:\Games\.\Demo\..\data.pak"),
            Some(String::from("/windows/c/Games/data.pak")));
        assert_eq!(normalize_path(r"C:\..\..\data.pak"), None);
        assert_eq!(normalize_path(r"C:\Games\\data.pak"),
            Some(String::from("/windows/c/Games/data.pak")));
    }

    #[test]
    fn rejects_embedded_nul_before_vfs_lookup() {
        assert_eq!(normalize_path("C:\\Games\\bad\0name"), None);
    }

    #[test]
    fn rejects_relative_object_names_without_a_root_directory() {
        assert_eq!(normalize_absolute_path("notepad.exe"), None);
        assert_eq!(normalize_absolute_path(r"C:\Windows\notepad.exe"),
            Some(String::from("/windows/c/Windows/notepad.exe")));
    }

    #[test]
    fn rejects_escape_past_a_drive_root() {
        assert_eq!(normalize_path("/windows/c/.."), None);
        assert_eq!(normalize_path("/windows/c/Games/../../etc"), None);
    }

    #[test]
    fn object_name_root_handles_relative_and_absolute_names() {
        assert_eq!(resolve_object_path(Some("/windows/c/Windows"), "System32/notepad.exe"),
            Some(String::from("/windows/c/Windows/System32/notepad.exe")));
        assert_eq!(resolve_object_path(Some("/windows/c/Windows"), r"C:\\Temp\\note.txt"),
            Some(String::from("/windows/c/Temp/note.txt")));
        assert_eq!(resolve_object_path(None, "System32/notepad.exe"), None);
    }

    #[test]
    fn joins_relative_names_to_the_canonical_root() {
        assert_eq!(join_root_path("/windows/c/Games", "data.pak"),
            Some(String::from("/windows/c/Games/data.pak")));
        assert_eq!(join_root_path("/windows/c/Games", "..\\data.pak"),
            Some(String::from("/windows/c/data.pak")));
        assert_eq!(join_root_path("/windows/c", "..\\data.pak"), None);
        assert_eq!(join_root_path("/windows/c/Games", "/absolute"), None);
    }

    #[test]
    fn renders_canonical_drive_paths_for_nt_replies() {
        assert_eq!(render_windows_path("/windows/c/Games/data.pak"), Some(String::from(r"C:\Games\data.pak")));
        assert_eq!(render_windows_path("/windows/d"), Some(String::from(r"D:\")));
    }

    #[test]
    fn renders_canonical_unc_paths_for_nt_replies() {
        assert_eq!(render_windows_path("/windows/unc/server/Share/data.pak"),
            Some(String::from(r"\\server\Share\data.pak")));
    }

    #[test]
    fn renders_non_drive_paths_without_changing_root() {
        assert_eq!(render_windows_path("/Device/Null"), Some(String::from(r"\Device\Null")));
    }

    #[test]
    fn narrow_loader_paths_use_the_one_drive_mapping() {
        assert_eq!(super::normalize_narrow_path(b"C:\\windows\\system32\\imm32.dll").as_deref(),
            Some(&b"/windows/c/windows/system32/imm32.dll"[..]));
        assert_eq!(super::normalize_narrow_path(b"Z:\\usr\\lib\\foo.dll").as_deref(),
            Some(&b"/windows/z/usr/lib/foo.dll"[..]));
        assert_eq!(super::normalize_narrow_path(b"\\??\\C:\\imm32.dll").as_deref(),
            Some(&b"/windows/c/imm32.dll"[..]));
    }

    #[test]
    fn narrow_loader_paths_reject_names_with_no_absolute_root() {
        assert_eq!(super::normalize_narrow_path(b"imm32.dll"), None);
        assert_eq!(super::normalize_narrow_path(b"C:imm32.dll"), None);
        assert_eq!(super::normalize_narrow_path(b"1:\\imm32.dll"), None);
    }

    #[test]
    fn utf16_boundaries_accept_pairs_and_reject_unpaired_surrogates() {
        assert_eq!(super::decode_utf16(&[0xd83d, 0xde00]).as_deref(), Some("😀"));
        assert_eq!(super::decode_utf16(&[0xd83d]), None);
        assert_eq!(super::decode_utf16(&[0xde00]), None);
        assert_eq!(super::decode_utf16(&[b'A' as u16, 0xd83d, b'B' as u16]), None);
    }

    /// `\??\unix\` and its `\DosDevices\` spelling name the Unix root,
    /// which is how a typed `/` path reaches the kernel; a drive letter keeps
    /// its own mapping and a name that only begins with `unix` is not it.
    #[test]
    fn unix_dos_device_names_the_unix_root() {
        assert_eq!(normalize_path(r"\??\unix\").as_deref(), Some("/"));
        assert_eq!(normalize_path(r"\??\unix\etc\hosts").as_deref(), Some("/etc/hosts"));
        assert_eq!(normalize_path(r"\??\UNIX\etc").as_deref(), Some("/etc"));
        assert_eq!(normalize_path(r"\??\unix/etc").as_deref(), Some("/etc"));
        assert_eq!(normalize_path(r"\DosDevices\unix\usr\..\etc").as_deref(), Some("/etc"));
        assert_eq!(normalize_absolute_path(r"\??\unix\..\..").as_deref(), Some("/"));
        assert_eq!(normalize_absolute_path(r"\??\unixfoo\etc"), None);
        assert_eq!(normalize_absolute_path(r"\??\unix"), None);
        assert_eq!(normalize_path(r"\??\Z:\").as_deref(), Some("/windows/z"));
        assert_eq!(normalize_path(r"unix\etc").as_deref(), Some("unix/etc"));
    }
}
