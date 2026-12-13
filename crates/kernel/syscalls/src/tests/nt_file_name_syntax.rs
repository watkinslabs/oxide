use super::*;

fn ok(trailing: bool) -> Result<NameSyntax, u64> { Ok(NameSyntax { trailing_separator: trailing }) }

/// Unrooted names: syntax failures named before any lookup, and the names
/// whose outcome is left to the lookup.
#[test]
fn unrooted_names_follow_the_nt_element_rules() {
    let cases: &[(&str, Result<NameSyntax, u64>)] = &[
        (r"\??\C:\windows\system32\kernel32.dll", ok(false)),
        (r"\??\C:\\windows\system32\kernel32.dll", ok(false)),
        (r"\??\C:\windows\system32\", ok(true)),
        (r"\??\C:\\\windows\system32\kernel32.dll", Err(STATUS_OBJECT_NAME_INVALID)),
        (r"\??\C:\windows\\system32\kernel32.dll", Err(STATUS_OBJECT_NAME_INVALID)),
        (r"\??\C:\windows\system32\.\kernel32.dll", Err(STATUS_OBJECT_NAME_INVALID)),
        (r"\??\C:\windows\system32\..\system32\kernel32.dll", Err(STATUS_OBJECT_NAME_INVALID)),
        (r"\??\C:\.\windows\system32\kernel32.dll", Err(STATUS_OBJECT_NAME_INVALID)),
        (r"\??\C:\windows\system32\kernel32.dll   ", ok(false)),
        (r"\??\C:\windows\system32\kernel32.dll..", ok(false)),
        (r"\??\C:\windows/system32/kernel32.dll", Err(STATUS_OBJECT_NAME_INVALID)),
        (r"\??\C:\windows\system32\kernel32.dll*", Err(STATUS_OBJECT_NAME_INVALID)),
        (r"\??\C:\windows\system32?\kernel32.dll", Err(STATUS_OBJECT_NAME_INVALID)),
        (r"C:\windows\system32?\kernel32.dll", Err(STATUS_OBJECT_PATH_SYNTAX_BAD)),
        (r"/??\C:\windows\system32\kernel32.dll", Err(STATUS_OBJECT_PATH_SYNTAX_BAD)),
        (r"\??/C:\windows\system32\kernel32.dll", Err(STATUS_OBJECT_PATH_NOT_FOUND)),
        (r"\??\C:/windows\system32\kernel32.dll", Err(STATUS_OBJECT_PATH_NOT_FOUND)),
        (r"\??\C:\windows\system32\\", Err(STATUS_OBJECT_NAME_INVALID)),
        (r"\??\C:\windows\system32\kernel32.dll\", ok(true)),
        ("\\??\\C:\\windows\\sys\u{1}", Err(STATUS_OBJECT_NAME_INVALID)),
        ("\\??\\C:\\windows\\sys\0", Err(STATUS_OBJECT_NAME_INVALID)),
        (r"\??\", Err(STATUS_OBJECT_NAME_INVALID)),
        (r"\??\C:\", ok(false)),
        (r"\??\C:\\", ok(false)),
        ("\\\\?\\", Err(STATUS_OBJECT_NAME_INVALID)),
        (r"/??\C:\", Err(STATUS_OBJECT_PATH_SYNTAX_BAD)),
        (r"\??\C:/", Err(STATUS_OBJECT_NAME_NOT_FOUND)),
        (r"\??/C:", Err(STATUS_OBJECT_NAME_NOT_FOUND)),
        (r"\??/C:\", Err(STATUS_OBJECT_PATH_NOT_FOUND)),
        (r"\??\C:\windows\.", Err(STATUS_OBJECT_NAME_INVALID)),
        (r"\??\C:\windows\.\", Err(STATUS_OBJECT_NAME_INVALID)),
        (r"\??\C:\windows\..", Err(STATUS_OBJECT_NAME_INVALID)),
        (r"\??\C:\windows\..\", Err(STATUS_OBJECT_NAME_INVALID)),
        ("", Err(STATUS_OBJECT_PATH_SYNTAX_BAD)),
        (r"\Device\Null", ok(false)),
        (r"\dosdevices\C:\x", ok(false)),
        (r"\??\nul", ok(false)),
    ];
    for (name, want) in cases { assert_eq!(check(name, false), *want, "{name}"); }
}

/// The Unix device admits `/` after its name and any non-NUL character in
/// its elements; dot elements stay refused.
#[test]
fn unix_device_elements_admit_unix_characters() {
    assert_eq!(check(r"\??\unix\etc\hosts", false), ok(false));
    assert_eq!(check(r"\??\unix/etc", false), ok(false));
    assert_eq!(check(r"\??\unix\tmp\a*b?", false), ok(false));
    assert_eq!(check(r"\??\unix\tmp\..\etc", false), Err(STATUS_OBJECT_NAME_INVALID));
    assert_eq!(check(r"\??\unixfoo/x\y", false), Err(STATUS_OBJECT_PATH_NOT_FOUND));
}

/// Names relative to a root directory: a leading separator is a parameter
/// error, elements follow the unrooted rules, and empty names the root.
#[test]
fn rooted_names_follow_the_nt_element_rules() {
    let cases: &[(&str, Result<NameSyntax, u64>)] = &[
        (r"system32\kernel32.dll", ok(false)),
        (r"system32\", ok(true)),
        (r"system32\\", Err(STATUS_OBJECT_NAME_INVALID)),
        (r"\system32\kernel32.dll", Err(STATUS_INVALID_PARAMETER)),
        (r"/system32\kernel32.dll", Err(STATUS_OBJECT_NAME_INVALID)),
        (r".\system32\kernel32.dll", Err(STATUS_OBJECT_NAME_INVALID)),
        (r"..\windows\system32\kernel32.dll", Err(STATUS_OBJECT_NAME_INVALID)),
        (".", Err(STATUS_OBJECT_NAME_INVALID)),
        ("..", Err(STATUS_OBJECT_NAME_INVALID)),
        ("sys\u{1}", Err(STATUS_OBJECT_NAME_INVALID)),
        ("", ok(false)),
        ("...", ok(false)),
    ];
    for (name, want) in cases { assert_eq!(check(name, true), *want, "{name}"); }
}
