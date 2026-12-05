//! Which hive an NT key path selects, and how a path that selects none fails.

use super::*;

fn n(text: &str) -> &NameStr { NameStr::new(text) }

const STATUS_OBJECT_NAME_NOT_FOUND: u64 = 0xc000_0034;
const STATUS_OBJECT_NAME_INVALID: u64 = 0xc000_0033;
const STATUS_OBJECT_PATH_NOT_FOUND: u64 = 0xc000_003a;
const STATUS_OBJECT_PATH_SYNTAX_BAD: u64 = 0xc000_003b;
const OWN: &str = "S-1-5-21-1000";

#[test]
fn the_machine_hive_keeps_the_path_beneath_it_spelled_as_asked() {
    assert_eq!(classify_absolute(n("\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager"), OWN),
        Ok((ROOT_MACHINE, "System\\CurrentControlSet\\Control\\Session Manager".into())));
    assert_eq!(classify_absolute(n("\\REGISTRY\\MACHINE\\Software\\Oxide"), OWN), Ok((ROOT_MACHINE, "Software\\Oxide".into())));
    assert_eq!(classify_absolute(n("\\Registry\\Machine"), OWN), Ok((ROOT_MACHINE, Name::new())));
}

#[test]
fn the_class_registrations_are_one_hive_under_either_spelling() {
    assert_eq!(classify_absolute(n("\\Registry\\Machine\\Software\\Classes"), OWN), Ok((ROOT_CLASSES, Name::new())));
    assert_eq!(classify_absolute(n("\\Registry\\Machine\\SOFTWARE\\CLASSES\\.txt"), OWN), Ok((ROOT_CLASSES, ".txt".into())));
    // A key whose name merely begins with the same letters is not that hive.
    assert_eq!(classify_absolute(n("\\Registry\\Machine\\Software\\ClassesOfIts Own"), OWN),
        Ok((ROOT_MACHINE, "Software\\ClassesOfIts Own".into())));
}

#[test]
fn the_component_after_the_user_hive_selects_the_callers_hive_or_the_default_user() {
    // The runtime opens the current user's hive by its security identifier;
    // that identifier selects the hive and is not a subkey name.
    assert_eq!(classify_absolute(n("\\Registry\\User\\S-1-5-21-1000\\Control Panel\\Desktop"), OWN), Ok((ROOT_CURRENT_USER, "Control Panel\\Desktop".into())));
    assert_eq!(classify_absolute(n("\\Registry\\User\\s-1-5-21-1000"), OWN), Ok((ROOT_CURRENT_USER, Name::new())));
    assert_eq!(classify_absolute(n("\\Registry\\User\\.Default\\Environment"), OWN), Ok((ROOT_USERS, ".Default\\Environment".into())));
    assert_eq!(classify_absolute(n("\\Registry\\User\\.DEFAULT"), OWN), Ok((ROOT_USERS, ".DEFAULT".into())));
    assert_eq!(classify_absolute(n("\\Registry\\User"), OWN), Ok((ROOT_USERS, Name::new())));
    // No other account's hive is served.
    assert_eq!(classify_absolute(n("\\Registry\\User\\S-1-5-18"), OWN), Err(STATUS_OBJECT_NAME_NOT_FOUND));
    assert_eq!(classify_absolute(n("\\Registry\\User\\S-1-5-21-2000\\Software"), OWN), Err(STATUS_OBJECT_PATH_NOT_FOUND));
}

#[test]
fn an_unknown_component_is_a_missing_path_only_while_more_path_follows_it() {
    assert_eq!(classify_absolute(n("\\Registry\\Nowhere\\Deeper"), OWN), Err(STATUS_OBJECT_PATH_NOT_FOUND));
    assert_eq!(classify_absolute(n("\\Registry\\Nowhere"), OWN), Err(STATUS_OBJECT_NAME_NOT_FOUND));
    assert_eq!(classify_absolute(n("\\Elsewhere\\Deeper"), OWN), Err(STATUS_OBJECT_PATH_NOT_FOUND));
    assert_eq!(classify_absolute(n("\\Elsewhere"), OWN), Err(STATUS_OBJECT_NAME_NOT_FOUND));
    assert_eq!(classify_absolute(n("\\Registry"), OWN), Err(STATUS_OBJECT_NAME_NOT_FOUND));
}

#[test]
fn an_absolute_path_must_begin_at_the_namespace_root() {
    assert_eq!(classify_absolute(n("Registry\\Machine"), OWN), Err(STATUS_OBJECT_PATH_SYNTAX_BAD));
    assert_eq!(classify_absolute(n(""), OWN), Err(STATUS_OBJECT_PATH_SYNTAX_BAD));
}

#[test]
fn a_relative_path_must_not_restate_the_root_it_is_already_inside() {
    assert_eq!(classify_relative(n("\\Registry\\Machine")), Err(STATUS_OBJECT_PATH_SYNTAX_BAD));
    assert_eq!(classify_relative(n("Control Panel\\Desktop")), Ok("Control Panel\\Desktop".into()));
    assert_eq!(classify_relative(n("")), Ok(Name::new()));
}

/// A run of separators after a key element ends it, as the key lookup
/// skips them; only straight after the registry root does an empty element
/// name a missing key. An element over 256 units is invalid.
#[test]
fn a_doubled_separator_inside_a_key_path_is_one_separator() {
    assert_eq!(classify_absolute(n("\\Registry\\Machine\\Software\\\\Oxide"), OWN), Ok((ROOT_MACHINE, "Software\\Oxide".into())));
    assert_eq!(classify_absolute(n("\\Registry\\Machine\\\\Software"), OWN), Ok((ROOT_MACHINE, "Software".into())));
    assert_eq!(classify_relative(n("Software\\\\Vendor\\App")), Ok("Software\\Vendor\\App".into()));
    assert_eq!(classify_absolute(n("\\Registry\\\\Machine"), OWN), Err(STATUS_OBJECT_NAME_NOT_FOUND));
    let long = "k".repeat(257);
    assert_eq!(classify_relative(n(&long)), Err(0xc000_000d));
    assert_eq!(classify_relative(n(&"k".repeat(256))), Ok("k".repeat(256).into()));
}

#[test]
fn a_path_holding_an_unpaired_surrogate_keeps_it() {
    // \Registry\Machine\Software\<D800>x: a name the object server stores
    // as given, whatever its units.
    let mut units: alloc::vec::Vec<u16> = "\\Registry\\Machine\\Software\\".encode_utf16().collect();
    units.extend([0xd800, u16::from(b'x')]);
    let (root, within) = classify_absolute(&Name::from_utf16(&units), OWN).unwrap();
    assert_eq!(root, ROOT_MACHINE);
    let mut expected: alloc::vec::Vec<u16> = "Software\\".encode_utf16().collect();
    expected.extend([0xd800, u16::from(b'x')]);
    assert_eq!(within.to_utf16(), expected);
}

#[test]
fn trailing_separators_name_the_key_before_them() {
    // The device enumerator opens its cached roots spelled with a trailing
    // separator ("System\CurrentControlSet\Enum\"); a create of
    // "Subkey\\" makes "Subkey". The owner never sees the empty tail.
    assert_eq!(classify_relative(n("System\\CurrentControlSet\\Enum\\")), Ok("System\\CurrentControlSet\\Enum".into()));
    assert_eq!(classify_relative(n("Subkey4\\\\")), Ok("Subkey4".into()));
    assert_eq!(classify_absolute(n("\\Registry\\Machine\\Software\\"), OWN), Ok((ROOT_MACHINE, "Software".into())));
    assert_eq!(classify_absolute(n("\\Registry\\Machine\\\\"), OWN), Ok((ROOT_MACHINE, Name::new())));
    // Only separators after the namespace root name nothing at all.
    assert_eq!(classify_absolute(n("\\\\\\"), OWN), Err(STATUS_OBJECT_NAME_INVALID));
}

/// A key's object name is the registry root, the hive (the machine, or the
/// user by SID), then the key's own components; its leaf is the last of them.
#[test]
fn key_object_names_and_leaves() {
    assert_eq!(nt_key_path(n("HKLM\\Software\\Vendor"), OWN), "\\REGISTRY\\Machine\\Software\\Vendor");
    assert_eq!(nt_key_path(n("HKLM"), OWN), "\\REGISTRY\\Machine");
    assert_eq!(nt_key_path(n("HKCU\\Software"), OWN), "\\REGISTRY\\User\\S-1-5-21-1000\\Software");
    assert_eq!(nt_key_path(n("HKU\\.Default\\Software"), OWN), "\\REGISTRY\\User\\.Default\\Software");
    assert_eq!(key_leaf(n("HKU"), OWN), "User");
    assert_eq!(nt_key_path(n("HKLM\\Software\\Classes\\.txt"), OWN), "\\REGISTRY\\Machine\\Software\\Classes\\.txt");
    assert_eq!(key_leaf(n("HKLM\\Software\\Vendor"), OWN), "Vendor");
    assert_eq!(key_leaf(n("HKCU"), OWN), "S-1-5-21-1000");
    assert_eq!(key_leaf(n("HKLM"), OWN), "Machine");
}
