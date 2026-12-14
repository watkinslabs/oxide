//! Names as the object server keeps them: any UTF-16 unit sequence, folded
//! unit by unit by the NLS lower-case table, sorted by folded units.
use super::*;

const LONE: u16 = 0xd800;

fn units(text: &str, tail: &[u16]) -> Name { let mut all: Vec<u16> = text.encode_utf16().collect(); all.extend_from_slice(tail); Name::from_utf16(&all) }

#[test]
fn an_unpaired_surrogate_name_survives_create_set_enumerate_and_reopen() {
    let path = std::env::temp_dir().join(format!("oxide-registry-surrogate-{}.db", std::process::id()));
    let _ = fs::remove_file(&path);
    let key_name = units("Lone", &[LONE]);
    let value_name = units("V", &[0xdc00, u16::from(b'x')]);
    let class = units("C", &[0xdfff]);
    let mut store = RegistryStore::open(&path, crate::Hive::Account).unwrap();
    crate::tests::parents(&mut store, Root::CurrentUser, "Software\\Names");
    let parent = match store.execute(Request::Create { root: Root::CurrentUser, subkey: "Software\\Names".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }) { Response::Created { handle, .. } => handle, other => panic!("{other:?}") };
    let key = match store.execute(Request::CreateRelative { key: parent, subkey: key_name.clone(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: class.clone() }) { Response::Created { handle, .. } => handle, other => panic!("{other:?}") };
    let value = Value { kind: ValueType::Dword, data: vec![9, 0, 0, 0] };
    assert_eq!(store.execute(Request::Set { key, name: value_name.clone(), value: value.clone() }), Response::Success);
    assert_eq!(store.execute(Request::EnumKeys { key: parent }), Response::Keys(vec![key_name.clone()]));
    store.flush().unwrap(); drop(store);
    assert_eq!(&fs::read(&path).unwrap()[..MAGIC.len()], MAGIC.as_slice());
    let mut reopened = RegistryStore::open(&path, crate::Hive::Account).unwrap();
    let mut subkey = Name::from("Software\\Names\\"); subkey.push(&key_name);
    let opened = match reopened.execute(Request::Open { root: Root::CurrentUser, subkey, access: ntsec::access::MAXIMUM_ALLOWED, options: 0 }) { Response::Handle { handle, .. } => handle, other => panic!("{other:?}") };
    assert_eq!(reopened.execute(Request::EnumValues { key: opened }), Response::Values(vec![(value_name.clone(), value)]));
    let Response::KeyInfo(info) = reopened.execute(Request::QueryKey { key: opened }) else { panic!("query") };
    assert_eq!((info.class.to_utf16(), info.max_value_name), (class.to_utf16(), 6));
    let _ = fs::remove_file(&path); let _ = fs::remove_file(path.with_extension("oxide-registry.lock"));
}

#[test]
fn counted_nul_name_survives_create_open_and_reopen() {
    let path = std::env::temp_dir().join(format!("oxide-registry-nul-{}.db", std::process::id()));
    let _ = fs::remove_file(&path);
    let mut store = RegistryStore::open(&path, crate::Hive::Account).unwrap();
    crate::tests::parents(&mut store, Root::CurrentUser, r"Software\Names");
    let parent = match store.execute(Request::Create { root: Root::CurrentUser, subkey: r"Software\Names".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }) {
        Response::Created { handle, .. } => handle,
        other => panic!("parent: {other:?}"),
    };
    let name = Name::from_utf16(&['w' as u16, 0, 'i' as u16, 'n' as u16, 'e' as u16, 0]);
    let key = match store.execute(Request::CreateRelative { key: parent, subkey: name.clone(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }) {
        Response::Created { handle, .. } => handle,
        other => panic!("create: {other:?}"),
    };
    assert!(matches!(store.execute(Request::OpenRelative { key: parent, subkey: name.clone(), access: ntsec::access::MAXIMUM_ALLOWED, options: 0 }), Response::Handle { .. }));
    assert_eq!(store.execute(Request::EnumKeys { key: parent }), Response::Keys(vec![name.clone()]));
    let mut expected = Name::from(r"HKCU\Software\Names\"); expected.push(&name);
    assert!(matches!(store.execute(Request::QueryKey { key }), Response::KeyInfo(info) if info.name == expected));
    store.flush().unwrap(); drop(store);
    let mut reopened = RegistryStore::open(&path, crate::Hive::Account).unwrap();
    let parent = match reopened.execute(Request::Open { root: Root::CurrentUser, subkey: r"Software\Names".into(), access: ntsec::access::MAXIMUM_ALLOWED, options: 0 }) {
        Response::Handle { handle, .. } => handle,
        other => panic!("reopen parent: {other:?}"),
    };
    assert!(matches!(reopened.execute(Request::OpenRelative { key: parent, subkey: name, access: ntsec::access::MAXIMUM_ALLOWED, options: 0 }), Response::Handle { .. }));
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(path.with_extension("oxide-registry.lock"));
}

#[test]
fn a_framed_name_is_wtf8_and_a_split_surrogate_pair_is_refused() {
    let mut frame = vec![registry_wire::QUERY]; frame.extend_from_slice(&1u64.to_le_bytes());
    let mut good = frame.clone(); put_text(&mut good, &units("", &[LONE])).unwrap();
    assert!(matches!(crate::wire::decode_request(&good), Ok(Request::Query { name, .. }) if name.to_utf16() == [LONE]));
    put_bytes(&mut frame, &[0xed, 0xa0, 0x80, 0xed, 0xb0, 0x80]).unwrap();
    assert_eq!(crate::wire::decode_request(&frame).unwrap_err(), Error::InvalidFile);
}

/// Unit-by-unit folding with the NLS table: KELVIN SIGN and LATIN CAPITAL
/// I WITH DOT keep their case, so they name keys distinct from `k` and `i`;
/// a supplementary character sorts before the private-use area.
#[test]
fn names_fold_by_the_casing_table_and_sort_by_utf16_units() {
    let mut registry = Registry::new(crate::Hive::Account);
    let parent = registry.create_handle(Root::CurrentUser, "Software\\Fold").unwrap();
    for name in ["\u{212a}", "k", "\u{130}", "I", "i", "\u{e000}", "\u{10400}"] { registry.create_relative_handle(parent, name).unwrap(); }
    assert_eq!(registry.subkeys_handle(parent).unwrap(), vec!["I", "k", "\u{130}", "\u{212a}", "\u{10400}", "\u{e000}"]);
}

/// A database written before names were WTF-8 holds UTF-8 only.
#[test]
fn a_format_four_database_naming_a_surrogate_is_malformed() {
    let path = std::env::temp_dir().join(format!("oxide-registry-v4-surrogate-{}.db", std::process::id()));
    let mut bytes = MAGIC_V4.to_vec(); put_u32(&mut bytes, 1);
    put_bytes(&mut bytes, units("HKCU\\", &[LONE]).as_bytes()).unwrap();
    put_bytes(&mut bytes, &security::account_root(&security::hive_owner(Some(crate::Hive::Account))).encode().unwrap()).unwrap();
    put_bytes(&mut bytes, b"").unwrap(); bytes.extend_from_slice(&0u64.to_le_bytes()); bytes.push(0); put_u32(&mut bytes, 0);
    fs::write(&path, &bytes).unwrap();
    assert_eq!(Registry::load(&path, crate::Hive::Account).unwrap_err(), Error::InvalidFile);
    bytes[..MAGIC.len()].copy_from_slice(MAGIC);
    fs::write(&path, &bytes).unwrap();
    let (registry, rewrite) = Registry::load(&path, crate::Hive::Account).unwrap();
    assert!(!rewrite && registry.keys.contains_key(&canonical(&units("HKCU\\", &[LONE]))));
    let _ = fs::remove_file(&path);
}
