//! Format 6 upgrade: Unix-id SIDs stored as `S-1-5-21-<id>` become the
//! domain-relative `S-1-5-21-0-0-0-<id>` in descriptors, key path elements
//! and link targets.
use super::*;

fn legacy(id: u32) -> ntsec::Sid { ntsec::Sid::new(ntsec::sid::NT_AUTHORITY, &[ntsec::sid::NON_UNIQUE_RID, id]) }
fn utf16_bytes(text: &str) -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() }

#[test]
fn a_format_five_database_upgrades_its_account_sids() {
    let mut registry = Registry::new(crate::Hive::Machine);
    let hive = registry.create_key(Root::Users, "S-1-5-21-1000").unwrap();
    let profile = registry.create_key(Root::LocalMachine, r"Software\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1000").unwrap();
    {
        let key = registry.keys.get_mut(&hive).unwrap();
        key.link = true;
        let name = NameStr::new(registry_wire::SYMBOLIC_LINK_VALUE);
        key.values.insert(canonical(name), (name.to_owned(), Value { kind: ValueType(registry_wire::REG_LINK), data: utf16_bytes(r"\Registry\User\S-1-5-21-1000") }));
        key.security.owner = Some(legacy(1000));
        key.security.dacl.as_mut().unwrap().aces.push(ntsec::Ace::allow(0, ntsec::access::KEY_READ, legacy(1000)));
    }
    registry.set_value(&profile, "Note", Value { kind: ValueType::String, data: utf16_bytes("S-1-5-21-1000") }).unwrap();
    let mut bytes = registry.encode().unwrap();
    bytes[..MAGIC.len()].copy_from_slice(MAGIC_V5);
    let (upgraded, rewrite) = Registry::decode_scoped(&bytes, Some(crate::Hive::Machine)).unwrap();
    assert!(rewrite);
    let sid = ntsec::sid::unix_id(1000).to_string();
    assert_eq!(sid, "S-1-5-21-0-0-0-1000");
    let new_hive = upgraded.open_key(Root::Users, &sid).unwrap();
    assert!(upgraded.open_key(Root::Users, "S-1-5-21-1000").is_err(), "the legacy name is gone");
    let key = &upgraded.keys[&new_hive];
    assert_eq!(key.path, format!(r"HKU\{sid}"));
    assert!(key.link);
    assert_eq!(upgraded.query_value(&new_hive, registry_wire::SYMBOLIC_LINK_VALUE).unwrap().data, utf16_bytes(&format!(r"\Registry\User\{sid}")));
    assert_eq!(key.security.owner, Some(ntsec::sid::unix_id(1000)));
    assert!(key.security.dacl.as_ref().unwrap().aces.iter().all(|ace| ace.sid != legacy(1000)));
    let profile = upgraded.open_key(Root::LocalMachine, format!(r"Software\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}")).unwrap();
    // Only names and SIDs are SID-shaped data the store owns; a value's text is the writer's.
    assert_eq!(upgraded.query_value(&profile, "Note").unwrap().data, utf16_bytes("S-1-5-21-1000"));
    // A format-6 file keeps whatever it stores.
    let mut current = registry.encode().unwrap();
    current[..MAGIC.len()].copy_from_slice(MAGIC);
    let (kept, rewrite) = Registry::decode_scoped(&current, Some(crate::Hive::Machine)).unwrap();
    assert!(!rewrite && kept.open_key(Root::Users, "S-1-5-21-1000").is_ok());
}
