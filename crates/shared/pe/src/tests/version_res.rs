// Version resources built block by block in the documented layout.

use super::*;

fn utf16(s: &str) -> Vec<u16> { s.encode_utf16().collect() }

/// One block: header, NUL-terminated key, value padded, then children.
fn block(key: &str, kind: u16, value: &[u8], val_len: u16, children: &[Vec<u8>]) -> Vec<u8> {
    let mut b = alloc::vec![0u8; 6];
    for unit in utf16(key).into_iter().chain([0]) { b.extend_from_slice(&unit.to_le_bytes()); }
    while b.len() % 4 != 0 { b.push(0); }
    b.extend_from_slice(value);
    while b.len() % 4 != 0 { b.push(0); }
    for child in children { b.extend_from_slice(child); while b.len() % 4 != 0 { b.push(0); } }
    let len = b.len() as u16;
    b[0..2].copy_from_slice(&len.to_le_bytes()); b[2..4].copy_from_slice(&val_len.to_le_bytes()); b[4..6].copy_from_slice(&kind.to_le_bytes());
    b
}

fn text(key: &str, value: &str) -> Vec<u8> {
    let units: Vec<u16> = utf16(value).into_iter().chain([0]).collect();
    let bytes: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
    block(key, 1, &bytes, units.len() as u16, &[])
}

fn resource(company: Option<&str>, signature: u32) -> Vec<u8> {
    let mut fixed = alloc::vec![0u8; 52];
    fixed[..4].copy_from_slice(&signature.to_le_bytes());
    let mut strings = alloc::vec![text("FileDescription", "x")];
    if let Some(name) = company { strings.insert(0, text("CompanyName", name)); }
    let table = block("040904B0", 1, &[], 0, &strings);
    let info = block("StringFileInfo", 1, &[], 0, &[table]);
    let var = block("VarFileInfo", 1, &[], 0, &[]);
    block("VS_VERSION_INFO", 0, &fixed, 52, &[var, info])
}

#[test]
fn the_company_name_of_the_first_string_table_is_read_without_its_nul() {
    assert_eq!(company(&resource(Some("Microsoft Corporation"), 0xfeef_04bd)), Company::Name(utf16("Microsoft Corporation")));
}

#[test]
fn no_resource_is_absent_and_a_malformed_one_is_unknown() {
    assert_eq!(company(&[]), Company::Absent);
    assert_eq!(company(&resource(None, 0xfeef_04bd)), Company::Unknown);
    assert_eq!(company(&resource(Some("Acme"), 0x1234_5678)), Company::Unknown);
    let mut short = resource(Some("Acme"), 0xfeef_04bd);
    short.truncate(40);
    assert_eq!(company(&short), Company::Unknown);
}
