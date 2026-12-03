use super::*;

// Paired major/minor hashes from the directory-index conformance vectors.
#[test]
fn directory_hash_vectors() {
    let default = [0; 4];
    let custom = [0x11111111, 0x22222222, 0x33333333, 0x44444444];
    let cases: &[(&[u8], u8, &[u32; 4], (u32, u32))] = &[
        (b"abc", DX_HASH_LEGACY, &default, (0x75afd992, 0x00000000)),
        (b"abc", DX_HASH_LEGACY_UNSIGNED, &default, (0x75afd992, 0x00000000)),
        (b"abc", DX_HASH_HALF_MD4, &default, (0xd196a868, 0xc420eb28)),
        (b"abc", DX_HASH_HALF_MD4_UNSIGNED, &default, (0xd196a868, 0xc420eb28)),
        (b"abc", DX_HASH_TEA, &default, (0xb1435ec4, 0x3f7eaa0e)),
        (b"abc", DX_HASH_TEA_UNSIGNED, &default, (0xb1435ec4, 0x3f7eaa0e)),
        (b"", DX_HASH_HALF_MD4, &default, (0xefcdab88, 0x98badcfe)),
        (b"1234567890123456789012345678901", DX_HASH_HALF_MD4, &default, (0xc4db1f78, 0xea23921b)),
        (b"12345678901234567890123456789012", DX_HASH_HALF_MD4, &default, (0xfa6cc63e, 0x2f77bd1c)),
        (b"123456789012345678901234567890123", DX_HASH_HALF_MD4, &default, (0xdc0c2dec, 0x5ca23365)),
        (b"1234567890123456789012345678901", DX_HASH_HALF_MD4_UNSIGNED, &default, (0xc4db1f78, 0xea23921b)),
        (b"12345678901234567890123456789012", DX_HASH_HALF_MD4_UNSIGNED, &default, (0xfa6cc63e, 0x2f77bd1c)),
        (b"123456789012345678901234567890123", DX_HASH_HALF_MD4_UNSIGNED, &default, (0xdc0c2dec, 0x5ca23365)),
        (b"123456789abcdef", DX_HASH_TEA, &default, (0xa562903a, 0x6174a00f)),
        (b"1234567890abcdef", DX_HASH_TEA, &default, (0x8449f258, 0x49a16d46)),
        (b"123456789abcdefgh", DX_HASH_TEA, &default, (0xf32ec10c, 0x58ceae61)),
        (b"same-name", DX_HASH_HALF_MD4, &custom, (0x8aebf604, 0x66ce48fe)),
        (b"\x80\x81\x82\x83\x84", DX_HASH_HALF_MD4, &default, (0x8bab0498, 0xc326632d)),
        (b"\x80\x81\x82\x83\x84", DX_HASH_HALF_MD4_UNSIGNED, &default, (0xbc48596e, 0xde0fad41)),
        (b"\x80\x81\x82\x83\x84", DX_HASH_TEA, &default, (0x21e3a154, 0x90112c3d)),
        (b"\x80\x81\x82\x83\x84", DX_HASH_TEA_UNSIGNED, &default, (0x9b648616, 0x011dd507)),
    ];
    assert_eq!(dirhash(b"", DX_HASH_TEA, &default), Ok((0x67452300, 0xefcdab89)));
    for &(name, version, seed, expected) in cases {
        assert_eq!(dirhash(name, version, seed), Ok(expected), "{name:?} version {version}");
    }
}

#[test]
fn explicit_seed_changes_name_hash() {
    assert_ne!(dirhash(b"same-name", DX_HASH_HALF_MD4, &[0; 4]),
               dirhash(b"same-name", DX_HASH_HALF_MD4, &[0x11111111, 0x22222222, 0x33333333, 0x44444444]));
}

#[test]
fn high_name_bytes_distinguish_all_signed_and_unsigned_versions() {
    let name = b"\x80\xff\x81\xfeAbc";
    for (signed, unsigned) in [(DX_HASH_LEGACY, DX_HASH_LEGACY_UNSIGNED),
                               (DX_HASH_HALF_MD4, DX_HASH_HALF_MD4_UNSIGNED),
                               (DX_HASH_TEA, DX_HASH_TEA_UNSIGNED)] {
        assert_ne!(dirhash(name, signed, &[0; 4]), dirhash(name, unsigned, &[0; 4]));
    }
}

#[test]
fn folded_names_share_directory_hash_and_opaque_bytes_retain_their_hash() {
    let plain = DirectoryHash { version: DX_HASH_HALF_MD4, seed: &[0; 4], encoding: None };
    let folded = DirectoryHash { encoding: Some(utf8::Encoding::from_charset("utf8").unwrap()), ..plain };
    assert_ne!(plain.hash(b"Alpha"), plain.hash(b"aLPHa"));
    assert_eq!(folded.hash(b"Alpha"), folded.hash(b"aLPHa"));
    assert_eq!(folded.hash(b"\xc3("), plain.hash(b"\xc3("));
}

#[test]
fn an_invalid_version_is_rejected_without_a_hash_result() {
    assert_eq!(dirhash(b"abc", DX_HASH_SIPHASH + 1, &[0; 4]),
               Err(HashError::UnsupportedVersion));
}

#[test]
fn siphash_without_an_encryption_key_is_rejected() {
    assert_eq!(dirhash(b"name", DX_HASH_SIPHASH, &[0; 4]), Err(HashError::MissingKey));
}

#[test]
fn stored_algorithms_select_the_unsigned_variant_only_when_requested() {
    for (stored, unsigned) in [(DX_HASH_LEGACY, DX_HASH_LEGACY_UNSIGNED),
                               (DX_HASH_HALF_MD4, DX_HASH_HALF_MD4_UNSIGNED),
                               (DX_HASH_TEA, DX_HASH_TEA_UNSIGNED)] {
        assert_eq!(effective_version(stored, false), stored);
        assert_eq!(effective_version(stored, true), unsigned);
    }
}
