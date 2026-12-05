use super::*;

/// Minimal header: DOS stub with `e_lfanew`, signature, COFF machine,
/// optional-header magic. `lfanew` past 256 exercises a header outside the
/// binfmt probe window.
fn image(lfanew: usize, machine: u16, magic: u16) -> alloc::vec::Vec<u8> {
    let mut blob = alloc::vec![0u8; lfanew + 4 + COFF_HEADER_BYTES + 2];
    blob[..2].copy_from_slice(b"MZ");
    blob[DOS_LFANEW_OFFSET..DOS_LFANEW_OFFSET + 4].copy_from_slice(&(lfanew as u32).to_le_bytes());
    blob[lfanew..lfanew + 4].copy_from_slice(PE_SIGNATURE);
    blob[lfanew + 4..lfanew + 6].copy_from_slice(&machine.to_le_bytes());
    blob[lfanew + 4 + COFF_HEADER_BYTES..].copy_from_slice(&magic.to_le_bytes());
    blob
}

#[test]
fn an_x86_64_pe32_plus_image_is_the_built_in_pe_format() {
    assert_eq!(identify(&image(0x80, 0x8664, 0x20b)), BinaryFormat::Pe);
    assert_eq!(identify(&image(0x400, 0x8664, 0x20b)), BinaryFormat::Pe);
    assert_eq!(identify(b"\x7fELF\x02"), BinaryFormat::Elf);
}

#[test]
fn other_pe_images_and_bare_mz_are_not_built_in() {
    assert_eq!(identify(&image(0x80, 0x014c, 0x10b)), BinaryFormat::Unknown, "i386 PE32");
    assert_eq!(identify(&image(0x80, 0xaa64, 0x20b)), BinaryFormat::Unknown, "arm64 PE");
    assert_eq!(identify(&image(0x80, 0x8664, 0x10b)), BinaryFormat::Unknown, "PE32 magic");
    assert_eq!(identify(b"MZ\0\0"), BinaryFormat::Unknown, "DOS stub only");
    let mut truncated = image(0x80, 0x8664, 0x20b); truncated.truncate(0x82);
    assert_eq!(identify(&truncated), BinaryFormat::Unknown);
    let mut wild = image(0x80, 0x8664, 0x20b);
    wild[DOS_LFANEW_OFFSET..DOS_LFANEW_OFFSET + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(identify(&wild), BinaryFormat::Unknown);
    assert_eq!(identify(b"#!/bin/sh\n"), BinaryFormat::Unknown);
}
