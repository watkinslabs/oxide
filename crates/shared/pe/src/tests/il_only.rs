//! PE32 IL-only images: the section an AnyCPU .NET assembly creates and the
//! ComPlus flags its runtime header earns (KI-2097, KI-2098).

use crate::fixture::{il_only_image, COMIMAGE_FLAGS_32BITREQUIRED, COMIMAGE_FLAGS_ILONLY, IL_ONLY_BASE, IL_ONLY_COR20_RVA, IL_ONLY_ENTRY_RVA};
use crate::image_info::{IMAGE_FLAGS_COMPLUS_IL_ONLY, IMAGE_FLAGS_COMPLUS_NATIVE_READY, IMAGE_FLAGS_COMPLUS_PREFER_32BIT};
use crate::{image_information, image_section, parse, Error, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386};
use std::{eprintln, path::PathBuf};

const COMIMAGE_FLAGS_32BITPREFERRED: u32 = 0x0002_0000;
const COR20_FILE_OFFSET: usize = 0x200 + (IL_ONLY_COR20_RVA - 0x2000) as usize;

fn flags_of(blob: &[u8]) -> u8 { image_information(&parse(blob).unwrap(), blob.len() as u64).unwrap().image_flags }

#[test]
fn a_pe32_i386_image_parses_with_its_32_bit_header_fields() {
    let blob = il_only_image(COMIMAGE_FLAGS_ILONLY);
    let parsed = parse(&blob).unwrap();
    assert!(parsed.pe32);
    assert_eq!(parsed.machine, IMAGE_FILE_MACHINE_I386);
    assert_eq!(parsed.image_base, IL_ONLY_BASE);
    assert_eq!(parsed.entry_rva, IL_ONLY_ENTRY_RVA);
    assert_eq!((parsed.section_alignment, parsed.size_of_image), (0x2000, 0x4000));
    assert_eq!(parsed.directories[14].rva, IL_ONLY_COR20_RVA);
    let info = image_information(&parsed, blob.len() as u64).unwrap();
    assert_eq!(info.machine, IMAGE_FILE_MACHINE_I386);
    assert_eq!((info.maximum_stack_size, info.committed_stack_size), (0x10_0000, 0x1000));
    assert_eq!(info.transfer_address, IL_ONLY_BASE + IL_ONLY_ENTRY_RVA as u64);
    assert!(info.contains_code);
    assert_eq!(info.loader_flags, 1, "a runtime header marks a COR image");
}

#[test]
fn an_anycpu_il_only_image_is_native_ready() {
    let flags = flags_of(&il_only_image(COMIMAGE_FLAGS_ILONLY));
    assert_eq!(flags, IMAGE_FLAGS_COMPLUS_IL_ONLY | IMAGE_FLAGS_COMPLUS_NATIVE_READY);
    assert!(image_information(&parse(&il_only_image(COMIMAGE_FLAGS_ILONLY)).unwrap(), 0x400).unwrap().native_ready());
}

#[test]
fn a_32_bit_required_image_is_il_only_but_not_native_ready() {
    assert_eq!(flags_of(&il_only_image(COMIMAGE_FLAGS_ILONLY | COMIMAGE_FLAGS_32BITREQUIRED)), IMAGE_FLAGS_COMPLUS_IL_ONLY);
    assert_eq!(flags_of(&il_only_image(COMIMAGE_FLAGS_ILONLY | COMIMAGE_FLAGS_32BITPREFERRED)),
        IMAGE_FLAGS_COMPLUS_IL_ONLY | IMAGE_FLAGS_COMPLUS_NATIVE_READY | IMAGE_FLAGS_COMPLUS_PREFER_32BIT);
}

#[test]
fn mixed_mode_or_pre_2_5_runtime_headers_earn_no_complus_flags() {
    assert_eq!(flags_of(&il_only_image(0)), 0, "mixed-mode code is not IL-only");
    let mut blob = il_only_image(COMIMAGE_FLAGS_ILONLY);
    blob[COR20_FILE_OFFSET + 6..COR20_FILE_OFFSET + 8].copy_from_slice(&4u16.to_le_bytes());
    assert_eq!(flags_of(&blob), 0, "a 2.4 header's flags are not honoured");
}

#[test]
fn a_pe32_plus_image_is_never_native_ready() {
    // The 64-bit fixture with a runtime header pointing into its .text.
    let mut blob = crate::fixture::image();
    let dir = crate::fixture::OPT + 112 + 14 * 8;
    blob[dir..dir + 4].copy_from_slice(&0x1100u32.to_le_bytes()); blob[dir + 4..dir + 8].copy_from_slice(&72u32.to_le_bytes());
    blob[0x500..0x504].copy_from_slice(&72u32.to_le_bytes()); blob[0x504..0x506].copy_from_slice(&2u16.to_le_bytes());
    blob[0x506..0x508].copy_from_slice(&5u16.to_le_bytes()); blob[0x510..0x514].copy_from_slice(&COMIMAGE_FLAGS_ILONLY.to_le_bytes());
    assert_eq!(flags_of(&blob), IMAGE_FLAGS_COMPLUS_IL_ONLY);
}

#[test]
fn each_header_layout_admits_only_its_own_machine() {
    let mut blob = il_only_image(COMIMAGE_FLAGS_ILONLY);
    blob[0x84..0x86].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
    assert_eq!(parse(&blob).err(), Some(Error::Enoexec), "PE32 layout with an AMD64 machine");
    let mut blob = crate::fixture::image();
    blob[0x84..0x86].copy_from_slice(&IMAGE_FILE_MACHINE_I386.to_le_bytes());
    assert_eq!(parse(&blob).err(), Some(Error::Enoexec), "PE32+ layout with an i386 machine");
}

#[test]
fn an_il_only_image_creates_an_image_section() {
    let blob = il_only_image(COMIMAGE_FLAGS_ILONLY);
    let section = image_section(&blob, blob.len() as u64).unwrap();
    assert_eq!(section.size(), 0x4000);
    assert_eq!(section.preferred_base, IL_ONLY_BASE);
    assert!(section.information.native_ready());
    assert_eq!(section.server.info.machine, IMAGE_FILE_MACHINE_I386);
}

#[test]
fn a_pe32_import_table_decodes_32_bit_thunks() {
    // One descriptor at 0x2080 naming "mscoree.dll" with a by-name thunk and
    // an ordinal thunk in a 32-bit lookup table at 0x20c0.
    let mut blob = il_only_image(COMIMAGE_FLAGS_ILONLY);
    let file = |rva: u32| 0x200 + (rva - 0x2000) as usize;
    let dir = 0x98 + 96 + 8;
    blob[dir..dir + 4].copy_from_slice(&0x2080u32.to_le_bytes()); blob[dir + 4..dir + 8].copy_from_slice(&40u32.to_le_bytes());
    let at = file(0x2080);
    blob[at..at + 4].copy_from_slice(&0x20c0u32.to_le_bytes());
    blob[at + 12..at + 16].copy_from_slice(&0x20e0u32.to_le_bytes());
    blob[at + 16..at + 20].copy_from_slice(&0x20c0u32.to_le_bytes());
    let table = file(0x20c0);
    blob[table..table + 4].copy_from_slice(&0x20d0u32.to_le_bytes());
    blob[table + 4..table + 8].copy_from_slice(&0x8000_0007u32.to_le_bytes());
    blob[file(0x20d2)..file(0x20d2) + 12].copy_from_slice(b"_CorExeMain\0");
    blob[file(0x20e0)..file(0x20e0) + 12].copy_from_slice(b"mscoree.dll\0");
    let parsed = parse(&blob).unwrap();
    let imports = parsed.imports().unwrap();
    assert_eq!(imports[0].name, b"mscoree.dll");
    assert_eq!(parsed.import_thunks(&imports[0]).unwrap(),
        [crate::ImportThunk::Name { hint: 0, name: b"_CorExeMain" }, crate::ImportThunk::Ordinal(7)]);
}

#[test]
fn a_highlow_relocation_moves_a_32_bit_pointer() {
    let mut blob = il_only_image(COMIMAGE_FLAGS_ILONLY);
    let dir = 0x98 + 96 + 5 * 8;
    blob[dir..dir + 4].copy_from_slice(&0x2080u32.to_le_bytes()); blob[dir + 4..dir + 8].copy_from_slice(&12u32.to_le_bytes());
    let parsed = parse(&blob).unwrap();
    let mut view = parsed.materialize().unwrap();
    view[0x2080..0x2084].copy_from_slice(&0x2000u32.to_le_bytes()); view[0x2084..0x2088].copy_from_slice(&12u32.to_le_bytes());
    view[0x2088..0x208a].copy_from_slice(&((crate::IMAGE_REL_BASED_HIGHLOW << 12) | 0x42).to_le_bytes());
    crate::apply_relocations(&mut view, &parsed, IL_ONLY_BASE + 0x10_0000).unwrap();
    assert_eq!(u32::from_le_bytes(view[0x2042..0x2046].try_into().unwrap()), IL_ONLY_BASE as u32 + 0x2000 + 0x10_0000);
}

/// The runtime's own class library, as the guest image stages it.
fn shipped_mscorlib() -> Option<PathBuf> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../../images/build/gnome-x86_64-root")
        .join("usr/local/share/oxide/wine-mono/wine-mono-11.3.0/lib/mono/4.5/mscorlib.dll");
    path.is_file().then_some(path)
}

#[test]
fn the_shipped_class_library_creates_a_native_ready_image_section() {
    let Some(path) = shipped_mscorlib() else { eprintln!("pe: shipped mscorlib absent, skipped"); return };
    let blob = std::fs::read(path).unwrap();
    let section = image_section(&blob, blob.len() as u64).expect("mscorlib must lay out as an image section");
    assert_eq!(section.information.machine, IMAGE_FILE_MACHINE_I386);
    assert_eq!(section.information.image_flags & (IMAGE_FLAGS_COMPLUS_IL_ONLY | IMAGE_FLAGS_COMPLUS_NATIVE_READY),
        IMAGE_FLAGS_COMPLUS_IL_ONLY | IMAGE_FLAGS_COMPLUS_NATIVE_READY);
}
