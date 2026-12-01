use super::*;

const OPT: usize = 0x98;
const SEC: usize = 0x188;
const MACHINE_AMD64: u16 = 0x8664;
const OPTIONAL_MAGIC_PE32_PLUS: u16 = 0x20b;
const MEM_EXECUTE: u32 = 0x2000_0000;
const MEM_READ: u32 = 0x4000_0000;

/// A minimal PE32+ with one executable section, its entry inside it, and no
/// import directory at all.
fn console_image(section_flags: u32) -> Vec<u8> {
    let mut b = vec![0u8; 0x800];
    b[..2].copy_from_slice(b"MZ"); b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0"); b[0x84..0x86].copy_from_slice(&MACHINE_AMD64.to_le_bytes());
    b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); b[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    b[OPT..OPT + 2].copy_from_slice(&OPTIONAL_MAGIC_PE32_PLUS.to_le_bytes());
    b[OPT + 16..OPT + 20].copy_from_slice(&0x1010u32.to_le_bytes());
    b[OPT + 24..OPT + 32].copy_from_slice(&0x1000_0000u64.to_le_bytes());
    b[OPT + 32..OPT + 36].copy_from_slice(&0x1000u32.to_le_bytes()); b[OPT + 36..OPT + 40].copy_from_slice(&0x200u32.to_le_bytes());
    b[OPT + 56..OPT + 60].copy_from_slice(&0x3000u32.to_le_bytes()); b[OPT + 60..OPT + 64].copy_from_slice(&0x400u32.to_le_bytes());
    b[OPT + 108..OPT + 112].copy_from_slice(&16u32.to_le_bytes());
    b[SEC..SEC + 8].copy_from_slice(b".text\0\0\0"); b[SEC + 8..SEC + 12].copy_from_slice(&0x200u32.to_le_bytes());
    b[SEC + 12..SEC + 16].copy_from_slice(&0x1000u32.to_le_bytes()); b[SEC + 16..SEC + 20].copy_from_slice(&0x200u32.to_le_bytes());
    b[SEC + 20..SEC + 24].copy_from_slice(&0x400u32.to_le_bytes()); b[SEC + 36..SEC + 40].copy_from_slice(&section_flags.to_le_bytes());
    b[0x410] = 0xcc;
    b
}

#[test]
fn an_image_that_imports_no_gui_module_is_admitted() {
    // The prefix setup is a console program: no user32, no gdi32.
    assert_eq!(image_admission(&console_image(MEM_READ | MEM_EXECUTE)), Vec::<String>::new());
}

#[test]
fn an_entry_outside_executable_code_is_still_refused() {
    let failures = image_admission(&console_image(MEM_READ));
    assert_eq!(failures.len(), 1);
    assert!(failures[0].contains("not inside an executable section"));
}
