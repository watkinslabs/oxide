use super::*;

/// A signed image's certificate table sits past the mapped image (its entry
/// holds a file offset); that must not make the image unloadable, while any
/// mapped directory past the image still does.
#[test]
fn certificate_table_is_a_file_offset_outside_the_image_bounds() {
    let mut b = image();
    let size_of_image = u32::from_le_bytes(b[OPT + 56..OPT + 60].try_into().unwrap());
    let dir = |index: usize| OPT + 112 + index * 8;
    let security = dir(IMAGE_DIRECTORY_ENTRY_SECURITY);
    b[security..security + 4].copy_from_slice(&(size_of_image + 0x200).to_le_bytes()); b[security + 4..security + 8].copy_from_slice(&0x800u32.to_le_bytes());
    assert!(parse(&b).is_ok(), "certificate table offset is not an RVA");
    let debug = dir(6);
    b[debug..debug + 4].copy_from_slice(&(size_of_image + 0x200).to_le_bytes()); b[debug + 4..debug + 8].copy_from_slice(&0x1cu32.to_le_bytes());
    assert_eq!(parse(&b).err(), Some(Error::Einval), "a mapped directory must lie inside the image");
}

/// Version-2 unwind data (current x64 toolchains) carries two-slot epilog
/// descriptors ahead of the prolog codes. They describe epilog placement and
/// undo nothing, so the table validates and the frame unwinds through the
/// prolog codes alone; a version-1 record holding the same code is refused.
#[test]
fn version_two_unwind_epilog_codes_validate_and_unwind_as_no_ops() {
    let mut b = image();
    let dir = OPT + 112 + IMAGE_DIRECTORY_ENTRY_EXCEPTION * 8;
    b[dir..dir + 4].copy_from_slice(&0x1100u32.to_le_bytes()); b[dir + 4..dir + 8].copy_from_slice(&12u32.to_le_bytes());
    b[0x500..0x504].copy_from_slice(&0x1000u32.to_le_bytes()); b[0x504..0x508].copy_from_slice(&0x1010u32.to_le_bytes()); b[0x508..0x50c].copy_from_slice(&0x11f0u32.to_le_bytes());
    // Header: version 2, prolog 2, four codes: epilog pair, then ALLOC_SMALL 0x30, PUSH rdi.
    b[0x5f0..0x5f4].copy_from_slice(&[2, 2, 4, 0]); b[0x5f4..0x5fc].copy_from_slice(&[0x03, 0x16, 0x00, 0x06, 0x02, 0x52, 0x01, 0x70]);
    let parsed = parse(&b).unwrap();
    let function = parsed.exception_functions().unwrap()[0];
    assert_eq!(parsed.unwind_info(function).unwrap().version, 2);
    assert_eq!(parsed.unwind_stack_allocation(function).unwrap(), 0x30 + 8);
    let context = UnwindContext { regs: [0; 16], xmm: [[0; 2]; 16], rip: 0x1008, rsp: 0x8000 };
    let result = parsed.unwind_x64(Some(function), 0x1008, context, |address| match address {
        0x8030 => Ok(0x7777), 0x8038 => Ok(0x2222), _ => Err(Error::Einval),
    }).unwrap();
    assert_eq!(result.regs[7], 0x7777); assert_eq!(result.rip, 0x2222); assert_eq!(result.rsp, 0x8040);
    drop(parsed);
    b[0x5f0] = 1;
    assert_eq!(parse(&b).unwrap().unwind_stack_allocation(function), Err(Error::Unsupported), "an epilog code is not a version-1 code");
    b[0x5f0] = 3;
    assert_eq!(parse(&b).unwrap().exception_functions(), Err(Error::Unsupported), "only versions 1 and 2 exist");
}
