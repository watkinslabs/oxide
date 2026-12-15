use super::*;

#[test]
fn entry_fixture_has_unique_type_stock_and_no_object_pointer() {
    let entry = HandleEntry::for_handle(0x12c10040, 0x1234, 0x12345678).unwrap();
    let bytes = entry.encode().unwrap();
    assert_eq!(bytes, [0x40,0,0xc1,0x12,0,0,0,0,0x34,0x12,0,0,0xc1,0x12,1,0,0x78,0x56,0x34,0x12,0,0,0,0]);
    assert_eq!(HandleEntry::decode(&bytes), Ok(entry));
    assert_eq!((entry.extended_type(), entry.stock(), entry.generation()), (0x41, true, 0x12));
    assert!(entry.client_matches(0x12c10040)); assert!(entry.client_matches(0x40));
    assert!(!entry.client_matches(0x13c10040));
    let font = HandleEntry::for_handle(TYPE_FONT | 65, 1, 0).unwrap();
    assert_eq!(font.kind, 10); assert!(!font.stock());
}

#[test]
fn malformed_entries_and_kernel_pointers_are_rejected() {
    assert_eq!(HandleEntry::for_handle(64, 1, 0), Err(Error::Handle));
    assert_eq!(HandleEntry::for_handle(TYPE_DC | 64, 1, u64::MAX), Err(Error::Pointer));
    let mut bytes = HandleEntry::for_handle(TYPE_DC | 64, 1, 0).unwrap().encode().unwrap();
    bytes[7] = 0xff; assert_eq!(HandleEntry::decode(&bytes), Err(Error::ObjectPointer)); bytes[7] = 0;
    bytes[2] ^= 1; assert_eq!(HandleEntry::decode(&bytes), Err(Error::ObjectPointer)); bytes[2] ^= 1;
    bytes[14] = 10; assert_eq!(HandleEntry::decode(&bytes), Err(Error::Handle));
    bytes[14] = 0; assert!(!HandleEntry::decode(&bytes).unwrap().client_matches(TYPE_DC | 64));
    for n in 0..ENTRY_SIZE { assert_eq!(HandleEntry::decode(&bytes[..n]), Err(Error::Length)); }
}

#[test]
fn retained_mapping_arithmetic_checks_entire_arena() {
    assert_eq!(entry_address(0x10000, 65535), Ok(0x10000 + 65535 * 24));
    assert_eq!(dc_attr_address(0x10000, 65535), Ok(0x10000 + 65535 * 192));
    assert_eq!(entry_address(0x10000, 65536), Err(Error::Handle));
    for base in [0, 1, u64::MAX, hal::USER_VA_END - 8] {
        assert_eq!(entry_address(base, 0), Err(Error::Pointer));
        assert_eq!(dc_attr_address(base, 0), Err(Error::Pointer));
    }
}

#[test]
fn dc_defaults_fill_complete_record_without_client_pointer_payloads() {
    let bytes = encode_dc_attr(TYPE_DC | 64, 640, 480, DcText::default()).unwrap();
    assert_eq!(bytes.len(), 192);
    assert_eq!(&bytes[48..60], &[0,0,2,0,1,0,13,0,1,0,1,0]);
    assert_eq!(&bytes[72..88], &[0,0,0,0,0,0,0,0,0x80,2,0,0,0xe0,1,0,0]);
    assert_eq!(get32(&bytes, 88), 10.0f32.to_bits());
    assert_eq!(get32(&bytes, dc::FONT_CODE_PAGE), 1252);
    assert_eq!(&bytes[168..192], &[0;24]);
    assert_eq!(decode_text(&bytes, TYPE_DC | 64), Ok(DcText::default()));
}

#[test]
fn direct_client_writes_supply_snapshot_not_cached_defaults() {
    let mut bytes = encode_dc_attr(TYPE_DC | 64, 640, 480, DcText::default()).unwrap();
    put32(&mut bytes, 24, 0x00332211); put32(&mut bytes, 12, 0x00665544);
    put16(&mut bytes, 48, 0x011f); put16(&mut bytes, 50, 1);
    put32(&mut bytes, 28, (-19i32) as u32); put32(&mut bytes, 32, 73);
    assert_eq!(decode_text(&bytes, TYPE_DC | 64), Ok(DcText { foreground: 0x00332211,
        background: 0x00665544, alignment: 0x011f, background_mode: 1, current_position: (-19,73) }));
    assert_eq!(decode_text(&bytes, TYPE_DC | 65), Err(Error::Handle));
}

#[test]
fn malformed_text_attributes_fail_before_callback() {
    let initial = encode_dc_attr(TYPE_DC | 64, 640, 480, DcText::default()).unwrap();
    for (offset, value, error) in [(4,1,Error::Disabled),
        (108,2,Error::UnsupportedTransform),(100,1,Error::UnsupportedTransform),(44,1,Error::UnsupportedTransform),
        (80,u32::MAX,Error::Dimensions)] {
        let mut bytes = initial; put32(&mut bytes, offset, value);
        assert_eq!(decode_text(&bytes, TYPE_DC | 64), Err(error));
    }
    for value in [0,3,65535] {
        let mut bytes = initial; put16(&mut bytes, 50, value);
        assert_eq!(decode_text(&bytes, TYPE_DC | 64), Err(Error::BackgroundMode));
    }
    for value in [4,16,0x200,65535] {
        let mut bytes = initial; put16(&mut bytes, 48, value);
        assert_eq!(decode_text(&bytes, TYPE_DC | 64), Err(Error::Alignment));
    }
    for n in 0..DC_ATTR_SIZE { assert_eq!(decode_text(&initial[..n], TYPE_DC | 64), Err(Error::Length)); }
}

#[test]
fn text_and_background_colours_keep_every_colorref_form() {
    // PALETTEINDEX, DIBINDEX and PALETTERGB survive the record unresolved.
    for (text, background) in [(0x0100_0026, 0x0100_0009), (0x10ff_0003, 0x0200_ff00), (0xff12_3456, 0x0000_0000)] {
        let value = DcText { foreground: text, background, ..DcText::default() };
        let bytes = encode_dc_attr(TYPE_MEMDC | 64, 10, 20, value).unwrap();
        assert_eq!((get32(&bytes, dc::TEXT_COLOR), get32(&bytes, dc::BACKGROUND_COLOR)), (text, background));
        assert_eq!(decode_text(&bytes, TYPE_MEMDC | 64), Ok(value));
    }
}

#[test]
fn color_conversion_and_negative_dimensions_are_explicit() {
    assert_eq!(colorref_to_xrgb(0x00563412), Ok(0x00123456));
    assert_eq!(xrgb_to_colorref(0x00123456), Ok(0x00563412));
    assert_eq!(colorref_to_xrgb(0x02000001), Err(Error::Color));
    for width in [-1,i32::MIN] { assert_eq!(encode_dc_attr(TYPE_DC | 64, width, 1, DcText::default()), Err(Error::Dimensions)); }
    assert_eq!(encode_dc_attr(TYPE_FONT | 64, 1, 1, DcText::default()), Err(Error::Handle));
}

#[test]
fn alignment_combinations_and_signed_current_position_round_trip() {
    for horizontal in [0,2,6] { for vertical in [0,8,24] { for flags in [0,1,256,257] {
        let text = DcText { foreground: 0x123456, background: 0x654321,
            alignment: horizontal | vertical | flags, background_mode: 1,
            current_position: (i32::MIN, i32::MAX) };
        let bytes = encode_dc_attr(TYPE_MEMDC | 64, 10, 20, text).unwrap();
        assert_eq!(decode_text(&bytes, TYPE_MEMDC | 64), Ok(text));
    }}}
}

#[test]
fn copied_geometry_overflow_and_full_record_boundaries_are_rejected() {
    let mut bytes = encode_dc_attr(TYPE_DC | 64, 10, 20, DcText::default()).unwrap();
    put32(&mut bytes, dc::VIS_RECT, i32::MIN as u32);
    put32(&mut bytes, dc::VIS_RECT + 8, i32::MAX as u32);
    assert_eq!(decode_text(&bytes, TYPE_DC | 64), Err(Error::Dimensions));
    let oversized = [0u8; DC_ATTR_SIZE + 1];
    assert_eq!(decode_text(&oversized, TYPE_DC | 64), Err(Error::Length));
    assert_eq!(HandleEntry::decode(&[0u8; ENTRY_SIZE + 1]), Err(Error::Length));
    let final_table = hal::USER_VA_END - TABLE_BYTES as u64;
    let final_attrs = hal::USER_VA_END - DC_ATTR_BYTES as u64;
    assert_eq!(entry_address(final_table, HANDLE_COUNT - 1), Ok(hal::USER_VA_END - ENTRY_SIZE as u64));
    assert_eq!(dc_attr_address(final_attrs, HANDLE_COUNT - 1), Ok(hal::USER_VA_END - DC_ATTR_SIZE as u64));
    assert_eq!(entry_address(final_table + 8, 0), Err(Error::Pointer));
    assert_eq!(dc_attr_address(final_attrs + 8, 0), Err(Error::Pointer));
}

#[test]
#[ignore = "requires WINE_GDI_INCLUDE pinned headers and GDI_LAYOUT_TMP disk artifact parent"]
fn pinned_c_headers_match_every_offset_and_encoded_bytes() {
    use std::{format, io::Write, process::{Command, Stdio}, string::String, vec::Vec};
    let include = std::env::var("WINE_GDI_INCLUDE").expect("pinned include path");
    let temporary = std::env::var("GDI_LAYOUT_TMP").expect("disk artifact parent");
    let binary = std::path::Path::new(&temporary).join(format!("gdi-c-layout-{}", std::process::id()));
    let mut source = String::from("#include <stdio.h>\n#include <stddef.h>\n#include \"windef.h\"\n#include \"winbase.h\"\n#include \"ntgdi.h\"\n");
    for (ty, size) in [("GDI_HANDLE_ENTRY", ENTRY_SIZE), ("DC_ATTR", DC_ATTR_SIZE)] {
        source.push_str(&format!("_Static_assert(sizeof({ty})=={size},\"size\");\n_Static_assert(_Alignof({ty})==8,\"align\");\n"));
    }
    for (field, offset) in [("Object",0),("Owner",8),("Unique",12),("Type",14),("Flags",15),("UserPointer",16)] {
        source.push_str(&format!("_Static_assert(offsetof(GDI_HANDLE_ENTRY,{field})=={offset},\"{field}\");\n"));
    }
    for (field, offset) in [("hdc",dc::HDC),("disabled",dc::DISABLED),("save_level",dc::SAVE_LEVEL),
        ("background_color",dc::BACKGROUND_COLOR),("brush_color",dc::BRUSH_COLOR),("pen_color",dc::PEN_COLOR),
        ("text_color",dc::TEXT_COLOR),("cur_pos",dc::CUR_POS),("graphics_mode",dc::GRAPHICS_MODE),
        ("arc_direction",dc::ARC_DIRECTION),("layout",dc::LAYOUT),("text_align",dc::TEXT_ALIGN),
        ("background_mode",dc::BACKGROUND_MODE),("poly_fill_mode",dc::POLY_FILL_MODE),("rop_mode",dc::ROP_MODE),
        ("rel_abs_mode",dc::REL_ABS_MODE),("stretch_blt_mode",dc::STRETCH_BLT_MODE),("map_mode",dc::MAP_MODE),
        ("char_extra",dc::CHAR_EXTRA),("mapper_flags",dc::MAPPER_FLAGS),("vis_rect",dc::VIS_RECT),
        ("miter_limit",dc::MITER_LIMIT),("brush_org",dc::BRUSH_ORG),("wnd_org",dc::WND_ORG),
        ("wnd_ext",dc::WND_EXT),("vport_org",dc::VPORT_ORG),("vport_ext",dc::VPORT_EXT),
        ("virtual_res",dc::VIRTUAL_RES),("virtual_size",dc::VIRTUAL_SIZE),("font_code_page",dc::FONT_CODE_PAGE),
        ("emf_bounds",dc::EMF_BOUNDS),("emf",dc::EMF),("abort_proc",dc::ABORT_PROC),("print",dc::PRINT)] {
        source.push_str(&format!("_Static_assert(offsetof(DC_ATTR,{field})=={offset},\"{field}\");\n"));
    }
    source.push_str("int main(void) { GDI_HANDLE_ENTRY e={0}; e.Object=0x12c10040; e.Owner.ProcessId=0x1234; e.ExtType=0x41; e.StockFlag=1; e.Generation=0x12; e.Type=1; e.UserPointer=0x12345678; fwrite(&e,1,sizeof(e),stdout);\n");
    source.push_str("DC_ATTR d={0}; d.hdc=0x10040; d.background_color=d.brush_color=0xffffff; d.graphics_mode=GM_COMPATIBLE; d.arc_direction=AD_COUNTERCLOCKWISE; d.background_mode=OPAQUE; d.poly_fill_mode=ALTERNATE; d.rop_mode=R2_COPYPEN; d.rel_abs_mode=ABSOLUTE; d.stretch_blt_mode=BLACKONWHITE; d.map_mode=MM_TEXT; d.vis_rect.right=640; d.vis_rect.bottom=480; d.miter_limit=10.0f; d.wnd_ext.cx=d.wnd_ext.cy=d.vport_ext.cx=d.vport_ext.cy=1; fwrite(&d,1,sizeof(d),stdout); return 0; }\n");
    for compiler in ["gcc", "aarch64-linux-gnu-gcc"] {
        let mut command = Command::new(compiler);
        command.args(["-x", "c", "-std=gnu11", "-fshort-wchar", "-fmax-errors=3", "-D__WINESRC__", "-I", &include]);
        if compiler.starts_with("aarch64") { command.args(["--sysroot=/usr/aarch64-redhat-linux/sys-root/fc42", "-c"]); }
        let target = if compiler == "gcc" { binary.clone() } else { binary.with_extension("arm.o") };
        let mut child = command.arg("-o").arg(&target).arg("-").stdin(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(source.as_bytes()).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        if compiler == "gcc" {
            let output = Command::new(&target).output().unwrap();
            assert!(output.status.success());
            let mut expected: Vec<u8> = HandleEntry::for_handle(0x12c10040,0x1234,0x12345678).unwrap().encode().unwrap().to_vec();
            expected.extend_from_slice(&encode_dc_attr(TYPE_DC | 64,640,480,DcText::default()).unwrap());
            assert_eq!(output.stdout, expected);
        }
    }
}

#[test]
fn translated_text_snapshot_preserves_logical_state_and_rejects_other_invalid_modes() {
    let handle = TYPE_DC | 64;
    let mut bytes = encode_dc_attr(handle, 130, 28, DcText::default()).unwrap();
    for (offset, value) in [(dc::WND_ORG, 3i32), (dc::WND_ORG+4, -2),
        (dc::VPORT_ORG, 59), (dc::VPORT_ORG+4, 1)] { put32(&mut bytes, offset, value as u32); }
    assert_eq!(decode_text_with_origin(&bytes, handle), Ok((DcText::default(), (56, 3))));
    assert_eq!(decode_text(&bytes, handle), Err(Error::UnsupportedTransform));
    for (offset, value) in [(dc::LAYOUT, 1), (dc::CHAR_EXTRA, 1), (dc::WND_EXT, 2), (dc::VPORT_EXT+4, 2)] {
        let mut invalid = bytes; put32(&mut invalid, offset, value);
        assert_eq!(decode_text_with_origin(&invalid, handle), Err(Error::UnsupportedTransform));
    }
    // A mapping or graphics mode whose extents still match translates only.
    let mut anisotropic = bytes;
    put32(&mut anisotropic, dc::MAP_MODE, 8); put32(&mut anisotropic, dc::GRAPHICS_MODE, 2);
    put32(&mut anisotropic, dc::WND_EXT, 5); put32(&mut anisotropic, dc::VPORT_EXT, 5);
    assert_eq!(decode_text_with_origin(&anisotropic, handle), Ok((DcText::default(), (56, 3))));
    put32(&mut anisotropic, dc::VPORT_EXT, 0); put32(&mut anisotropic, dc::WND_EXT, 0);
    assert_eq!(decode_text_with_origin(&anisotropic, handle), Err(Error::UnsupportedTransform));
    put32(&mut bytes, dc::WND_ORG, i32::MIN as u32);
    put32(&mut bytes, dc::VPORT_ORG, i32::MAX as u32);
    assert_eq!(decode_text_with_origin(&bytes, handle).unwrap().1, (u32::MAX as i64, 3));
}

/// A themed toolbar forwards its erase to the dialog after offsetting its own
/// window origin by its position in the dialog; the dialog's FillRect then
/// reaches PatBlt on that record. The fill decode must admit it and report the
/// translation, while still refusing mapping modes it cannot project.
#[test]
fn fill_snapshot_admits_an_offset_window_origin_and_reports_the_translation() {
    let handle = TYPE_DC | 65;
    let mut bytes = encode_dc_attr(handle, 204, 34, DcText::default()).unwrap();
    put32(&mut bytes, dc::BRUSH_COLOR, 0x00f0f0f0);
    put32(&mut bytes, dc::WND_ORG, 428); put32(&mut bytes, dc::WND_ORG + 4, 12);
    let (text, brush, origin) = decode_fill(&bytes, handle).unwrap();
    assert_eq!((text, brush, origin), (DcText::default(), 0x00f0f0f0, (-428, -12)));
    assert_eq!(decode_text(&bytes, handle), Err(Error::UnsupportedTransform));
    let mut scaled = bytes; put32(&mut scaled, dc::MAP_MODE, 8); put32(&mut scaled, dc::VPORT_EXT, 3);
    assert_eq!(decode_fill(&scaled, handle), Err(Error::UnsupportedTransform));
    assert!(decode_fill(&bytes, handle + 1).is_err());
}

/// A process whose id exceeds 16 bits still gets a client table: the owner
/// field takes the id's low 16 bits and leaves the lock/count half clear.
#[test]
fn owner_field_carries_low_sixteen_bits_of_any_process_id() {
    assert_eq!(owner_process_id(0x1b9b), 0x1b9b);
    assert_eq!(owner_process_id(0x0002_9509), 0x9509);
    assert_eq!(owner_process_id(u32::MAX), 0xffff);
    let entry = HandleEntry::for_handle(0x0001_0005, owner_process_id(0x0002_9509), 0).unwrap();
    let bytes = entry.encode().unwrap();
    assert_eq!(&bytes[8..12], &[0x09, 0x95, 0, 0]);
}

/// A themed toolbar asks its rebar parent to draw the band image into the
/// toolbar's own context after moving that context's viewport origin by the
/// toolbar's offset; the theme then blits with a moved viewport origin of its
/// own. The raster decode admits both and reports the summed translation.
#[test]
fn raster_snapshot_admits_page_mapping_while_text_still_requires_translation() {
    let handle = TYPE_DC | 66;
    let mut bytes = encode_dc_attr(handle, 374, 27, DcText::default()).unwrap();
    put32(&mut bytes, dc::BRUSH_COLOR, 0x00f0f0f0);
    put16(&mut bytes, dc::STRETCH_BLT_MODE, 4);
    put32(&mut bytes, dc::VPORT_ORG, (-2i32) as u32); put32(&mut bytes, dc::VPORT_ORG + 4, (-31i32) as u32);
    put32(&mut bytes, dc::WND_ORG, 5);
    let attrs = decode_raster(&bytes, handle).unwrap();
    assert_eq!(attrs, RasterAttrs { text: DcText::default(), brush: 0x00f0f0f0, stretch_mode: 4 });
    assert_eq!(decode_text(&bytes, handle), Err(Error::UnsupportedTransform));
    for (offset, value) in [(dc::LAYOUT, 1), (dc::VPORT_EXT, 2), (dc::WND_EXT + 4, 3)] {
        let mut invalid = bytes; put32(&mut invalid, offset, value);
        assert_eq!(decode_raster(&invalid, handle), Ok(attrs));
        assert_eq!(decode_text_with_origin(&invalid, handle), Err(Error::UnsupportedTransform));
    }
    assert!(decode_raster(&bytes, handle + 1).is_err());
}

/// A caption that erases its background through its parent's procedure moves
/// its viewport origin up by its own position first. The clip box it hands
/// the parent's erase must be logical, or the fill lands that many rows above
/// the area the paint was clipped to and the rows below it are never drawn.
#[test]
fn a_clip_box_reads_back_through_the_fill_translation() {
    let handle = TYPE_DC | 66;
    let mut bytes = encode_dc_attr(handle, 350, 30, DcText::default()).unwrap();
    put32(&mut bytes, dc::VPORT_ORG + 4, (-4i32) as u32);
    let (_, _, origin) = decode_fill(&bytes, handle).unwrap();
    assert_eq!(origin, (0, -4));
    let device = (0, 0, 350, 6);
    let logical = logical_clip_box(device, origin).unwrap();
    assert_eq!(logical, (0, 4, 350, 10));
    // Filling the logical box under the fill translation names the device box.
    let to_device = |v: i32, by: i64| (i64::from(v) + by) as i32;
    assert_eq!((to_device(logical.0, origin.0), to_device(logical.1, origin.1), to_device(logical.2, origin.0), to_device(logical.3, origin.1)), device);
    assert_eq!(logical_clip_box(device, (0, 0)), Some(device));
    assert_eq!(logical_clip_box((i32::MAX, 0, i32::MAX, 0), (-1, 0)), None);
}

/// A retired handle's clear leaves the entry of the object now reusing its
/// slot: only the entry carrying the handle's own unique word is named.
#[test]
fn entry_bytes_name_only_the_handle_with_their_unique_word() {
    let live = 0x0130_0041;
    let entry = HandleEntry::for_handle(live, 7, 0).unwrap().encode().unwrap();
    assert!(HandleEntry::bytes_name(&entry, live));
    assert!(!HandleEntry::bytes_name(&entry, 0x0030_0041));
    assert!(!HandleEntry::bytes_name(&[0; ENTRY_SIZE], live));
}

#[test]
fn the_brush_origin_reads_both_signed_coordinates_of_its_record_field() {
    let mut bytes = [0u8; DC_ATTR_SIZE];
    bytes[dc::BRUSH_ORG..dc::BRUSH_ORG + 4].copy_from_slice(&(-3i32).to_le_bytes());
    bytes[dc::BRUSH_ORG + 4..dc::BRUSH_ORG + 8].copy_from_slice(&7i32.to_le_bytes());
    assert_eq!(brush_origin(&bytes), (-3, 7));
}

#[test]
fn raster_admits_an_inverted_picture_page_without_relaxing_text_or_handle_validation() {
    let handle = TYPE_DC | 66;
    let mut bytes = encode_dc_attr(handle, 8, 8, DcText::default()).unwrap();
    put32(&mut bytes, dc::MAP_MODE, 8);
    put32(&mut bytes, dc::WND_EXT, 212);
    put32(&mut bytes, dc::WND_EXT + 4, 212);
    put32(&mut bytes, dc::VPORT_EXT, 8);
    put32(&mut bytes, dc::VPORT_EXT + 4, (-8i32) as u32);
    put32(&mut bytes, dc::VPORT_ORG + 4, 8);
    assert!(decode_raster(&bytes, handle).is_ok());
    assert_eq!(decode_text_with_origin(&bytes, handle), Err(Error::UnsupportedTransform));
    assert_eq!(decode_raster(&bytes, handle + 1), Err(Error::Handle));
    put32(&mut bytes, dc::WND_EXT, 0);
    assert_eq!(decode_raster(&bytes, handle), Err(Error::UnsupportedTransform));
}

#[test]
fn mapped_text_requires_a_complete_enabled_dc_and_nonzero_extents() {
    let handle = TYPE_DC | 66;
    let mut bytes = encode_dc_attr(handle, 8, 8, DcText::default()).unwrap();
    put32(&mut bytes, dc::LAYOUT, 1);
    put32(&mut bytes, dc::VPORT_EXT, 2);
    assert_eq!(decode_mapped_text(&bytes, handle), Ok(DcText::default()));
    assert_eq!(decode_mapped_text(&bytes[..100], handle), Err(Error::Length));
    assert_eq!(decode_mapped_text(&bytes, handle + 1), Err(Error::Handle));
    for offset in [dc::WND_EXT, dc::WND_EXT + 4, dc::VPORT_EXT, dc::VPORT_EXT + 4] {
        let mut invalid = bytes;
        put32(&mut invalid, offset, 0);
        assert_eq!(decode_mapped_text(&invalid, handle), Err(Error::UnsupportedTransform));
    }
    put32(&mut bytes, dc::DISABLED, 1);
    assert_eq!(decode_mapped_text(&bytes, handle), Err(Error::Disabled));
}

#[test]
fn raster_preserves_logical_brush_colors_until_the_destination_is_known() {
    let handle = TYPE_DC | 66;
    let mut bytes = encode_dc_attr(handle, 8, 8, DcText::default()).unwrap();
    for color in [0x00123456, 0x01000003, 0x10ff0002, 0x02030201] {
        put32(&mut bytes, dc::BRUSH_COLOR, color);
        assert_eq!(decode_raster(&bytes, handle).unwrap().brush, color);
    }
}

#[test]
fn retirement_retains_only_identity_and_owner_until_slot_reuse() {
    let handle = 0x01010040;
    let old = HandleEntry::for_handle(handle, 17, 0x12345678).unwrap();
    assert!(!old.client_matches(handle+1));
    let bytes = HandleEntry::retired(handle,17).unwrap().encode().unwrap();
    let dead = HandleEntry::decode(&bytes).unwrap();
    assert_eq!(dead.object_id(),handle);
    assert_eq!((dead.unique,dead.owner,dead.kind,dead.user_pointer),(old.unique,17,0,0));
    assert!(!dead.client_matches(handle));
    assert!(!dead.client_matches(64));
    assert!(!HandleEntry::bytes_name(&bytes,handle));
    let new = HandleEntry::for_handle(handle+0x01000000,17,0).unwrap();
    assert_ne!(old.object_id(),new.object_id());
    assert!(!new.client_matches(handle));
    assert!(new.client_matches(64));
    assert!(!HandleEntry::bytes_name(&new.encode().unwrap(),handle));
    assert_eq!(HandleEntry::decode(&[0;ENTRY_SIZE]).unwrap().object_id(),0);
}
