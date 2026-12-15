use super::{dword, request, run, short};
use super::super::super::native;
use syscall::nt_native_gdi as abi;

const GGO_METRICS: u32 = 0;
const GGO_BITMAP: u32 = 1;
const GGO_NATIVE: u32 = 2;
const GGO_BEZIER: u32 = 3;
const GGO_GRAY8_BITMAP: u32 = 6;
const GGO_GLYPH_INDEX: u32 = 0x80;
const IDENTITY: [u16; 8] = [0, 1, 0, 0, 0, 0, 0, 1];

fn outline(format: u32, code: u32, capacity: u32, output: u64, matrix: [u16; 8]) -> Option<(u32, Vec<u8>)> {
    let request = abi::QueryRequest { first: code, flags: format, count: abi::MAT2_WORDS, input: 1,
        aux: 0x30000, capacity, output, ..request(abi::QUERY_GLYPH_OUTLINE) };
    run(&request, &matrix)
}

#[test]
fn glyph_metrics_describe_the_bitmap_the_renderer_produces() {
    native::prepare_fonts().unwrap();
    let font = native::selected_font_with_width(16, 0, 400, 0).unwrap();
    let raster = font.glyph_raster(font.glyph_for('W' as u32)).unwrap();
    let (result, metrics) = outline(GGO_METRICS, 'W' as u32, 0, 0, IDENTITY).unwrap();
    assert_eq!((result, metrics.len()), (1, 20));
    assert_eq!(dword(&metrics, 0), raster.width.max(1) as u32);
    assert_eq!(dword(&metrics, 4), raster.height.max(1) as u32);
    assert_eq!(dword(&metrics, 8) as i32, raster.left);
    assert_eq!(dword(&metrics, 12) as i32, raster.bottom + raster.height as i32);
    assert_eq!(short(&metrics, 16) as i16 as i32, raster.advance);
    assert_eq!(short(&metrics, 18), 0);
    // A caller with no metrics record still gets its result.
    let request = abi::QueryRequest { first: 'W' as u32, flags: GGO_METRICS, count: abi::MAT2_WORDS,
        input: 1, aux: 0, capacity: 0, output: 0, ..request(abi::QUERY_GLYPH_OUTLINE) };
    assert_eq!(run(&request, &IDENTITY), Some((1, Vec::new())));
}

#[test]
fn an_empty_outline_glyph_still_reports_metrics() {
    native::prepare_fonts().unwrap();
    let font = native::selected_font_with_width(16, 0, 400, 0).unwrap();
    let glyph = font.glyph_for(' ' as u32);
    let abc = font.glyph_abc(glyph).unwrap();
    let (result, metrics) = outline(GGO_METRICS, ' ' as u32, 0, 0, IDENTITY).unwrap();
    assert_eq!(result, 1);
    assert_eq!((dword(&metrics, 0), dword(&metrics, 4)), (1, 1));
    assert_eq!(dword(&metrics, 8) as i32, abc[0]);
    assert_eq!(short(&metrics, 16) as i16 as i32, abc.into_iter().sum());
}

#[test]
fn the_glyph_index_form_selects_the_same_glyph_as_its_character() {
    native::prepare_fonts().unwrap();
    let font = native::selected_font_with_width(16, 0, 400, 0).unwrap();
    let glyph = u32::from(font.glyph_for('g' as u32));
    assert_eq!(outline(GGO_METRICS | GGO_GLYPH_INDEX, glyph, 0, 0, IDENTITY),
        outline(GGO_METRICS, 'g' as u32, 0, 0, IDENTITY));
}

#[test]
fn monochrome_and_gray_bitmaps_use_their_own_row_alignment_and_levels() {
    let (needed, metrics) = outline(GGO_BITMAP, 'W' as u32, 0, 0, IDENTITY).unwrap();
    let width = dword(&metrics, 0) as usize;
    let height = dword(&metrics, 4) as usize;
    assert_eq!(needed as usize, (width + 31) / 32 * 4 * height);
    let (again, data) = outline(GGO_BITMAP, 'W' as u32, needed, 0x10000, IDENTITY).unwrap();
    assert_eq!((again, data.len()), (needed, 20 + needed as usize));
    assert!(data[20..].iter().any(|byte| *byte != 0));
    let (gray, metrics) = outline(GGO_GRAY8_BITMAP, 'W' as u32, 0, 0, IDENTITY).unwrap();
    assert_eq!(gray as usize, (dword(&metrics, 0) as usize + 3) / 4 * 4 * dword(&metrics, 4) as usize);
    let (_, data) = outline(GGO_GRAY8_BITMAP, 'W' as u32, gray, 0x10000, IDENTITY).unwrap();
    assert!(data[20..].iter().all(|level| *level <= 64));
    assert!(data[20..].iter().any(|level| *level > 0));
    // A buffer that cannot hold the form is refused rather than truncated.
    assert_eq!(outline(GGO_BITMAP, 'W' as u32, needed - 1, 0x10000, IDENTITY), None);
}

#[test]
fn native_and_bezier_polygons_are_self_describing_and_cover_the_result() {
    for (format, primitive) in [(GGO_NATIVE, 2u16), (GGO_BEZIER, 3u16)] {
        let (needed, _) = outline(format, 'o' as u32, 0, 0, IDENTITY).unwrap();
        assert!(needed >= 16, "a closed contour needs at least one polygon header");
        let (again, data) = outline(format, 'o' as u32, needed, 0x10000, IDENTITY).unwrap();
        assert_eq!((again, data.len()), (needed, 20 + needed as usize));
        let polygons = &data[20..];
        let mut offset = 0usize;
        let mut curves = 0;
        while offset < polygons.len() {
            let length = dword(polygons, offset) as usize;
            assert_eq!(dword(polygons, offset + 4), 24);
            assert!(length >= 16 && offset + length <= polygons.len());
            let mut inner = offset + 16;
            while inner < offset + length {
                let kind = short(polygons, inner);
                let points = short(polygons, inner + 2) as usize;
                assert!(kind == 1 || kind == primitive, "unexpected primitive {kind}");
                if kind == 3 { assert_eq!(points % 3, 0); }
                assert!(points > 0);
                inner += 4 + points * 8;
                curves += 1;
            }
            assert_eq!(inner, offset + length);
            offset += length;
        }
        assert!(curves > 0);
    }
}

#[test]
fn a_transform_this_realization_cannot_apply_is_refused() {
    let doubled = [0, 2, 0, 0, 0, 0, 0, 2];
    for format in [GGO_BITMAP, GGO_NATIVE, GGO_GRAY8_BITMAP] {
        assert_eq!(outline(format, 'W' as u32, 0, 0, doubled), None);
    }
    // Metrics are still answered, as the reference answers them from the cache.
    assert_eq!(outline(GGO_METRICS, 'W' as u32, 0, 0, doubled).map(|(result, _)| result), Some(1));
}

/// A bitmap face answers glyph metrics and its monochrome cell from the same
/// cells it draws with; it has no outline to answer in polygon forms.
#[test]
fn a_bitmap_face_answers_metrics_and_bitmaps_but_no_polygons() {
    use std::sync::Arc;
    let widths: Vec<u16> = (32u8..=126).map(|_| 7).collect();
    let record = crate::native_gdi::test_fonts::fnt("System", 16, 13, 3, 700, 0, 32, &widths);
    let face = Arc::new(windows_gdi::fnt::BitmapFace::parse(&record).unwrap());
    let font = windows_gdi::RasterFont::from_bitmap(face, windows_gdi::BitmapScale { scale_y: 1, scale_x: 1.0, fake_bold: false },
        Arc::new(windows_gdi::CodePage::identity(1252)));
    let ask = |format: u32, capacity: u32, output: u64| {
        let mut request = abi::QueryRequest { first: u32::from(b'A'), flags: format, count: abi::MAT2_WORDS, input: 1,
            aux: 0x30000, capacity, output, ..request(abi::QUERY_GLYPH_OUTLINE) };
        request.aux_bytes = abi::aux_prefix(&request);
        super::super::glyph::execute(&font, &[], &request, &IDENTITY, false)
    };
    let (result, metrics) = ask(GGO_METRICS, 0, 0).expect("bitmap metrics");
    assert_eq!((result, dword(&metrics, 0), dword(&metrics, 4), dword(&metrics, 12) as i32, short(&metrics, 16)), (1, 7, 16, 13, 7));
    let (needed, _) = ask(GGO_BITMAP, 0, 0).expect("bitmap size");
    assert_eq!(needed, 4 * 16, "one 32-bit-aligned row per cell row");
    assert!(ask(GGO_NATIVE, 0, 0).is_none());
}



/// A logical width realizes the same glyph metrics query as the natural
/// width: GGO_METRICS answers for every width, its box and origin the
/// glyph's ABC widths, and the kernel admits the answer with no buffer.
#[test]
fn glyph_metrics_answer_under_a_logical_width() {
    native::prepare_fonts().unwrap();
    for width in [1, 7, 20, -7] {
        let request = abi::QueryRequest { first: 'a' as u32, flags: GGO_METRICS, count: abi::MAT2_WORDS, input: 1,
            aux: 0x30000, capacity: 0, output: 0, width, ..request(abi::QUERY_GLYPH_OUTLINE) };
        let (result, metrics) = run(&request, &IDENTITY).expect("width {width}");
        let request = abi::QueryRequest { aux_bytes: abi::aux_prefix(&request), ..request };
        assert!(request.accepts(&abi::QueryOutput { result, length: metrics.len() as u32, data: 0x40000, reserved: 0 }), "width {width}");
        let font = native::selected_font_with_width(16, width, 400, 0).unwrap();
        let abc = font.glyph_abc(font.glyph_for('a' as u32)).unwrap();
        assert_eq!((dword(&metrics, 8) as i32, dword(&metrics, 0) as i32), (abc[0], abc[1].max(1)), "width {width}");
    }
}
