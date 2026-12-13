use super::render::{self, Sink};
use syscall::nt_native_gdi as abi;
use windows_gdi::{RasterFont, RasterSurface, Rect};

fn request() -> abi::TextRequest {
    abi::TextRequest { version: abi::VERSION, size: std::mem::size_of::<abi::TextRequest>() as u32, dc: 1, x: 4, y: 3, flags: 0, count: 0,
        text: 1, advances: 0, rect: [0, 0, 200, 60], height: 16,
        width: 0, weight: 400, italic: 0, foreground: 0, background: 0xffffff, has_rect: 1, reserved: 0,
        background_mode: abi::BACKGROUND_OPAQUE, alignment: 0, current_x: 0, current_y: 0, break_extra: 0, break_rem: 0, face: syscall::nt_native_gdi::LogicalFace::NONE }
}

#[test]
fn callback_abi_bounds_precede_any_pointer_dereference() {
    assert_eq!(std::mem::size_of::<abi::TextRequest>(), 192, "120 bytes of request, then the 72-byte logical face");
    assert_eq!(std::mem::offset_of!(abi::TextRequest, text), 32);
    assert_eq!(std::mem::offset_of!(abi::TextRequest, advances), 40);
    assert_eq!(std::mem::offset_of!(abi::TextRequest, rect), 48);
    assert_eq!(std::mem::offset_of!(abi::TextRequest, height), 64);
    assert_eq!(std::mem::offset_of!(abi::TextRequest, background_mode), 96);
    let valid = request(); assert!(valid.valid());
    assert!(abi::TextRequest { alignment: abi::TA_BASELINE | abi::TA_UPDATECP, ..valid }.valid(), "every text alignment is drawable");
    for bad in [abi::TextRequest { version: 0, ..valid }, abi::TextRequest { count: abi::MAX_UNITS + 1, ..valid },
        abi::TextRequest { width: i32::MIN, ..valid }, abi::TextRequest { background_mode: 0, ..valid },
        abi::TextRequest { reserved: 1, ..valid },
        abi::TextRequest { height: i32::MIN, ..valid }, abi::TextRequest { flags: 0x80000000, ..valid },
        abi::TextRequest { flags: abi::CLIPPED, has_rect: 0, ..valid },
        abi::TextRequest { count: 1, text: u64::MAX, ..valid }] { assert!(!bad.valid()); assert!(bad.payload_bytes().is_none()); }
    assert_eq!(abi::TextRequest { count: 3, advances: 8, ..valid }.payload_bytes(), Some(std::mem::size_of::<abi::TextRequest>() + 20));
}

#[test]
fn real_callback_entry_uses_native_tls_and_returns_bool_without_registering_host_hooks() {
    super::native::prepare_fonts().unwrap();
    std::thread::spawn(|| {
        std::thread_local! { static TLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) }; }
        TLS.with(|slot| slot.set(0x12345678));
        // SAFETY: gettid has no pointer arguments and identifies this actual pthread.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) };
        let (entry, _) = super::platform::entries();
        #[cfg(target_arch = "x86_64")]
        type Entry = unsafe extern "win64" fn(*const abi::TextRequest) -> u64;
        #[cfg(target_arch = "aarch64")]
        type Entry = unsafe extern "C" fn(*const abi::TextRequest) -> u64;
        // SAFETY: production registration exposes precisely this architecture's callback entry ABI.
        let callback: Entry = unsafe { std::mem::transmute(entry as usize) };
        let text: [u16; 0] = [];
        for (weight, italic) in [(400, 0), (700, 0), (400, 1), (700, 1)] {
            let request = abi::TextRequest { text: text.as_ptr() as u64, weight, italic, ..request() };
            // SAFETY: valid initialized header and aligned zero-length text remain live through callback.
            assert_eq!(unsafe { callback(&request) }, 1);
            let bad = abi::TextRequest { version: 0, ..request };
            // SAFETY: invalid version is read from a valid header before any payload dereference.
            assert_eq!(unsafe { callback(&bad) }, 0);
        }
        TLS.with(|slot| assert_eq!(slot.get(), 0x12345678));
        // SAFETY: gettid verifies the native callback never changed pthread identity.
        assert_eq!(unsafe { libc::syscall(libc::SYS_gettid) }, tid);
    }).join().unwrap();
}

#[test]
fn callback_layout_preserves_shadow_space_alignment_and_copied_array_bounds() {
    for count in [0, 1, 3, abi::MAX_UNITS] {
        let request = abi::TextRequest { count, advances: 4, ..request() };
        for original_sp in [0x100008, 0x100000] {
            let x86 = request.callback_layout(original_sp, abi::CallbackArch::X86_64).unwrap();
            let arm = request.callback_layout(original_sp, abi::CallbackArch::Aarch64).unwrap();
            assert_eq!(x86.stack % 16, 8);
            assert_eq!(arm.stack % 16, 0);
            assert!(x86.stack + 40 <= x86.payload);
            assert!(arm.stack + 16 <= arm.payload);
            for layout in [x86, arm] {
                assert_eq!(layout.payload % 16, 0);
                assert_eq!(layout.text, layout.payload + std::mem::size_of::<abi::TextRequest>() as u64);
                assert_eq!(layout.advances % 4, 0);
                assert!(layout.advances >= layout.text + count as u64 * 2);
                assert_eq!(layout.advances + count as u64 * 4, layout.payload + layout.bytes as u64);
                assert!(layout.payload + layout.bytes as u64 <= original_sp);
            }
        }
        assert!(request.callback_layout(128, abi::CallbackArch::X86_64).is_none());
    }
    let layout = request().callback_layout(0x100000, abi::CallbackArch::Aarch64).unwrap();
    assert_eq!(layout.advances, 0);
}

#[test]
fn mask_upload_clips_rows_without_changing_coverage_or_origin() {
    let make_tile = || RasterSurface { width: 3, height: 2, pixels: vec![0, 64, 255, 0, 128, 0] };
    let surface = make_tile();
    let allocation = surface.pixels.as_ptr();
    let (x, y, tile) = render::coverage_tile(-1, 5, surface, Some(Rect { left: 0, top: 5, right: 1, bottom: 7 })).unwrap().unwrap();
    assert_eq!((x, y, tile.width, tile.height), (0, 5, 1, 2));
    assert_eq!(allocation, tile.pixels.as_ptr());
    assert_eq!(tile.pixels, [64, 128]);
    assert!(render::coverage_tile(i32::MAX, 0, make_tile(), None).is_err());
    assert!(render::coverage_tile(0, 0, RasterSurface { width: 3, height: 2, pixels: vec![0] }, None).is_err());
    assert!(render::coverage_tile(0, 0, make_tile(), Some(Rect { left: 20, top: 20, right: 30, bottom: 30 })).unwrap().is_none());
}

struct Surface { owner: ipc::win32_gdi::GdiManager, uploads: usize }
impl Sink for Surface {
    fn fill(&mut self, dc: u64, rect: Rect, color: u32) -> Result<(), ()> {
        self.owner.fill_rect(dc as u32, ipc::win32_gdi::Rect { left: rect.left, top: rect.top, right: rect.right, bottom: rect.bottom }, color).map_err(|_| ())
    }
    fn upload(&mut self, dc: u64, x: i32, y: i32, raster: &RasterSurface<u8>, paint: abi::GlyphPaint) -> Result<(), ()> {
        self.uploads += 1;
        self.owner.draw_glyph_mask(dc as u32, x, y, raster.width, raster.height, &raster.pixels, paint).map_err(|_| ())
    }
}

#[test]
fn transparent_clipped_text_blends_into_canonical_dc_without_erasing_destination() {
    let bytes = std::fs::read("/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf").unwrap();
    let font = RasterFont::from_bytes(&bytes, 16.0).unwrap();
    let mut sink = Surface { owner: ipc::win32_gdi::GdiManager::new(), uploads: 0 };
    let dc = sink.owner.create_dc(200, 60).unwrap();
    let background = 0x0010_2030;
    sink.fill(dc as u64, Rect { left: 0, top: 0, right: 200, bottom: 60 }, background).unwrap();
    let text: Vec<u16> = "Typed token".encode_utf16().collect();
    let request = abi::TextRequest { dc: dc as u64, count: text.len() as u32,
        foreground: 0x00e0_a040, background_mode: abi::TRANSPARENT, flags: abi::CLIPPED,
        rect: [5, 4, 30, 15], ..request() };
    let glyphs = font.rasterize_alpha(&text, None, request.foreground).unwrap();
    render::draw(&font, &request, &text, None, &mut sink).unwrap();
    let (_, _, pixels) = sink.owner.surface(dc).unwrap();
    let mut changed = 0;
    let mut antialiased = 0;
    for y in 0..60i32 { for x in 0..200i32 {
        let gx = x - request.x; let gy = y - request.y;
        let alpha = if x >= 5 && x < 30 && y >= 4 && y < 15 && gx >= 0 && gy >= 0
            && gx < glyphs.width as i32 && gy < glyphs.height as i32 {
            glyphs.pixels[gy as usize * glyphs.width as usize + gx as usize] >> 24
        } else { 0 };
        let channel = |shift: u32| -> u32 { (((request.foreground >> shift) & 255) * alpha
            + ((background >> shift) & 255) * (255 - alpha) + 127) / 255 };
        let expected = channel(16) << 16 | channel(8) << 8 | channel(0);
        assert_eq!(pixels[y as usize * 200 + x as usize], expected);
        changed += usize::from(expected != background);
        antialiased += usize::from(alpha > 0 && alpha < 255);
    } }
    assert!(changed > 10); assert!(antialiased > 0);
    assert_eq!(sink.uploads, 1);
}

#[test]
fn transparent_glyphs_keep_coverage_and_do_not_request_background_fill() {
    struct Alpha { uploads: usize }
    impl Sink for Alpha {
        fn fill(&mut self, _: u64, _: Rect, _: u32) -> Result<(), ()> { panic!("transparent output cannot erase background"); }
        fn upload(&mut self, _: u64, _: i32, _: i32, raster: &RasterSurface<u8>, paint: abi::GlyphPaint) -> Result<(), ()> {
            assert!(paint.background.is_none());
            assert!(raster.pixels.iter().any(|p| *p == 0));
            assert!(raster.pixels.iter().any(|p| *p > 0));
            assert!(raster.pixels.iter().any(|p| (1..=254).contains(p)));
            assert_eq!(paint.foreground, 0x006b_c134);
            self.uploads += 1; Ok(())
        }
    }
    let bytes = std::fs::read("/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf").unwrap();
    let font = RasterFont::from_bytes(&bytes, 16.0).unwrap();
    let text: Vec<u16> = "Typed".encode_utf16().collect();
    let mut sink = Alpha { uploads: 0 };
    let request = abi::TextRequest { count: text.len() as u32, background_mode: abi::TRANSPARENT,
        foreground: 0x006b_c134, ..request() };
    render::draw(&font, &request, &text, None, &mut sink).unwrap();
    assert_eq!(sink.uploads, 1);
    assert!(render::draw(&font, &abi::TextRequest { flags: 0x80000000, ..request }, &text, None, &mut sink).is_err());
    assert_eq!(sink.uploads, 1);
}

#[test]
fn empty_opaque_text_fills_but_bad_advances_never_mutate_the_dc() {
    let bytes = std::fs::read("/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf").unwrap();
    let font = RasterFont::from_bytes(&bytes, 16.0).unwrap();
    let mut sink = Surface { owner: ipc::win32_gdi::GdiManager::new(), uploads: 0 };
    let dc = sink.owner.create_dc(200, 60).unwrap();
    let request = abi::TextRequest { dc: dc as u64, flags: abi::OPAQUE, background: 0x00456789, ..request() };
    render::draw(&font, &request, &[], None, &mut sink).unwrap();
    assert_eq!(sink.uploads, 0);
    assert!(sink.owner.surface(dc).unwrap().2.iter().all(|p| *p == request.background));
    let invalid = abi::TextRequest { count: 2, advances: 4, background: 0, ..request };
    assert!(render::draw(&font, &invalid, &[65, 66], Some(&[8]), &mut sink).is_err());
    assert_eq!(sink.uploads, 0);
    assert!(sink.owner.surface(dc).unwrap().2.iter().all(|p| *p == request.background));
}

#[test]
fn typed_token_raster_reaches_canonical_surface_on_same_pthread() {
    std::thread::spawn(|| {
        std::thread_local! { static TLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) }; }
        TLS.with(|slot| slot.set(77));
        // SAFETY: gettid takes no pointer arguments and observes the real native test thread.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) };
        let bytes = std::fs::read("/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf").expect("installed TrueType test fixture");
        let font = RasterFont::from_bytes(&bytes, 16.0).unwrap();
        let mut sink = Surface { owner: ipc::win32_gdi::GdiManager::new(), uploads: 0 };
        let dc = sink.owner.create_dc(200, 60).unwrap();
        let text: Vec<u16> = "Oxide typed token".encode_utf16().collect();
        let request = abi::TextRequest { dc: dc as u64, count: text.len() as u32, flags: abi::OPAQUE, ..request() };
        render::draw(&font, &request, &text, None, &mut sink).unwrap();
        let (_, _, pixels) = sink.owner.surface(dc).unwrap();
        assert!(pixels.iter().filter(|p| **p != request.background).count() > 30, "glyph pixels must reach the real DC surface");
        assert_eq!(sink.uploads, 1);
        TLS.with(|slot| assert_eq!(slot.get(), 77));
        // SAFETY: gettid verifies rendering never switched to a second thread.
        assert_eq!(unsafe { libc::syscall(libc::SYS_gettid) }, tid);
        sink.owner.delete_object(dc).unwrap();
        assert!(render::draw(&font, &request, &text, None, &mut sink).is_err());
    }).join().unwrap();
}


#[test]
fn caption_origin_translates_glyphs_and_clip_without_changing_metrics() {
    use syscall::nt_gdi_client as client;
    let bytes = std::fs::read("/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf").unwrap();
    let font = RasterFont::from_bytes(&bytes, 16.0).unwrap();
    let text: Vec<u16> = "OK".encode_utf16().collect();
    let metrics = font.measure_utf16(&text, i32::MAX).unwrap();
    let mut images = Vec::new();
    for (window, viewport) in [((0i32, 0i32), (0i32, 0i32)), ((3, -2), (59, 1))] {
        let mut sink = Surface { owner: ipc::win32_gdi::GdiManager::new(), uploads: 0 };
        let dc = sink.owner.create_dc(130, 28).unwrap();
        let mut shared = client::encode_dc_attr(dc, 130, 28, client::DcText::default()).unwrap();
        for (offset, value) in [(client::dc::WND_ORG, window.0), (client::dc::WND_ORG+4, window.1),
            (client::dc::VPORT_ORG, viewport.0), (client::dc::VPORT_ORG+4, viewport.1)] {
            shared[offset..offset+4].copy_from_slice(&value.to_le_bytes());
        }
        let (attributes, origin) = client::decode_text_with_origin(&shared, dc).unwrap();
        let request = abi::TextRequest { dc: dc as u64, x: 0, y: 0, count: text.len() as u32,
            foreground: 0xffffff, background: 0x123456, background_mode: abi::TRANSPARENT,
            flags: abi::OPAQUE | abi::CLIPPED, rect: [0, 0, 17, 22],
            current_x: attributes.current_position.0, current_y: attributes.current_position.1, ..request() }
            .translated(origin).unwrap();
        assert_eq!(font.measure_utf16(&text, i32::MAX).unwrap().cumulative, metrics.cumulative);
        render::draw(&font, &request, &text, None, &mut sink).unwrap();
        assert_eq!(sink.uploads, 1);
        images.push(sink.owner.surface(dc).unwrap().2.to_vec());
    }
    assert!(images[0].iter().any(|pixel| *pixel != 0 && *pixel != 0x123456));
    for y in 0..28 { for x in 0..130 {
        let expected = if (56..73).contains(&x) && (3..25).contains(&y) { images[0][(y-3)*130+x-56] } else { 0 };
        assert_eq!(images[1][y*130+x], expected, "pixel ({x},{y})");
    }}
}

/// Records where each fill and upload lands.
struct Placement { fills: Vec<Rect>, uploads: Vec<(i32, i32)> }
impl Sink for Placement {
    fn fill(&mut self, _: u64, rect: Rect, _: u32) -> Result<(), ()> { self.fills.push(rect); Ok(()) }
    fn upload(&mut self, _: u64, x: i32, y: i32, _: &RasterSurface<u8>, _: abi::GlyphPaint) -> Result<(), ()> { self.uploads.push((x, y)); Ok(()) }
}

#[test]
fn an_opaque_rectangle_with_no_text_fills_whatever_the_alignment() {
    // A double-buffered editor sets the baseline alignment once and paints
    // every background as an opaque rectangle with no text.
    let bytes = std::fs::read("/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf").unwrap();
    let font = RasterFont::from_bytes(&bytes, 16.0).unwrap();
    let request = abi::TextRequest { flags: abi::OPAQUE, rect: [3, 4, 50, 20], alignment: abi::TA_BASELINE, ..request() };
    let mut sink = Placement { fills: Vec::new(), uploads: Vec::new() };
    assert_eq!(render::draw(&font, &request, &[], None, &mut sink), Ok(0));
    assert_eq!(sink.fills, vec![Rect { left: 3, top: 4, right: 50, bottom: 20 }]);
    assert!(sink.uploads.is_empty());
}

#[test]
fn a_run_is_placed_from_the_reference_point_its_alignment_names() {
    let bytes = std::fs::read("/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf").unwrap();
    let font = RasterFont::from_bytes(&bytes, 16.0).unwrap();
    let text: Vec<u16> = "Typed".encode_utf16().collect();
    let metrics = font.text_metrics_w().unwrap();
    let ascent = i32::from_le_bytes(metrics[4..8].try_into().unwrap());
    let descent = i32::from_le_bytes(metrics[8..12].try_into().unwrap());
    let width = font.measure_utf16(&text, i32::MAX).unwrap().width;
    let place = |alignment: u32| {
        let request = abi::TextRequest { count: text.len() as u32, x: 100, y: 40, alignment, ..request() };
        let mut sink = Placement { fills: Vec::new(), uploads: Vec::new() };
        assert_eq!(render::draw(&font, &request, &text, None, &mut sink), Ok(width));
        sink.uploads[0]
    };
    let top = place(0);
    assert_eq!(place(abi::TA_BASELINE), (top.0, top.1 - ascent));
    assert_eq!(place(abi::TA_BOTTOM), (top.0, top.1 - ascent - descent));
    assert_eq!(place(abi::TA_RIGHT), (top.0 - width, top.1));
    assert_eq!(place(abi::TA_CENTER | abi::TA_BASELINE), (top.0 - width / 2, top.1 - ascent));
    assert!(width > 0 && ascent > 0 && descent > 0);
}

#[test]
fn overprinting_a_monochrome_glyph_does_not_expand_its_outline() {
    let bytes = std::fs::read("/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf").unwrap();
    let font = RasterFont::from_bytes(&bytes, 24.0).unwrap();
    let render_count = |count: usize| {
        let mut sink = Surface { owner: ipc::win32_gdi::GdiManager::new(), uploads: 0 };
        let dc = sink.owner.create_dc(48, 48).unwrap();
        let mut request = request();
        request.dc = dc as u64;
        request.foreground = 0xffffff;
        request.background_mode = abi::TRANSPARENT;
        request.face.quality = abi::NONANTIALIASED_QUALITY;
        request.advances = 1;
        request.count = count as u32;
        render::draw(&font, &request, &vec![u16::from(b'R'); count], Some(&vec![0; count]), &mut sink).unwrap();
        let pixels = sink.owner.pixels(dc).unwrap();
        assert!(pixels.contains(&0xffffff));
        pixels.to_vec()
    };
    assert!(render_count(1) == render_count(2));
}

#[test]
fn monochrome_run_matches_the_individual_outline_records_including_spaces() {
    super::native::prepare_fonts().unwrap();
    let face = super::native::selected_font_with_width(24, 0, 400, 0).unwrap();
    let mut sink = Surface { owner: ipc::win32_gdi::GdiManager::new(), uploads: 0 };
    let dc = sink.owner.create_dc(200, 60).unwrap();
    let text: Vec<u16> = "Hello Wine".encode_utf16().collect();
    let mut run = request();
    run.dc = dc as u64;
    run.y = 40;
    run.height = 24;
    run.alignment = abi::TA_BASELINE;
    run.foreground = 0xff0000;
    run.background_mode = abi::TRANSPARENT;
    run.face.quality = abi::NONANTIALIASED_QUALITY;
    run.count = text.len() as u32;
    render::draw(&face, &run, &text, None, &mut sink).unwrap();
    let mut expected = vec![0; 200 * 60];
    let mut pen = run.x;
    for unit in text {
        let mut query = abi::QueryRequest {
            version: abi::VERSION, size: std::mem::size_of::<abi::QueryRequest>() as u32,
            dc: run.dc, kind: abi::QUERY_GLYPH_OUTLINE, flags: 1, height: run.height, width: 0,
            weight: run.weight, italic: 0, first: u32::from(unit), count: abi::MAT2_WORDS,
            input: 1, output: 0, table: 0, offset: 0, capacity: 0, reserved: 0,
            aux: 1, value: 0, aux_bytes: abi::GLYPH_METRICS_BYTES, reserved2: 0, face: run.face,
        };
        let outline = |query: &abi::QueryRequest| {
            let (result, data) = super::family::execute(&face, query, &[0,1,0,0,0,0,0,1]).unwrap();
            let out = abi::QueryOutput { result, length: data.len() as u32, data: data.as_ptr() as u64, reserved: 0 };
            assert!(query.accepts(&out), "glyph {unit} size {result}");
            (result, data)
        };
        let (size, metrics) = outline(&query);
        let field = |i: usize| i32::from_le_bytes(metrics[i..i + 4].try_into().unwrap());
        let (left, top) = (pen + field(8), run.y - field(12));
        pen += i32::from(i16::from_le_bytes(metrics[16..18].try_into().unwrap()));
        if size == 0 { continue; }
        query.capacity = 10000;
        query.output = 1;
        let (copied, data) = outline(&query);
        assert_eq!(size, copied);
        let pitch = ((field(0) + 31) / 32) * 4;
        for y in 0..field(4) {
            for x in 0..field(0) {
                if data[metrics.len() + (y * pitch + x / 8) as usize] & (128 >> (x % 8)) != 0 {
                    expected[((top + y) * 200 + left + x) as usize] = run.foreground;
                }
            }
        }
    }
    for (index, actual) in sink.owner.pixels(dc).unwrap().iter().enumerate() {
        assert_eq!(*actual, expected[index], "at {},{}", index % 200, index / 200);
    }
}
