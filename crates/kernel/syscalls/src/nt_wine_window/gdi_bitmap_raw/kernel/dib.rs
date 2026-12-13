//! Device-independent bitmap ingress: fetch the caller's header, colour table
//! and bits, then let the canonical owner build or transfer the image.
use alloc::vec::Vec;
use ipc::win32_gdi::{DibHeader, Rgb, BI_BITFIELDS, BITFIELD_BYTES, CORE_HEADER_BYTES, DIB_PAL_COLORS, DIB_RGB_COLORS,
    INFO_HEADER_BYTES, PALETTE_INDEX_BYTES, RGBQUAD_BYTES, RGBTRIPLE_BYTES, SRCCOPY};
use super::super::{Operation, Rect};

/// The bitmap the caller initialises is written at creation.
const CBM_INIT: u32 = 4;
/// Colour tables never exceed the eight-bit depth's range.
const MAX_COLOR_TABLE: u32 = 256;
/// `BITMAPINFOHEADER.biSizeImage` and `biClrUsed` byte offsets.
const INFO_SIZE_IMAGE_OFFSET: u64 = 20;
const INFO_CLR_USED_OFFSET: u64 = 32;

/// One caller header and the colour table or channel masks behind it.
struct Info { header: DibHeader, table: Vec<Rgb>, masks: [u32; 3], size: u32 }

/// Read and sanitize a caller `BITMAPINFO`. The header shape decides the
/// colour-table entry width; the owner's layout decides where masks and table
/// start. # C: O(entries)
fn read_info(address: u64, palette_dc: Option<u64>) -> Option<Info> {
    read_info_block(address, palette_dc, false)
}

fn read_info_block(address: u64, palette_dc: Option<u64>, indices: bool) -> Option<Info> {
    if address == 0 { return None; }
    let mut header_bytes = [0u8; INFO_HEADER_BYTES as usize];
    let size = uaccess::get_user_u32(address).ok()?;
    let span = if size == CORE_HEADER_BYTES { CORE_HEADER_BYTES } else { INFO_HEADER_BYTES } as usize;
    uaccess::copy_from_user(&mut header_bytes[..span], address).ok()?;
    let header = DibHeader::parse(&header_bytes[..span])?;
    if u32::from_le_bytes(header_bytes[..4].try_into().ok()?) != size { return None; }
    if header.bit_count == 0 || indices {
        // Shape queries and literal palette indices have no input table.
        return Some(Info { header, table: Vec::new(), masks: [0; 3], size });
    }
    let layout = header.info_layout(size, if palette_dc.is_some() { DIB_PAL_COLORS } else { DIB_RGB_COLORS });
    let tail = address.checked_add(layout.table as u64)?;
    let mut masks = [0u32; 3];
    if header.compression == BI_BITFIELDS {
        let mut bytes = [0u8; BITFIELD_BYTES];
        uaccess::copy_from_user(&mut bytes, address.checked_add(layout.masks as u64)?).ok()?;
        for (index, mask) in masks.iter_mut().enumerate() {
            let at = index * 4;
            *mask = u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        }
        return Some(Info { header, table: Vec::new(), masks, size });
    }
    let entries = header.supplied_colors().min(MAX_COLOR_TABLE);
    let width = if palette_dc.is_some() { PALETTE_INDEX_BYTES } else if size == CORE_HEADER_BYTES { RGBTRIPLE_BYTES } else { RGBQUAD_BYTES };
    let mut bytes = Vec::new();
    bytes.try_reserve(entries as usize * width).ok()?;
    bytes.resize(entries as usize * width, 0);
    if entries > 0 { uaccess::copy_from_user(&mut bytes, tail).ok()?; }
    if let Some(dc) = palette_dc {
        let table = if entries == 0 { Vec::new() } else {
            let handle = u32::try_from(dc).ok()?;
            crate::nt_gdi::with_gdi(|state| state.dib_palette_colors(handle, &bytes)).ok()?
        };
        return Some(Info { header, table, masks, size });
    }
    let mut table = Vec::new();
    table.try_reserve_exact(entries as usize).ok()?;
    for chunk in bytes.chunks_exact(width) { table.push(Rgb { blue: chunk[0], green: chunk[1], red: chunk[2] }); }
    Some(Info { header, table, masks, size })
}

/// Resolve source palette indices at the caller’s DC. # C: O(colors * palettes)
fn read_source_info(address: u64, dc: u64, usage: u32) -> Option<Info> {
    read_info(address, (usage == DIB_PAL_COLORS).then_some(dc))
}

/// Bytes one image occupies at the header's own stride. # C: O(1)
fn image_bytes(header: &DibHeader) -> Option<usize> {
    let size = header.image_size()?;
    if i64::from(size) > ipc::win32_gdi::MAX_BITMAP_BYTES { return None; }
    Some(size as usize)
}

fn read_bits(address: u64, len: usize) -> Option<Vec<u8>> {
    if address == 0 || len == 0 { return None; }
    let mut bytes = Vec::new();
    bytes.try_reserve(len).ok()?;
    bytes.resize(len, 0);
    uaccess::copy_from_user(&mut bytes, address).ok()?;
    Some(bytes)
}

pub(super) fn dispatch(operation: Operation) -> u64 {
    match operation {
        Operation::CreateDibSection { dc, section, offset, info, usage, bits_out } => {
            // The out-pointer is cleared before anything else is checked.
            if bits_out != 0 && uaccess::put_user_u64(bits_out, 0).is_err() { return 0; }
            let Some(info) = read_source_info(info, dc, usage) else { return 0; };
            // A caller section supplies the bits: its own pages from the
            // offset on, which every view of the section shares.
            let created = if section != 0 {
                let Some(cur) = sched::live::current() else { return 0; };
                let Some(run) = crate::nt_section_memory::dib_run(cur.thread_group.nt_handles(), section) else { return 0; };
                crate::nt_gdi::create_dib_section_over_for_current(info.header, usage, &info.table, info.masks, run, section, offset)
            } else {
                crate::nt_gdi::create_dib_section_for_current(info.header, usage, &info.table, info.masks)
            };
            let Ok(handle) = created else { return 0; };
            // The bits live in the caller's address space from creation on.
            let Ok(bits) = crate::nt_gdi::publish_section_view_current(handle) else {
                let _ = crate::nt_gdi::delete_paint_dc_current(handle);
                return 0;
            };
            if bits_out != 0 && uaccess::put_user_u64(bits_out, bits).is_err() { return u64::from(handle); }
            u64::from(handle)
        }
        Operation::CreateDibitmap { dc, width, height, init, bits, info, usage } =>
            create_dibitmap(dc, width, height, init, bits, info, usage),
        Operation::CreateDibBrush { data, usage } => create_dib_brush(data, usage),
        Operation::GetDiBits { dc, bitmap, start, lines, bits, info, usage } =>
            get_dibits(dc, bitmap, start, lines, bits, info, usage),
        Operation::SetDiBits { dc, bitmap, start, lines, bits, info, usage } => {
            let Ok(bitmap) = u32::try_from(bitmap) else { return 0; };
            if usage > ipc::win32_gdi::DIB_PAL_INDICES { return 0; }
            set_di_bits(dc, bitmap, start, lines, bits, info, usage)
        }
        Operation::SetDiBitsToDevice { dc, dst, src_x, src_y, start, lines, bits, info, usage } =>
            set_dibits_to_device(dc, dst, src_x, src_y, start, lines, bits, info, usage),
        Operation::StretchDiBits { dc, dst, src, bits, info, usage, code } =>
            stretch_dibits(dc, dst, src, bits, info, usage, code),
        _ => 0,
    }
}

/// A device-independent image becomes a bitmap the reference device can
/// select, then takes the caller's bits. # C: O(width*height)
fn create_dibitmap(dc: u64, width: i32, height: i32, init: u32, bits: u64, info: u64, usage: u32) -> u64 {
    if usage > ipc::win32_gdi::DIB_PAL_INDICES || width < 0 { return 0; }
    let height = height.saturating_abs();
    let handle = if dc == 0 {
        crate::nt_gdi::create_bitmap_for_current(width, height, 1, 1, None).unwrap_or(0)
    } else {
        let Ok(dc) = u32::try_from(dc) else { return 0; };
        let device = super::raster::device();
        crate::nt_gdi::create_compatible_bitmap_for_current(dc, width, height, device.0, device.1).unwrap_or(0)
    };
    if handle == 0 { return 0; }
    if init & CBM_INIT == 0 { return u64::from(handle); }
    if set_di_bits(dc, handle, 0, height as u32, bits, info, usage) == 0 {
        let _ = crate::nt_gdi::delete_paint_dc_current(handle);
        return 0;
    }
    u64::from(handle)
}

/// SetDIBits and SetDIBitsToDevice signal malformed input through the
/// calling thread. Empty or clipped transfers retain its previous error.
/// # C: O(colors)
fn write_info(address: u64, dc: u64, usage: u32, bitmap: bool) -> Option<Info> {
    const ERROR_INVALID_PARAMETER: u64 = 87;
    let info = read_info_block(address, (usage == DIB_PAL_COLORS).then_some(dc),
        usage == ipc::win32_gdi::DIB_PAL_INDICES);
    if let Some(info) = info {
        if info.header.accepts_write(usage, bitmap.then_some(info.masks)) { return Some(info); }
    }
    crate::nt_rtl::set_last_win32_error(ERROR_INVALID_PARAMETER);
    None
}

/// One bounded copy of the source, expanded before taking the object lock.
enum Transfer { Rows(Vec<u8>), Runs(ipc::win32_gdi::RleImage) }

fn compressed(header: &DibHeader) -> bool {
    matches!(header.compression, ipc::win32_gdi::BI_RLE4 | ipc::win32_gdi::BI_RLE8)
}

fn read_transfer(header: &DibHeader, bits: u64) -> Option<Transfer> {
    if !header.is_valid(true) { return None; }
    if !compressed(header) { return Some(Transfer::Rows(read_bits(bits, image_bytes(header)?)?)); }
    if i64::from(header.size_image) > ipc::win32_gdi::MAX_BITMAP_BYTES { return None; }
    let stream = read_bits(bits, header.size_image as usize)?;
    ipc::win32_gdi::expand_rle(header, &stream).map(Transfer::Runs)
}

/// Store caller rows into an existing bitmap. Answers the row count stored.
/// # C: O(rows*width)
fn set_di_bits(dc: u64, bitmap: u32, start: u32, lines: u32, bits: u64, info: u64, usage: u32) -> u64 {
    let Some(info) = write_info(info, dc, usage, true) else { return 0; };
    if lines == 0 { return 0; }
    let source = if compressed(&info.header) { read_transfer(&info.header, bits) } else {
        let rows = if info.header.top_down() { lines } else { info.header.readback_lines(start, lines) };
        let Some(len) = ipc::win32_gdi::dib_band_bytes(&info.header, rows) else { return 0; };
        if len > ipc::win32_gdi::MAX_BITMAP_BYTES as usize { return 0; }
        read_bits(bits, len).map(Transfer::Rows)
    };
    let Some(source) = source else { return 0; };
    let result = crate::nt_gdi::with_gdi(|state| match &source {
        Transfer::Rows(_) if usage == ipc::win32_gdi::DIB_PAL_INDICES && state.bitmap(bitmap)?.bpp != 1 => Ok(0),
        Transfer::Rows(rows) => state.put_dib_rows(bitmap, &info.header, &info.table, info.masks, rows, start, lines),
        Transfer::Runs(image) => state.put_rle_rows(bitmap, image, &info.table),
    });
    u64::from(result.unwrap_or(0))
}

fn create_dib_brush(data: u64, usage: u32) -> u64 {
    let Some(pattern) = read_dib_pattern(data, usage) else { return 0; };
    u64::from(crate::nt_gdi::create_dib_pattern_brush_for_current(pattern, data).unwrap_or(0))
}

/// Both extended pens and pattern brushes take ownership of a packed DIB.
/// Palette indices remain unresolved until the object draws into a DC.
/// # C: O(table + bits)
pub(crate) fn read_dib_pattern(data: u64, usage: u32) -> Option<ipc::win32_gdi::BitmapPattern> {
    use ipc::win32_gdi::BitmapPattern;
    if usage == DIB_PAL_COLORS {
        let size = uaccess::get_user_u32(data).ok()?;
        let span = if size == CORE_HEADER_BYTES { CORE_HEADER_BYTES } else { INFO_HEADER_BYTES } as usize;
        let mut header_bytes = [0u8; INFO_HEADER_BYTES as usize];
        uaccess::copy_from_user(&mut header_bytes[..span], data).ok()?;
        let header = DibHeader::parse(&header_bytes[..span])?;
        if !header.is_valid(false) { return None; }
        let entries = header.supplied_colors().min(MAX_COLOR_TABLE) as usize;
        if entries != 0 && header.compression != BI_BITFIELDS {
            let layout = header.info_layout(size, usage);
            let raw = read_bits(data.checked_add(layout.table as u64)?, entries * PALETTE_INDEX_BYTES)?;
            let indices: Vec<u16> = raw.chunks_exact(PALETTE_INDEX_BYTES)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
            let bits = read_bits(data.checked_add(layout.bits as u64)?, image_bytes(&header)?)?;
            return BitmapPattern::from_pal_dib(&header, &indices, &bits);
        }
    }
    let info = read_info(data, None)?;
    if !info.header.is_valid(false) { return None; }
    let address = data.checked_add(info.header.info_layout(info.size, usage).bits as u64)?;
    let source = read_bits(address, image_bytes(&info.header)?)?;
    BitmapPattern::from_dib(&info.header, usage, &info.table, info.masks, &source)
}

fn get_dibits(dc: u64, bitmap: u64, start: u32, lines: u32, bits: u64, info: u64, usage: u32) -> u64 {
    let (Ok(_), Ok(bitmap)) = (u32::try_from(dc), u32::try_from(bitmap)) else { return 0; };
    if usage > ipc::win32_gdi::DIB_PAL_COLORS { return 0; }
    let Some(request) = read_info(info, None) else { return 0; };
    let size_image = match ipc::win32_gdi::dib_readback(&request.header, start, lines, bits != 0) {
        None => return 0,
        // No depth and no destination: the bitmap's own shape.
        Some(ipc::win32_gdi::DibReadback::Shape) => {
            let Ok(header) = crate::nt_gdi::with_gdi(|state| state.dib_query_header(bitmap)) else { return 0; };
            let mut bytes = [0u8; INFO_HEADER_BYTES as usize];
            let Some(len) = header.write_query(request.size, &mut bytes) else { return 0; };
            if uaccess::copy_to_user(info, &bytes[..len]).is_err() { return 0; }
            return header.height.unsigned_abs() as u64;
        }
        Some(ipc::win32_gdi::DibReadback::Size { size_image }) => Err(size_image),
        Some(ipc::win32_gdi::DibReadback::Rows { size_image }) => Ok(size_image),
    };
    // The object's own colour information, never the caller's, converts the
    // rows; it reaches the caller's block with or without a destination.
    let Ok(colors) = crate::nt_gdi::with_gdi(|state| state.dib_readback_colors(bitmap, &request.header, usage)) else { return 0; };
    let size_image = match size_image {
        Err(size_image) => return u64::from(write_colors(info, &request, &colors) && write_size(info, request.size, size_image)),
        Ok(size_image) => size_image,
    };
    let table = colors.table.as_deref().unwrap_or(&request.table);
    let masks = colors.masks.unwrap_or(request.masks);
    let requested = request.header.readback_lines(start, lines);
    let Some(len) = ipc::win32_gdi::dib_band_bytes(&request.header, requested) else { return 0; };
    if len > ipc::win32_gdi::MAX_BITMAP_BYTES as usize { return 0; }
    let mut out = Vec::new();
    if out.try_reserve(len).is_err() { return 0; }
    out.resize(len, 0);
    let Ok(rows) = crate::nt_gdi::with_gdi(|state| state.take_dib_rows(bitmap, &request.header, table,
        masks, &mut out, start, lines)) else { return 0; };
    // The band includes padding even when no source rows intersect it.
    if uaccess::copy_to_user(bits, &out).is_err() { return 0; }
    if !write_colors(info, &request, &colors) || !write_size(info, request.size, size_image) { return 0; }
    u64::from(rows)
}

/// Hand the read-back colour information to the caller's block: a table after
/// the header, in the entry width the header shape uses, or three channel
/// masks at the info header's end, which a core header has no room for.
/// # C: O(table)
fn write_colors(info: u64, request: &Info, colors: &ipc::win32_gdi::ReadbackColors) -> bool {
    if let Some(table) = &colors.table {
        let core = request.size == CORE_HEADER_BYTES;
        let width = if core { RGBTRIPLE_BYTES } else { RGBQUAD_BYTES };
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(table.len() * width).is_err() { return false; }
        for entry in table {
            bytes.extend_from_slice(&[entry.blue, entry.green, entry.red]);
            if !core { bytes.push(0); }
        }
        let at = request.header.info_layout(request.size, DIB_RGB_COLORS).table as u64;
        let Some(address) = info.checked_add(at) else { return false; };
        if uaccess::copy_to_user(address, &bytes).is_err() { return false; }
    }
    if let Some(masks) = colors.masks {
        if request.size == CORE_HEADER_BYTES { return true; }
        let mut bytes = [0u8; BITFIELD_BYTES];
        for (index, mask) in masks.iter().enumerate() { bytes[index * 4..index * 4 + 4].copy_from_slice(&mask.to_le_bytes()); }
        let Some(address) = info.checked_add(INFO_HEADER_BYTES as u64) else { return false; };
        if uaccess::copy_to_user(address, &bytes).is_err() { return false; }
    }
    true
}

/// A read-back with a depth rewrites the caller header's colour count and image
/// size; a core header has neither field. # C: O(1)
fn write_size(address: u64, header_size: u32, size_image: u32) -> bool {
    if header_size == CORE_HEADER_BYTES { return true; }
    uaccess::put_user_u32(address + INFO_CLR_USED_OFFSET, 0).is_ok()
        && uaccess::put_user_u32(address + INFO_SIZE_IMAGE_OFFSET, size_image).is_ok()
}

fn set_dibits_to_device(dc: u64, dst: Rect, src_x: i32, src_y: i32, start: u32, lines: u32, bits: u64, info: u64, usage: u32) -> u64 {
    let Ok(handle) = u32::try_from(dc) else { return 0; };
    if bits == 0 { return 0; }
    let Some(request) = write_info(info, dc, usage, false) else { return 0; };
    if lines == 0 { return 0; }
    let rect = ipc::win32_gdi::BltCoords { x: src_x, y: src_y, width: dst.width, height: dst.height };
    let Ok(raster) = crate::nt_gdi::raster_dc(dc) else { return 0; };
    let (header, source_rect, reported) = match request.header.device_band(rect, start, lines) {
        ipc::win32_gdi::DeviceBand::Empty(answer) => return u64::from(answer),
        ipc::win32_gdi::DeviceBand::Copy { header, source, reported } => (header, source, reported),
    };
    let Some((x, y)) = raster.map.device_origin(dst.x, dst.y, dst.width) else { return 0; };
    let target = ipc::win32_gdi::BltCoords { x, y, width: dst.width, height: dst.height };
    let Some(transfer) = read_transfer(&header, bits) else { return 0; };
    let (rows, header, written) = match &transfer {
        Transfer::Rows(rows) => (&rows[..], &header, None),
        Transfer::Runs(image) => (&image.bits[..], &image.header, Some(&image.written[..])),
    };
    let result = crate::nt_gdi::with_gdi(|state| state.draw_dib(handle, target, source_rect, header, &request.table,
        request.masks, rows, 0, header.height.unsigned_abs(), SRCCOPY, raster.colors, ipc::win32_gdi::COLORONCOLOR, written));
    if result.is_ok() { u64::from(reported) } else { 0 }
}

fn stretch_dibits(dc: u64, dst: Rect, src: Rect, bits: u64, info: u64, usage: u32, code: u32) -> u64 {
    let Ok(handle) = u32::try_from(dc) else { return 0; };
    if usage > ipc::win32_gdi::DIB_PAL_INDICES { return 0; }
    let Some(request) = read_source_info(info, dc, usage) else { return 0; };
    let Some(transfer) = read_transfer(&request.header, bits) else { return 0; };
    let (header, source, coverage) = match &transfer {
        Transfer::Rows(rows) => (request.header, &rows[..], None),
        Transfer::Runs(image) => (image.header, &image.bits[..], Some(&image.written[..])),
    };
    let Ok(raster) = crate::nt_gdi::raster_dc(dc) else { return 0; };
    let source_rect = ipc::win32_gdi::BltCoords { x: src.x, y: src.y, width: src.width, height: src.height };
    // The destination is logical in the context; the image's own rows are not.
    let Some(target) = raster.map.rect(ipc::win32_gdi::BltCoords { x: dst.x, y: dst.y, width: dst.width, height: dst.height }, code) else { return 0; };
    let code = code & !ipc::win32_gdi::NOMIRRORBITMAP;
    // Only an unstretched SRCCOPY from the image origin leaves the pixels a
    // run-length stream never wrote untouched.
    let from_origin = source_rect.x == 0 && source_rect.y == 0 && source_rect.width == target.width && source_rect.height == target.height;
    let written = coverage.filter(|_| from_origin && code == SRCCOPY);
    let Some((target, source_rect, answer)) = ipc::win32_gdi::stretch_dib_geometry(target, source_rect,
        header.width, header.height, code) else { return 0; };
    let image = ipc::win32_gdi::DibImage::new(&header, &request.table, request.masks, source);
    match crate::nt_gdi::with_gdi(|state| state.stretch_dib_image(handle, target, source_rect, image,
        code, raster.colors, raster.mode, written)) { Ok(()) => answer as u32 as u64, Err(_) => 0 }
}
