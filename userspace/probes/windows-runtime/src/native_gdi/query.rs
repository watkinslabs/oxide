use syscall::nt_native_gdi as abi;
use windows_gdi::RasterFont;

pub(super) fn execute(font: &RasterFont, bytes: &[u8], request: &abi::QueryRequest, input: &[u16]) -> Option<(u32, Vec<u8>)> {
    if !request.valid() || (request.input != 0 && input.len() != request.count as usize) { return None; }
    match request.kind {
        abi::QUERY_SYSTEM_METRIC => Some((super::nonclient::system_metric(input, request.first)?, Vec::new())),
        abi::QUERY_NONCLIENT => Some((1, super::nonclient::normalize(input, request.capacity)?)),
        abi::QUERY_CHARSET => {
            let signature = super::resource::signature(bytes)?;
            Some((0, if request.output == 0 { Vec::new() } else { signature.to_vec() }))
        }
        abi::QUERY_DATA => super::resource::font_data(bytes, request.table, request.offset, request.capacity, request.output != 0),
        abi::QUERY_GLYPHS => {
            let default = super::resource::default_character(bytes)?;
            let glyphs = font.glyph_indices(input, default, request.flags & 1 != 0);
            Some((request.count, glyphs.iter().flat_map(|g| g.to_le_bytes()).collect()))
        }
        abi::QUERY_ABC => {
            let values = if request.input == 0 { (0..request.count).map(|i| (request.first + i) as u16).collect::<Vec<_>>() } else { input.to_vec() };
            let mut output = Vec::with_capacity(values.len() * 12);
            for value in values {
                let glyph = if request.flags & abi::ABC_INDICES != 0 { value } else { font.glyph_indices(&[value], 0, false)[0] };
                let abc = font.glyph_abc(glyph).ok()?;
                for value in abc {
                    if request.flags & abi::ABC_INTEGER != 0 { output.extend_from_slice(&value.to_le_bytes()); }
                    else { output.extend_from_slice(&(value as f32).to_le_bytes()); }
                }
            }
            Some((1, output))
        }
        abi::QUERY_MENU_CELLS => {
            // The face's own cell height, then one advance per character of
            // the printable block, in the sub-pixel units the kernel sums.
            let metrics = font.text_metrics_w(request.weight, request.italic).ok()?;
            let height = i32::from_le_bytes(metrics[0..4].try_into().ok()?);
            let mut output = Vec::with_capacity(abi::MENU_CELL_BYTES as usize);
            output.extend_from_slice(&height.to_le_bytes());
            for index in 0..abi::MENU_CELL_COUNT {
                let character = char::from_u32(abi::MENU_CELL_FIRST + index)?;
                output.extend_from_slice(&font.scaled_advance(character, abi::MENU_CELL_SCALE).to_le_bytes());
            }
            Some((1, output))
        }
        abi::QUERY_OUTLINE => {
            let mut output = super::outline::metrics(font, bytes, request.weight, request.italic)?;
            if request.output == 0 { Some((output.len() as u32, Vec::new())) }
            else { output.truncate(request.capacity as usize); Some((output.len() as u32, output)) }
        }
        _ => super::family::execute(font, bytes, request, input),
    }
}

thread_local! {
    /// The last answer and its data, kept alive until the next callback so the
    /// waiting kernel call can read them after this callback returns.
    static ANSWER: std::cell::RefCell<Option<(abi::QueryOutput, Vec<u8>)>> = const { std::cell::RefCell::new(None) };
}

/// Run one query and answer with the address of the output record, or 0.
pub(super) unsafe fn callback(pointer: *const abi::QueryRequest) -> u64 {
    // SAFETY: native entry selects the fully copied fixed-size query header by its ABI size.
    let request = unsafe { pointer.read_unaligned() };
    if !request.valid() { return 0; }
    let Some(font) = super::native::selected_font_with_width(request.height, request.width, request.weight, request.italic) else { return 0; };
    let Some(bytes) = super::native::selected_bytes(request.weight, request.italic) else { return 0; };
    let input = if request.input == 0 || request.count == 0 { &[] } else {
        // SAFETY: kernel copied bounded WORD input onto this Task's aligned callback stack.
        unsafe { std::slice::from_raw_parts(request.input as *const u16, request.count as usize) }
    };
    let Some((result, data)) = execute(&font, bytes, &request, input) else { return 0; };
    // The data keeps its heap buffer when it moves into the slot.
    let output = abi::QueryOutput { result, length: data.len() as u32, data: data.as_ptr() as u64, reserved: 0 };
    if !request.accepts(&output) { return 0; }
    ANSWER.with(|slot| {
        let mut slot = slot.borrow_mut();
        let answer = slot.insert((output, data));
        &answer.0 as *const abi::QueryOutput as u64
    })
}
