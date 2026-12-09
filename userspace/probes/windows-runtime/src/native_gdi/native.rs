use syscall::nt_native_gdi as abi;
#[path = "font_height.rs"]
pub(super) mod font_height;

/// Register the native text callback after native NTDLL/factory
/// attachment. The font list is built on first use, once the runtime has
/// published the process's code pages. # C: O(1)
pub fn install(peb: u64) -> Result<(), String> {
    super::codepage::set_peb(peb);
    let (entry, ret) = super::platform::entries();
    // SAFETY: callback entries stay mapped for process lifetime; kernel validates ABI/version.
    let result = unsafe { libc::syscall(syscall::nt::NtService::QueryVirtualMemory.entry() as libc::c_long,
        abi::REGISTER, entry, abi::INFO_CLASS, ret, abi::VERSION as u64, 0u64) };
    if result == 0 { Ok(()) } else { Err(format!("native GDI registration failed: {result:#x}")) }
}

pub(super) unsafe fn callback(pointer: *const abi::TextRequest) -> u64 {
    if pointer.is_null() { return 0; }
    // Every answer is 0 on failure; the kernel maps it to the operation's own
    // failure value.
    let failure = 0;
    std::panic::catch_unwind(|| {
        // SAFETY: both callback variants begin with the same initialized version/size prefix.
        let size = unsafe { pointer.cast::<u32>().add(1).read_unaligned() };
        if size as usize == std::mem::size_of::<abi::QueryRequest>() {
            // SAFETY: query size identifies the complete kernel-copied query record.
            return unsafe { super::query::callback(pointer.cast()) };
        }
        if size as usize == std::mem::size_of::<abi::MeasureRequest>() {
            // SAFETY: kernel copied the complete measurement variant selected by its ABI size.
            return unsafe { super::measure::callback(pointer.cast()) };
        }
        if size as usize != std::mem::size_of::<abi::TextRequest>() { return failure; }
        // SAFETY: kernel callback copied the fixed header into this Task's user stack.
        let request = unsafe { pointer.read_unaligned() };
        if !request.valid() { return 0; }
        let Some(realized) = super::select::realize(request.height, request.width, request.weight, request.italic, &request.face) else { return 0; };
        let font = &realized.font;
        // SAFETY: kernel validates count and rewrites both aligned pointers to its complete stack copy.
        let text = if request.count == 0 { &[] } else { unsafe { std::slice::from_raw_parts(request.text as *const u16, request.count as usize) } };
        let advances = if request.advances == 0 { None } else {
            // SAFETY: non-null advances points at count copied, i32-aligned elements.
            Some(unsafe { std::slice::from_raw_parts(request.advances as *const i32, request.advance_count()) })
        };
        super::render::draw(font, &request, text, advances, &mut super::render::NativeSink).map_or(failure, abi::text_answer)
    }).unwrap_or(failure)
}


/// Hosted test access to the realizations every callback uses: the face
/// a size-only request selects in the test font list.
#[cfg(test)]
pub(super) fn prepare_fonts() -> Result<(), String> {
    if super::registry::faces().is_empty() { Err("no test font installed".into()) } else { Ok(()) }
}

#[cfg(test)]
pub(super) fn selected_font(height: i32, weight: i32, italic: u32) -> Option<std::sync::Arc<super::select::Realized>> {
    selected_font_with_width(height, 0, weight, italic)
}

#[cfg(test)]
pub(super) fn selected_font_with_width(height: i32, width: i32, weight: i32, italic: u32) -> Option<std::sync::Arc<super::select::Realized>> {
    super::select::realize(height, width, weight, italic, &abi::LogicalFace::NONE)
}

#[cfg(test)]
pub(super) fn selected_bytes(weight: i32, italic: u32) -> Option<std::sync::Arc<super::face_bytes::FaceBytes>> {
    selected_font(16, weight, italic).map(|realized| std::sync::Arc::clone(&realized.face.bytes))
}
