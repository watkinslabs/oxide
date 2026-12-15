use alloc::vec::Vec;
use ipc::win32_gdi::FontSpace;
use syscall::nt_native_gdi as abi;

const ERROR_INVALID_PARAMETER: u64 = 87;
const ERROR_INSUFFICIENT_BUFFER: u64 = 122;

fn report_file_info_error(error: u64) {
    let _ = crate::nt_rtl::set_last_win32_error(error);
}

/// Snapshot inputs and preserve the query's DWORD failure domain, for a
/// font realized in `space`: the request already carries device sizes and
/// the answer returns to logical units.
/// # C: O(count) plus backend
pub(crate) fn begin_query_in(request: abi::QueryRequest, space: FontSpace) -> u64 {
    let failure = request.failure();
    begin_checked(request, space).unwrap_or(failure)
}

/// The same query, `None` when the backend could not be entered at all.
/// # C: O(count) plus backend
pub(crate) fn begin_query_checked(request: abi::QueryRequest) -> Option<u64> {
    begin_checked(request, FontSpace::IDENTITY)
}

fn begin_checked(request: abi::QueryRequest, space: FontSpace) -> Option<u64> {
    if !request.valid() { super::query_trace::refused(&request, b"valid"); return None; }
    let head = core::mem::size_of::<abi::QueryRequest>();
    let input = if request.input == 0 { 0 } else { request.count as usize * 2 };
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(head + input).is_err() { return None; }
    bytes.resize(head + input, 0);
    if input != 0 && uaccess::copy_from_user(&mut bytes[head..], request.input).is_err() { super::query_trace::refused(&request, b"input"); return None; }
    run_in(request, &mut bytes, head, space)
}

/// Enter the backend with a query whose payload is `bytes` (header first,
/// `request.input` data after `head`), then finish it in the kernel. `Some`
/// is the operation's answer, its failure value when the backend refused;
/// `None` when the backend could not be entered. # C: O(payload) plus backend
pub(super) fn run(request: abi::QueryRequest, bytes: &mut [u8], head: usize) -> Option<u64> {
    run_in(request, bytes, head, FontSpace::IDENTITY)
}

fn run_in(mut request: abi::QueryRequest, bytes: &mut [u8], head: usize, space: FontSpace) -> Option<u64> {
    let caller = request;
    let len = bytes.len();
    let output = super::context::launch_checked(bytes, |payload, bytes| {
        request = request.placed(payload, head, len);
        // SAFETY: QueryRequest is a fully initialized integer-only repr(C) record without padding.
        bytes[..head].copy_from_slice(unsafe { core::slice::from_raw_parts((&request as *const abi::QueryRequest).cast(), head) });
    });
    let Some(output) = output else { super::query_trace::refused(&caller, b"enter"); return None; };
    Some(match output {
        0 => {
            super::query_trace::refused(&caller, b"backend");
            if caller.kind == abi::QUERY_FONT_FILE_INFO { report_file_info_error(ERROR_INVALID_PARAMETER); }
            if caller.kind == abi::QUERY_FONT_FILE_DATA { report_file_info_error(ERROR_INVALID_PARAMETER); }
            caller.failure()
        }
        at => match finish(&caller, at, space) {
            Some(result) => {
                if caller.kind == abi::QUERY_FONT_FILE_INFO && result == 0 {
                    report_file_info_error(ERROR_INSUFFICIENT_BUFFER);
                }
                if caller.kind == abi::QUERY_FONT_FILE_DATA && result == 0 {
                    report_file_info_error(ERROR_INVALID_PARAMETER);
                }
                result
            }
            None => {
                super::query_trace::refused(&caller, b"finish");
                if caller.kind == abi::QUERY_FONT_FILE_INFO { report_file_info_error(ERROR_INVALID_PARAMETER); }
                if caller.kind == abi::QUERY_FONT_FILE_DATA { report_file_info_error(ERROR_INVALID_PARAMETER); }
                caller.failure()
            }
        },
    })
}

/// Validate the backend's answer for the caller's own request and copy it to
/// the caller's buffers, or into kernel state for a kernel-sunk query.
/// `Some(result)` on success. # C: O(answer bytes)
fn finish(req: &abi::QueryRequest, output: u64, space: FontSpace) -> Option<u64> {
    let req = *req;
    let mut out = [0u8; core::mem::size_of::<abi::QueryOutput>()];
    if uaccess::copy_from_user(&mut out, output).is_err() { return None; }
    // SAFETY: full initialized byte copy covers the integer-only query result record.
    let out = unsafe { out.as_ptr().cast::<abi::QueryOutput>().read_unaligned() };
    if !req.accepts(&out) {
        super::query_trace::refused(&req, b"accept");
        if super::query_trace::tracing(req.kind) { super::query_trace::answer(out.result, out.length); }
        return None;
    }
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(out.length as usize).is_err() { return None; }
    bytes.resize(out.length as usize, 0);
    if out.length != 0 && uaccess::copy_from_user(&mut bytes, out.data).is_err() { return None; }
    // A kind the kernel itself consumes writes no caller buffer: its answer
    // is retained here.
    if abi::kernel_sunk(req.kind) { return super::face::publish(&req, &bytes).then_some(out.result as u64); }
    let prefix = abi::aux_prefix(&req) as usize;
    let len = bytes.len();
    if out.length as usize >= prefix && prefix != 0
        && uaccess::copy_to_user(req.aux, &bytes[..prefix]).is_err() { super::query_trace::refused(&req, b"aux-copy"); return None; }
    let body = &mut bytes[prefix.min(len)..];
    if space != FontSpace::IDENTITY {
        abi::to_logical(&req, body, |width| space.width_to_logical(width), space.logical_x as f32);
    }
    if !body.is_empty() && uaccess::copy_to_user(req.output, body).is_err() { super::query_trace::refused(&req, b"body-copy"); return None; }
    Some(out.result as u64)
}

/// Ask the registered font backend for one native glyph outline into kernel-owned
/// buffers. The callback still sees a normal user payload; the request never
/// exposes the caller's pointers. # C: O(outline bytes)
pub(crate) fn glyph_outline(mut request: abi::QueryRequest, mat2: [u16; abi::MAT2_WORDS as usize], capacity: u32)
    -> Option<(Vec<u8>, [u8; abi::GLYPH_METRICS_BYTES as usize])> {
    request.capacity = capacity;
    request.input = 0;
    request.output = 0;
    request.aux = 0;
    request.aux_bytes = abi::GLYPH_METRICS_BYTES;
    let head = core::mem::size_of::<abi::QueryRequest>();
    let input_bytes = abi::MAT2_WORDS as usize * 2;
    let aux = abi::GLYPH_METRICS_BYTES as usize;
    let mut payload = Vec::new();
    payload.try_reserve_exact(head + input_bytes + aux + capacity as usize).ok()?;
    payload.resize(head + input_bytes + aux + capacity as usize, 0);
    for (index, word) in mat2.iter().enumerate() {
        payload[head + index * 2..head + index * 2 + 2].copy_from_slice(&word.to_le_bytes());
    }
    let mut placed = request;
    let output = super::context::launch_checked(&mut payload, |address, bytes| {
        placed.input = address + head as u64;
        placed.aux = address + (head + input_bytes) as u64;
        placed.output = address + (head + input_bytes + aux) as u64;
        bytes[..head].copy_from_slice(unsafe { core::slice::from_raw_parts((&placed as *const abi::QueryRequest).cast(), head) });
    })?;
    if output == 0 { return None; }
    let mut raw = [0u8; core::mem::size_of::<abi::QueryOutput>()];
    uaccess::copy_from_user(&mut raw, output).ok()?;
    let answer = unsafe { raw.as_ptr().cast::<abi::QueryOutput>().read_unaligned() };
    if !placed.accepts(&answer) || answer.length < abi::GLYPH_METRICS_BYTES { return None; }
    finish(&placed, output, FontSpace::IDENTITY)?;
    let mut metrics = [0u8; abi::GLYPH_METRICS_BYTES as usize];
    uaccess::copy_from_user(&mut metrics, placed.aux).ok()?;
    let body_len = answer.length as usize - abi::GLYPH_METRICS_BYTES as usize;
    let mut body = Vec::new();
    body.try_reserve_exact(body_len).ok()?;
    body.resize(body_len, 0);
    if body_len != 0 { uaccess::copy_from_user(&mut body, placed.output).ok()?; }
    Some((body, metrics))
}
