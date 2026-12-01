use alloc::vec::Vec;
use syscall::nt_native_gdi as abi;

/// Snapshot inputs and preserve the query's DWORD failure domain. # C: O(count)
pub(crate) fn begin_query(request: abi::QueryRequest) -> u64 {
    let failure = request.failure();
    begin_query_checked(request).unwrap_or(failure)
}

/// The same query, `None` when the backend could not be entered at all.
/// # C: O(count) plus backend
pub(crate) fn begin_query_checked(request: abi::QueryRequest) -> Option<u64> {
    if !request.valid() { return None; }
    let head = core::mem::size_of::<abi::QueryRequest>();
    let input = if request.input == 0 { 0 } else { request.count as usize * 2 };
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(head + input).is_err() { return None; }
    bytes.resize(head + input, 0);
    if input != 0 && uaccess::copy_from_user(&mut bytes[head..], request.input).is_err() { return None; }
    run(request, &mut bytes, head)
}

/// Enter the backend with a query whose payload is `bytes` (header first,
/// `request.input` data after `head`), then finish it in the kernel. `Some`
/// is the operation's answer, its failure value when the backend refused;
/// `None` when the backend could not be entered. # C: O(payload) plus backend
pub(super) fn run(mut request: abi::QueryRequest, bytes: &mut [u8], head: usize) -> Option<u64> {
    let caller = request;
    let has_input = request.input != 0;
    let output = super::context::launch_checked(bytes, |payload, bytes| {
        if has_input { request.input = payload + head as u64; }
        // SAFETY: QueryRequest is a fully initialized integer-only repr(C) record without padding.
        bytes[..head].copy_from_slice(unsafe { core::slice::from_raw_parts((&request as *const abi::QueryRequest).cast(), head) });
    });
    Some(match output? { 0 => caller.failure(), at => finish(&caller, at).unwrap_or(caller.failure()) })
}

/// Validate the backend's answer for the caller's own request and copy it to
/// the caller's buffers, or into kernel state for a kernel-sunk query.
/// `Some(result)` on success. # C: O(answer bytes)
fn finish(req: &abi::QueryRequest, output: u64) -> Option<u64> {
    let req = *req;
    let mut out = [0u8; core::mem::size_of::<abi::QueryOutput>()];
    if uaccess::copy_from_user(&mut out, output).is_err() { return None; }
    // SAFETY: full initialized byte copy covers the integer-only query result record.
    let out = unsafe { out.as_ptr().cast::<abi::QueryOutput>().read_unaligned() };
    if !req.accepts(&out) { return None; }
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(out.length as usize).is_err() { return None; }
    bytes.resize(out.length as usize, 0);
    if out.length != 0 && uaccess::copy_from_user(&mut bytes, out.data).is_err() { return None; }
    // A kind the kernel itself consumes writes no caller buffer: its answer
    // is retained here.
    if abi::kernel_sunk(req.kind) { return super::menu_cells::publish(&req, &bytes).then_some(out.result as u64); }
    let prefix = abi::aux_prefix(&req) as usize;
    if out.length as usize >= prefix && prefix != 0
        && uaccess::copy_to_user(req.aux, &bytes[..prefix]).is_err() { return None; }
    let body = &bytes[prefix.min(bytes.len())..];
    if !body.is_empty() && uaccess::copy_to_user(req.output, body).is_err() { return None; }
    Some(out.result as u64)
}
