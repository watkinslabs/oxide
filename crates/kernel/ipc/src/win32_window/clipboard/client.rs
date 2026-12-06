//! The client half of a clipboard read: the per-process handle cache in front
//! of the store, and the render loop that asks a synthesizer or the owner to
//! produce a delayed format before reading it again.
use alloc::vec::Vec;
use super::{CachedFormat, ClientCache, ClipboardError, GetReply, WindowId};

/// What one read needs from the rest of the system. The store request runs
/// under the store lock; the render steps run with no lock held and may
/// re-enter the read for another format.
pub trait ClipboardHost {
    /// One store get-data request; bytes go to `out`.
    fn get(&mut self, format: u32, render: bool, cached: Option<u32>, capacity: u64, out: &mut Vec<u8>) -> (Result<(), ClipboardError>, GetReply);
    /// Run `f` on the calling process's cache.
    fn cache<R>(&mut self, f: impl FnOnce(&mut ClientCache) -> R) -> R;
    /// Ask the client to derive `format` from `from` and store it.
    fn render_synthesized(&mut self, format: u32, from: u32);
    /// Ask the owner window to render `format` (WM_RENDERFORMAT).
    fn render_format(&mut self, owner: WindowId, format: u32);
}

/// How a read ends.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum GetOutcome {
    /// The cached handle is still current: answer it.
    Handle(u64),
    /// Data-only read: the bytes are the answer.
    Bytes,
    /// The bytes must be unmarshaled into a handle and recorded at `seqno`.
    Unmarshal { seqno: u32 },
    /// The caller's buffer is too small; retry with `size`.
    Overflow { size: u64 },
    Failed(ClipboardError),
    /// Nothing to answer: the format has no data and nobody can render it.
    Empty,
}

/// Read one format the way the client half reads it. `out` holds the bytes
/// for `Bytes` and `Unmarshal`; the second value is the stored size the
/// caller reports back. # C: O(render rounds * (N_formats + N_bytes)) plus the renders
pub fn read<H: ClipboardHost>(host: &mut H, format: u32, data_only: bool, capacity: u64, out: &mut Vec<u8>) -> (GetOutcome, u64) {
    let mut render = true;
    loop {
        let cache = if data_only { None } else { host.cache(|cache| cache.lookup(format)) };
        let cached = cache.filter(|entry| entry.handle != 0).map(|entry| entry.seqno);
        out.clear();
        let (status, reply) = host.get(format, render, cached, capacity, out);
        let size = reply.total;
        if status.is_ok() && size != 0 {
            if let Some(entry) = cache {
                if entry.handle != 0 && reply.seqno == entry.seqno { return (GetOutcome::Handle(entry.handle), size); }
                host.cache(|cache| cache.retire(format));
            }
            if data_only { return (GetOutcome::Bytes, size); }
            host.cache(|cache| { let _ = cache.replace(format, Some(CachedFormat { format, seqno: reply.seqno, handle: 0 })); });
            return (GetOutcome::Unmarshal { seqno: reply.seqno }, size);
        }
        match status {
            Err(ClipboardError::BufferOverflow) => return (GetOutcome::Overflow { size }, size),
            Err(error) => return (GetOutcome::Failed(error), size),
            Ok(()) => {}
        }
        if !render { return (GetOutcome::Empty, size); }
        render = false;
        if reply.from != 0 { host.render_synthesized(format, reply.from); continue; }
        match reply.owner {
            Some(owner) => host.render_format(owner, format),
            None => return (GetOutcome::Empty, size),
        }
    }
}
