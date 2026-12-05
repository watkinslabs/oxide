// Which pages of one image view are pages of the image's file.
//
// A view page whose bytes are exactly one page of the file is mapped from that
// file page, privately: every process mapping the image shares the file's
// cached page until it writes, when the write takes a private copy. Every other
// page is private from the start: the headers page when the first section's
// raw data shares it, a section's boundary page whose file page continues into
// the next section, a zero tail, a span whose raw offset is not page-aligned,
// and any page a kernel-applied fixup (relocation, slot) changed. The decision
// compares the view's own bytes against the file's, so it is exact for any
// fixup the caller applied first.
use alloc::vec::Vec;
use crate::image_view::{SpanProt, ViewSpan, PAGE_BYTES};
use crate::parser::Error;

/// Where one run of view pages comes from.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PageSource {
    /// The file's pages from this page-aligned offset on.
    File(u64),
    /// Bytes only this view's mapping holds.
    Private,
}

/// Consecutive view pages with one protection and one source.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ViewRun { pub rva: u32, pub len: u32, pub prot: SpanProt, pub source: PageSource }

const PAGE: usize = PAGE_BYTES as usize;
/// Protection of a view page no span claims (`map_view` maps the extent readable).
const UNCLAIMED: SpanProt = SpanProt { read: true, write: false, exec: false };

/// The protection one view page carries: the last span over it, else readable.
/// # C: O(N_spans)
fn page_prot(spans: &[ViewSpan], rva: u32) -> SpanProt {
    spans.iter().rev().find(|span| rva >= span.rva && rva - span.rva < span.size).map_or(UNCLAIMED, |span| span.prot)
}

/// The page-aligned file offset whose page could stand for the view page at
/// `rva`: the page starts inside a span's file bytes at a congruent offset.
/// # C: O(N_spans)
fn file_page(spans: &[ViewSpan], rva: u32) -> Option<u64> {
    let span = spans.iter().rev().find(|span| rva >= span.rva && rva - span.rva < span.size)?;
    let delta = rva - span.rva;
    if span.file_offset % PAGE_BYTES != 0 || delta >= span.file_bytes { return None; }
    Some(span.file_offset as u64 + delta as u64)
}

/// Whether `view` holds exactly the file's page at `off` (bytes past either
/// end read as zero). # C: O(PAGE)
fn same_page(view: &[u8], raw: &[u8], off: u64) -> bool {
    let file = usize::try_from(off).ok().and_then(|off| raw.get(off..)).unwrap_or(&[]);
    (0..PAGE).all(|at| view.get(at).copied().unwrap_or(0) == file.get(at).copied().unwrap_or(0))
}

/// Divide the view `view` (laid out, with every fixup applied) into runs of
/// file-backed and private pages. `raw` is the file the image was read from.
/// Spans must start on a page. # C: O(SizeOfImage + pages * N_spans)
pub fn view_runs(view: &[u8], spans: &[ViewSpan], raw: &[u8]) -> Result<Vec<ViewRun>, Error> {
    if spans.iter().any(|span| span.rva % PAGE_BYTES != 0) { return Err(Error::Einval); }
    let pages = view.len().div_ceil(PAGE);
    let mut runs: Vec<ViewRun> = Vec::new();
    for page in 0..pages {
        let rva = u32::try_from(page * PAGE).map_err(|_| Error::Einval)?;
        let bytes = &view[page * PAGE..view.len().min((page + 1) * PAGE)];
        let prot = page_prot(spans, rva);
        let source = match file_page(spans, rva) {
            Some(off) if same_page(bytes, raw, off) => PageSource::File(off),
            _ => PageSource::Private,
        };
        if let Some(last) = runs.last_mut() {
            let follows = match (last.source, source) {
                (PageSource::Private, PageSource::Private) => true,
                (PageSource::File(start), PageSource::File(off)) => start + last.len as u64 == off,
                _ => false,
            };
            if follows && last.prot == prot { last.len += PAGE_BYTES; continue; }
        }
        runs.try_reserve(1).map_err(|_| Error::Einval)?;
        runs.push(ViewRun { rva, len: PAGE_BYTES, prot, source });
    }
    Ok(runs)
}

/// Fill `dst` with the view bytes from `rva` on: each span's file bytes
/// through `read(file_offset, buf)`, which must fill `buf` whole, and zero
/// everywhere else. # C: O(len + N_spans)
pub fn fill_view<F: FnMut(u64, &mut [u8]) -> Result<(), Error>>(spans: &[ViewSpan], rva: u32, dst: &mut [u8], mut read: F)
    -> Result<(), Error> {
    dst.fill(0);
    let start = rva as u64;
    let end = start + dst.len() as u64;
    for span in spans {
        let lo = (span.rva as u64).max(start);
        let hi = (span.rva as u64 + span.file_bytes as u64).min(end);
        if lo >= hi { continue; }
        let off = span.file_offset as u64 + (lo - span.rva as u64);
        read(off, &mut dst[(lo - start) as usize..(hi - start) as usize])?;
    }
    Ok(())
}
