// Image-attributed section views: the one image-mapping path.
//
// A data section is the file laid out flat. An image section is not: its
// extent is the image's own, every section of the image occupies its own
// relative address inside it, each carries the protection its characteristics
// ask for, and a section's tail past its file bytes is zero-filled address
// space the image legitimately uses. A view that could not be placed at the
// image's preferred base is reported, not refused, because reporting it is
// what lets the loader relocate (`pe::apply_relocations`).
//
// A view page that is exactly a page of the image's file maps that page
// privately (`pe::image_pages`): every process mapping the image shares the
// file's cached page until it writes, and the write takes a private copy. The
// view's other pages, including every page a start fixup changed, are private
// bytes from the start.
use alloc::{sync::Arc, vec::Vec};
use hal::UserVirtAddr;
use pe::{PageSource, ViewRun};
use vmm::{AddressSpace, FileBacking, MmapError, MmapPlacement, VmaBacking, VmaFileRef, VmaFlags, VmaProt, ViewPiece};

const PAGE: usize = hal::PAGE_SIZE_BYTES as usize;

/// Why a view was not mapped: the range was taken, memory ran out, or the
/// image's own layout (relocations, slots, span protections) was refused.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ViewError { Exists, NoMemory, Layout }

impl From<MmapError> for ViewError {
    fn from(error: MmapError) -> Self { if error == MmapError::Exists { Self::Exists } else { Self::NoMemory } }
}

/// Process-start fixups of a view the kernel itself enters (`31e§3`): the
/// image is relocated to wherever the view landed and each `(rva, value)`
/// slot is written after relocation. `raw` is the file the image was read
/// from. A view a process maps for itself carries none; its own loader
/// relocates it.
#[derive(Clone, Copy)]
pub struct ViewFixups<'a> { pub raw: &'a [u8], pub parsed: &'a pe::Image<'a>, pub slots: &'a [(u32, u64)] }

/// Map one view of an image section into `as_`: the one image-mapping path
/// for `NtMapViewOfSection` and for the executable and runtime module a
/// process starts with. Every span lands at its relative address with its own
/// protection and the whole view is one allocation whose origin is its base.
/// `file` is the file the image's bytes are; its pages back every view page
/// that is one of them. Without fixups the section's page plan applies and its
/// private pages are read from `file`; with them the view is laid out, fixed
/// up, and planned against `raw`. # C: O(SizeOfImage)
pub fn map_view(as_: &AddressSpace, image: &pe::ImageSection, placement: MmapPlacement,
    file: Option<&Arc<dyn FileBacking>>, view_file: Option<VmaFileRef>, fixups: Option<ViewFixups<'_>>)
    -> Result<UserVirtAddr, ViewError> {
    let len = image.size().checked_next_multiple_of(PAGE).ok_or(ViewError::Layout)?;
    let (placement, view, runs) = match fixups {
        None => (placement, None, image.runs.clone()),
        Some(fixups) => {
            // The base is chosen first: relocation needs it, and the private
            // pages are laid out for exactly that address.
            let base = as_.mmap_with_may_at(placement, len, VmaProt::READ, VmaProt::READ,
                VmaFlags::PRIVATE, VmaBacking::Anonymous)?;
            let _ = crate::nt_unmap::unmap_range(as_, base, len);
            let view = fixed_up_view(fixups, base.as_u64())?;
            let runs = pe::view_runs(&view, &image.spans, fixups.raw).map_err(|_| ViewError::Layout)?;
            (MmapPlacement::FixedNoReplace(base), Some(view), runs)
        }
    };
    let mut pieces = Vec::new();
    pieces.try_reserve_exact(runs.len()).map_err(|_| ViewError::NoMemory)?;
    for run in &runs {
        let backing = match (run.source, file) {
            (PageSource::File(off), Some(file)) => VmaBacking::File { backing: Arc::clone(file), off },
            _ => VmaBacking::KernelBytes { data: private_bytes(image, run, view.as_deref(), file)?, off: 0 },
        };
        pieces.push(ViewPiece { off: run.rva as usize, len: run.len as usize, prot: span_protection(run.prot), backing });
    }
    let widest = span_protection(image.max_prot()) | VmaProt::WRITE;
    Ok(as_.mmap_view(placement, len, &pieces, widest,
        VmaFlags::PRIVATE | VmaFlags::NT_SECTION_VIEW | VmaFlags::NT_IMAGE_VIEW, view_file)?)
}

/// The view laid out from `raw`, relocated to `base`, every slot written.
/// # C: O(SizeOfImage + N_slots)
fn fixed_up_view(fixups: ViewFixups<'_>, base: u64) -> Result<Vec<u8>, ViewError> {
    let mut view = pe::materialize_view(fixups.parsed).map_err(|_| ViewError::Layout)?;
    pe::apply_relocations(&mut view, fixups.parsed, base).map_err(|_| ViewError::Layout)?;
    for &(rva, value) in fixups.slots {
        let start = rva as usize;
        let slot = start.checked_add(8).and_then(|end| view.get_mut(start..end)).ok_or(ViewError::Layout)?;
        slot.copy_from_slice(&value.to_le_bytes());
    }
    Ok(view)
}

/// One private run's bytes, trailing zeroes dropped (a kernel-bytes mapping
/// zero-fills past its data): from the fixed-up view when there is one, else
/// read from the image's file. # C: O(run)
fn private_bytes(image: &pe::ImageSection, run: &ViewRun, view: Option<&[u8]>, file: Option<&Arc<dyn FileBacking>>)
    -> Result<Arc<[u8]>, ViewError> {
    let start = run.rva as usize;
    let end = (start + run.len as usize).min(image.size());
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(end - start).map_err(|_| ViewError::NoMemory)?;
    match (view, file) {
        (Some(view), _) => bytes.extend_from_slice(view.get(start..end).ok_or(ViewError::Layout)?),
        (None, Some(file)) => {
            bytes.resize(end - start, 0);
            pe::fill_view(&image.spans, run.rva, &mut bytes, |off, dst| read_exact(file, off, dst))
                .map_err(|_| ViewError::Layout)?;
        }
        (None, None) => return Err(ViewError::Layout),
    }
    let used = bytes.iter().rposition(|byte| *byte != 0).map_or(0, |at| at + 1);
    bytes.truncate(used);
    Ok(Arc::from(bytes.into_boxed_slice()))
}

fn read_exact(file: &Arc<dyn FileBacking>, mut off: u64, mut dst: &mut [u8]) -> Result<(), pe::Error> {
    while !dst.is_empty() {
        let read = file.read_at(off, dst).map_err(|_| pe::Error::Einval)?;
        if read == 0 { return Err(pe::Error::Einval); }
        off += read as u64;
        dst = &mut dst[read..];
    }
    Ok(())
}

/// The address-space protection one view span's characteristics ask for. # C: O(1)
pub fn span_protection(prot: pe::SpanProt) -> VmaProt {
    let mut out = VmaProt::empty();
    if prot.read { out |= VmaProt::READ; }
    if prot.write { out |= VmaProt::WRITE; }
    if prot.exec { out |= VmaProt::EXEC; }
    out
}

/// Map the executable or the runtime module a process starts with: an image
/// section of `blob`, one view through `map_view` with start fixups (relocated
/// to its base, `slots` filled). `file` is the file `blob` was read from.
/// Imports stay as the file carries them; the runtime loader binds them.
/// # C: O(SizeOfImage + N_slots)
pub fn map_start_image(blob: &[u8], as_: &AddressSpace, slots: &[(u32, u64)], file: Option<&Arc<dyn FileBacking>>,
    view_file: Option<VmaFileRef>) -> Result<crate::pe_loader::PeLoadedImage, pe::Error> {
    let parsed = pe::parse(blob)?;
    // Malformed TLS must leave no view behind.
    crate::pe_loader::validate_tls_directory(&parsed)?;
    let _tls_callbacks = parsed.tls_callback_rvas()?;
    // The start view plans its own pages after its fixups.
    let section = pe::image_layout(blob, blob.len() as u64)?;
    let placement = MmapPlacement::Advisory(UserVirtAddr::new(parsed.image_base));
    let base = map_view(as_, &section, placement, file, view_file, Some(ViewFixups { raw: blob, parsed: &parsed, slots }))
        .map_err(|_| pe::Error::Einval)?;
    let unmap = |error| { let _ = crate::nt_unmap::unmap_range(as_, base, section.size()); error };
    let entry = base.as_u64().checked_add(parsed.entry_rva as u64).and_then(UserVirtAddr::new).ok_or_else(|| unmap(pe::Error::Einval))?;
    // The transfer address must be executable code, not merely in range.
    if !crate::pe_loader::executable_entry(as_, entry) { return Err(unmap(pe::Error::Einval)); }
    let exception = parsed.directories[pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    let tls = parsed.directories[pe::IMAGE_DIRECTORY_ENTRY_TLS];
    Ok(crate::pe_loader::PeLoadedImage { base: base.as_u64(), preferred_base: parsed.image_base, entry,
        size: parsed.size_of_image, exception_directory: (exception.rva, exception.size), tls_directory: (tls.rva, tls.size) })
}

#[cfg(test)] #[path = "tests/nt_image_section.rs"] mod tests;
