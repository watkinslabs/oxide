// Image-attributed section objects: the bytes one image section holds, and the
// image-shaped view a map of it produces.
//
// A data section is the file laid out flat. An image section is not: its
// extent is the image's own, every section of the image occupies its own
// relative address inside it, each carries the protection its characteristics
// ask for, and a section's tail past its file bytes is zero-filled address
// space the image legitimately uses. A view that could not be placed at the
// image's preferred base is reported, not refused, because reporting it is
// what lets the loader relocate (`pe::apply_relocations`).
use alloc::sync::Arc;
use hal::UserVirtAddr;
use vmm::{AddressSpace, MmapError, MmapPlacement, VmaBacking, VmaFileRef, VmaFlags, VmaProt};

/// Why a view was not mapped: the range was taken, memory ran out, or the
/// image's own layout (relocations, slots, span protections) was refused.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ViewError { Exists, NoMemory, Layout }

impl From<MmapError> for ViewError {
    fn from(error: MmapError) -> Self { if error == MmapError::Exists { Self::Exists } else { Self::NoMemory } }
}

/// Process-start fixups of a view the kernel itself enters (`31e§3`): the
/// image is relocated to wherever the view landed and each `(rva, value)`
/// slot is written after relocation. A view a process maps for itself
/// carries none; its own loader relocates it.
pub struct ViewFixups<'a> { pub parsed: &'a pe::Image<'a>, pub slots: &'a [(u32, u64)] }

/// Map one view of an image section into `as_`: the one image-mapping path
/// for `NtMapViewOfSection` and for the executable and runtime module a
/// process starts with. Every span lands at its relative address with its own
/// protection and the whole view is one allocation whose origin is its base.
/// Without fixups the section's shared bytes back the view; with them the
/// view gets its own relocated, slot-filled copy. # C: O(SizeOfImage)
pub fn map_view(as_: &AddressSpace, image: &pe::ImageSection, placement: MmapPlacement,
    view_file: Option<VmaFileRef>, fixups: Option<ViewFixups<'_>>) -> Result<UserVirtAddr, ViewError> {
    let len = image.size();
    let (placement, data) = match fixups {
        None => (placement, Arc::clone(&image.bytes)),
        Some(fixups) => {
            // The base is chosen first: relocation needs it, and the copy is
            // laid out for exactly that address.
            let base = as_.mmap_with_may_at(placement, len, VmaProt::READ, VmaProt::READ,
                VmaFlags::PRIVATE, VmaBacking::Anonymous)?;
            let _ = crate::nt_unmap::unmap_range(as_, base, len);
            let mut bytes = alloc::vec::Vec::new();
            bytes.try_reserve_exact(len).map_err(|_| ViewError::NoMemory)?;
            bytes.extend_from_slice(&image.bytes);
            pe::apply_relocations(&mut bytes, fixups.parsed, base.as_u64()).map_err(|_| ViewError::Layout)?;
            for &(rva, value) in fixups.slots {
                let start = rva as usize;
                let slot = start.checked_add(8).and_then(|end| bytes.get_mut(start..end)).ok_or(ViewError::Layout)?;
                slot.copy_from_slice(&value.to_le_bytes());
            }
            (MmapPlacement::FixedNoReplace(base), as_.stash_bytes(bytes.into_boxed_slice()))
        }
    };
    let widest = span_protection(image.max_prot()) | VmaProt::WRITE;
    let mapped = as_.mmap_with_may_at_file(placement, len, VmaProt::READ, widest,
        VmaFlags::PRIVATE | VmaFlags::NT_SECTION_VIEW | VmaFlags::NT_IMAGE_VIEW,
        VmaBacking::KernelBytes { data, off: 0 }, view_file)?;
    if !as_.set_mapping_origin(mapped) {
        let _ = crate::nt_unmap::unmap_range(as_, mapped, len);
        return Err(ViewError::NoMemory);
    }
    if protect_view(as_, mapped, &image.spans).is_err() {
        let _ = crate::nt_unmap::unmap_range(as_, mapped, len);
        return Err(ViewError::Layout);
    }
    Ok(mapped)
}

/// Install each span's own protection over a mapped image view. # C: O(N_spans)
pub fn protect_view(as_: &AddressSpace, base: UserVirtAddr, spans: &[pe::ViewSpan]) -> Result<(), pe::Error> {
    for span in spans {
        if span.size == 0 { continue; }
        let start = base.as_u64().checked_add(span.rva as u64).ok_or(pe::Error::Einval)?;
        let start = UserVirtAddr::new(start).ok_or(pe::Error::Einval)?;
        as_.mprotect(start, span.size as usize, span_protection(span.prot)).map_err(|_| pe::Error::Einval)?;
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
/// to its base, `slots` filled). Imports stay as the file carries them; the
/// runtime loader binds them. # C: O(SizeOfImage + N_slots)
pub fn map_start_image(blob: &[u8], as_: &AddressSpace, slots: &[(u32, u64)], view_file: Option<VmaFileRef>)
    -> Result<crate::pe_loader::PeLoadedImage, pe::Error> {
    let parsed = pe::parse(blob)?;
    // Malformed TLS must leave no view behind.
    crate::pe_loader::validate_tls_directory(&parsed)?;
    let _tls_callbacks = parsed.tls_callback_rvas()?;
    let section = pe::image_section(blob, blob.len() as u64)?;
    let placement = MmapPlacement::Advisory(UserVirtAddr::new(parsed.image_base));
    let base = map_view(as_, &section, placement, view_file, Some(ViewFixups { parsed: &parsed, slots }))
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
