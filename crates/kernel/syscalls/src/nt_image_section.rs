//! Glue between an NT section handle and the image owners: the PE crate lays
//! the image out, `elf_load::nt_image_section` installs the view's
//! protections, and `sched::nt_object` owns the section object. What lives
//! here is only the handle, file and address-space plumbing between them; the
//! decisions are in `nt_section_image`.
#![cfg(target_os = "oxide-kernel")]
use alloc::{sync::Arc, vec::Vec};
use crate::nt_section_image as decide;

const READ_CHUNK_BYTES: usize = 0x1_0000;

/// Build an image-attributed section object over one file handle, which
/// must carry `file_access` (`nt_section_file::section_file`). The image laid
/// out is the file's or, per `nt_builtin_image`, the runtime module of the
/// same name from the directory `unixlib` derives; the section keeps that
/// file, whose pages every view maps, and the image's layout, never its bytes.
/// The section claims image mapping on the file, refusing later writers while
/// it lives; a view claims the file whose pages it maps, so a marked file
/// laid out as a runtime module is writable once its section closes, and the
/// runtime module is not writable while a view maps it. # C: O(file size)
pub(crate) fn create(table: &sched::nt_object::NtHandleTable, file: u32, file_access: u32, requested: u64, flags: u32,
    unixlib: Option<&elf::UnixlibSearch>) -> Result<Arc<sched::nt_object::NtObject>, u64> {
    let file = crate::nt_section_file::section_file(table, file, file_access)?;
    let size = vfs::generic_fillattr(file.inode(), &vfs::IDENTITY).size as u64;
    if size == 0 { return Err(decide::STATUS_INVALID_FILE_FOR_SECTION); }
    let blob = read_file(&image_pages_status(&file)?, size).ok_or(decide::STATUS_INVALID_FILE_FOR_SECTION)?;
    let (blob, source) = select_image_bytes(blob, &file, &file.dentry().absolute_path(), unixlib, false)?;
    let image = pe::image_section(&blob, size).map_err(|_| decide::STATUS_INVALID_IMAGE_FORMAT)?;
    decide::image_section_size(requested, image.size() as u64)?;
    let claim = crate::nt_section_file::claim(&file, flags, file_access)?;
    let pages_claim = if Arc::ptr_eq(source.inode(), file.inode()) { None }
        else { Some(crate::nt_section_file::claim(&source, flags, file_access)?) };
    Ok(table.new_image_section(Arc::new(image), file, image_pages_status(&source)?, flags, Some(claim), pages_claim))
}

/// The backing an image view maps `file`'s pages through. # C: O(1)
pub(crate) fn image_pages(file: &vfs::FileRef) -> Result<Arc<dyn vmm::FileBacking>, vfs::VfsError> {
    crate::mmap_file::InodeFileBacking::new(file.clone(), file.dentry().absolute_path())
        .map(|b| b as Arc<dyn vmm::FileBacking>)
}

/// [`image_pages`] with its failure as an NT status. # C: O(1)
fn image_pages_status(file: &vfs::FileRef) -> Result<Arc<dyn vmm::FileBacking>, u64> {
    image_pages(file).map_err(|e| crate::nt_file_policy::status_from_errno(crate::namei_common::errno_from_vfs(e)))
}

/// Map one image section's view into the current address space, placing every
/// span at its own relative address under its own protection. Returns the
/// status the view carries: a view away from the preferred base is reported,
/// not refused. # C: O(SizeOfImage)
pub(crate) fn map_view(mm: &vmm::AddressSpace, image: &pe::ImageSection, pages: Option<Arc<dyn vmm::FileBacking>>,
    requested: Option<hal::UserVirtAddr>, view_file: Option<vmm::VmaFileRef>, file: Option<vfs::FileRef>, executable: bool)
    -> Result<(hal::UserVirtAddr, usize, u64), u64> {
    let len = image.size();
    let placement = match requested {
        Some(address) => vmm::MmapPlacement::FixedNoReplace(address),
        None => vmm::MmapPlacement::AdvisoryAligned {
            hint: hal::UserVirtAddr::new(image.preferred_base), align: elf_load::nt_memory::ALLOCATION_GRANULARITY,
        },
    };
    // The one image-view path (`31e§3`); a process's own loader relocates.
    let mapped = match elf_load::nt_image_section::map_view(mm, image, placement, pages.as_ref(), view_file, None) {
        Ok(mapped) => mapped,
        Err(elf_load::nt_image_section::ViewError::Exists) => return Err(crate::nt_dispatch::STATUS_CONFLICTING_ADDRESSES),
        Err(elf_load::nt_image_section::ViewError::NoMemory) => return Err(crate::nt_dispatch::STATUS_NO_MEMORY),
        Err(elf_load::nt_image_section::ViewError::Layout) => return Err(decide::STATUS_INVALID_IMAGE_FORMAT),
    };
    // The view is mapped PE text. Publish its extent in the address space's PE
    // registry: the syscall router reads it to tell this module's service
    // stubs from the native code sharing the address space, and the image-view
    // queries answer from the same records.
    elf_load::pe_modules::append(mm, elf_load::pe_modules::PeRuntimeModule {
        base: mapped.as_u64(), size: len as u32,
        exception_rva: 0, exception_size: 0, exception_functions: Vec::new(),
        file: file.map(elf_load::pe_modules::ImageFile) });
    Ok((mapped, len, decide::map_view_status(image.at_preferred_base(mapped.as_u64()), image.information.machine, executable)))
}

/// Apply the builtin substitution to one image file's bytes, by the calling
/// process's configured load order for the module (`main_image`: the file is
/// a new process's main image): the bytes laid out and, for a runtime
/// module, the file they are. # C: O(runtime module bytes)
pub(crate) fn select_image(blob: Vec<u8>, unix_path: &[u8], unixlib: Option<&elf::UnixlibSearch>, main_image: bool)
    -> Result<(Vec<u8>, Option<vfs::FileRef>), u64> {
    let windows = core::str::from_utf8(unix_path).ok().and_then(crate::nt_path::render_windows_path);
    let dll_dir = unixlib.map(|search| crate::nt_builtin_image::runtime_dll_dir(search.module_dir()));
    let configured = if dll_dir.is_some() { crate::nt_registry::load_order::configured(unix_path) } else { None };
    // A runtime module is opened first and read through that open file, so
    // the bytes laid out are the bytes of the file the views map.
    let selected = crate::nt_builtin_image::select(&blob, windows.as_deref().map(str::as_bytes), unix_path, dll_dir.as_deref(), configured, main_image,
        |path| {
            let path = core::str::from_utf8(path).ok()?;
            let vp = crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, path, vfs::LookupFlags::default()).ok()?;
            let opened = crate::execve_common::image_file(&vp).ok()?;
            Some((crate::pathresolve::read_exec_inode(vp.inode()).ok()?, opened))
        })?;
    Ok(match selected {
        crate::nt_builtin_image::Selected::File => (blob, None),
        crate::nt_builtin_image::Selected::Runtime(module, opened) => (module, Some(opened)),
    })
}

/// `select_image` over the open `file` the bytes were read from: the bytes
/// laid out and the file they are. # C: O(runtime module bytes)
pub(crate) fn select_image_bytes(blob: Vec<u8>, file: &vfs::FileRef, unix_path: &[u8], unixlib: Option<&elf::UnixlibSearch>,
    main_image: bool) -> Result<(Vec<u8>, vfs::FileRef), u64> {
    let (blob, opened) = select_image(blob, unix_path, unixlib, main_image)?;
    Ok((blob, opened.unwrap_or_else(|| file.clone())))
}

fn read_file(backing: &Arc<dyn vmm::FileBacking>, size: u64) -> Option<Vec<u8>> {
    let len = usize::try_from(size).ok()?;
    let mut blob = Vec::new();
    blob.try_reserve_exact(len).ok()?;
    blob.resize(len, 0);
    let mut at = 0usize;
    while at < len {
        let end = (at + READ_CHUNK_BYTES).min(len);
        let read = backing.read_at(at as u64, &mut blob[at..end]).ok()?;
        if read == 0 { return None; }
        at += read;
    }
    Some(blob)
}
