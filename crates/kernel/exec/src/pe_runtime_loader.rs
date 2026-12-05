//! The user-mode loader handover.
//!
//! The kernel maps exactly two images — the executable and the runtime module
//! — builds the process and thread blocks, and enters the runtime's own
//! initialization thunk with a context describing the thread the process is to
//! start on. The runtime loads the rest of the module graph, binds every
//! import, creates the process heap, and resumes on that context. Nothing here
//! walks the graph: that is the point.
//!
//! The context is built on the initial thread stack and the thread enters
//! with the stack pointer just below it. That placement is load-bearing, not
//! cosmetic: the thunk's thread-start path rounds the pointer it is given down
//! to a page and zeroes a fixed extent below it, running on that extent as its
//! own stack, so the record must sit on a mapping that extends that far below
//! it. `startup_stack` owns the arithmetic.

use hal::UserVirtAddr;
use pe::nt_context;
use vmm::AddressSpace;

use crate::pe_loader::{ExecutionPersonality, PeEntryState, PeLoadedImage};
use crate::process_env;

#[path = "pe_runtime_loader/startup_stack.rs"]
pub mod startup_stack;

/// The runtime module every NT process enters through.
pub const RUNTIME_MODULE: &[u8] = b"ntdll.dll";
/// The runtime's initialization entry, which the module publishes by name.
pub const RUNTIME_INIT_ENTRY: &[u8] = b"LdrInitializeThunk";
/// The runtime's thread-start routine: calls the thread's entry, then exits
/// the thread with its result.
pub const RUNTIME_THREAD_START: &[u8] = b"RtlUserThreadStart";
/// Data the runtime module exports for the kernel side to fill in: the two
/// dispatcher pointers it calls through and the identity of the Unix-call
/// table. The module publishes the slots and reads them; it never writes
/// them, so an unfilled slot is a call through a null pointer.
pub const RUNTIME_SLOT_NAMES: [&[u8]; 3] =
    [b"__wine_syscall_dispatcher", b"__wine_unix_call_dispatcher", b"__wine_unixlib_handle"];
/// Windows paths the two mapped modules are published under.
const RUNTIME_PATH: &str = "C:\\Windows\\System32\\ntdll.dll";

/// A process handed over to its own runtime loader.
pub struct RuntimeHandover {
    pub image: PeLoadedImage,
    pub runtime: PeLoadedImage,
    pub environment: process_env::NtProcessEnvironment,
    pub entry: PeEntryState,
    /// Value the initialization thunk reads from the first argument register.
    pub context: UserVirtAddr,
    /// The record itself, for the caller that materialises it in the address
    /// space being built. Placement is decided here; the write needs a
    /// populated foreign mapping, which only the kernel target can do.
    pub context_image: alloc::boxed::Box<[u8; nt_context::CONTEXT_BYTES]>,
    pub startup: crate::pe_startup::PeStartupTransaction,
    /// The entries every thread of the process starts through.
    pub thread_start: nt_context::RuntimeThreadStart,
}

impl RuntimeHandover {
    /// The loaded process, in the shape every launch path consumes. The
    /// handover builds no kernel-side initializer list: attaching the module
    /// graph is the runtime's own work.
    /// # C: O(1)
    pub fn into_process(self) -> crate::pe_loader::PeProcess {
        crate::pe_loader::PeProcess {
            image: self.image, environment: self.environment, entry: self.entry,
            startup: self.startup, initializers: alloc::vec::Vec::new(), initializer_trampoline: None,
            thread_start: Some(self.thread_start),
        }
    }
}

/// The files the image and the runtime module were opened as, recorded on
/// their module records for the debug events that name them, and the files
/// whose pages their bytes are (a runtime-marked file lays out another file's
/// bytes), which back the start views.
#[derive(Clone, Default)]
pub struct ImageFiles {
    pub image: Option<vfs::FileRef>, pub runtime: Option<vfs::FileRef>,
    pub image_pages: Option<alloc::sync::Arc<dyn vmm::FileBacking>>, pub runtime_pages: Option<alloc::sync::Arc<dyn vmm::FileBacking>>,
}

/// Map the executable and the runtime module, publish the process blocks, and
/// return the entry state that enters the runtime's initialization thunk. The
/// ring-3 selector pair comes from the caller because the resume path checks
/// the startup record against the selectors this kernel's return frames run
/// on; the loader has no business naming them itself.
/// # C: O(image bytes + runtime bytes)
pub fn load(blob: &[u8], runtime_blob: &[u8], as_: &AddressSpace,
    input: &process_env::EnvironmentInput<'_>, params: &process_env::NtProcessParameters<'_>,
    stack_base: u64, stack_top: u64, selectors: nt_context::UserSelectors, files: ImageFiles)
    -> Result<RuntimeHandover, pe::Error> {
    // The module's own service numbering, before anything is mapped.
    let runtime_parsed = pe::parse(runtime_blob)?;
    let _ = crate::nt_ordinals::install_from_image(&runtime_parsed);

    // The runtime support region is mapped before either image so the module
    // can be published with its data slots already pointing at real code.
    let support = crate::pe_loader::nt_support::map_and_publish(as_)?;
    let slots = runtime_slots(&runtime_parsed, &support)?;

    // Both start images map through the one image-section view path
    // `NtMapViewOfSection` uses (`31e§3`).
    let image = crate::nt_image_section::map_start_image(blob, as_, &[], files.image_pages.as_ref(), None)?;
    let runtime = crate::nt_image_section::map_start_image(runtime_blob, as_, &slots, files.runtime_pages.as_ref(), None)?;
    let thread_start = runtime_thread_start(&runtime_parsed, runtime.base)?;
    let init = UserVirtAddr::new(thread_start.init_thunk).ok_or(pe::Error::Einval)?;
    // Publish both mapped images in the address space's PE registry. It is the
    // only record of where PE text lives, and the syscall router reads it to
    // tell a service stub's ordinal from a Linux call issued by the native
    // text sharing this address space. Unwinding and the image-view queries
    // read the same registry; a handover that published nothing left every one
    // of them blind.
    register_runtime_images(as_, blob, &image, runtime_blob, &runtime, files)?;

    let mut environment_input = input.clone();
    environment_input.image_base = image.base;
    environment_input.image_size = image.size;
    let modules = [
        process_env::NtModuleInput { base: image.base, entry: image.entry.as_u64(), size: image.size,
            full_name: input.image_path, base_name: base_name(input.image_path) },
        process_env::NtModuleInput { base: runtime.base, entry: runtime.entry.as_u64(), size: runtime.size,
            full_name: RUNTIME_PATH, base_name: "ntdll.dll" },
    ];
    let environment = process_env::build_for_runtime_loader(&environment_input, &modules,
        params, stack_base, stack_top, as_)?;

    let entry_state = crate::pe_loader::initial_entry_state_with_environment(&image, stack_top, &environment)?;
    // The initial thread starts like every other: the thread-start routine
    // calls the image entry with the process block as its argument.
    let started = startup_stack::thread_entry(thread_start, image.entry.as_u64(), environment.peb.as_u64(),
        stack_base, stack_top, selectors).ok_or(pe::Error::Einval)?;
    let context = UserVirtAddr::new(started.context).ok_or(pe::Error::Einval)?;
    let context_image = started.image;
    let rsp = UserVirtAddr::new(started.stack_pointer).ok_or(pe::Error::Einval)?;
    let entry = PeEntryState { rip: init, rsp, rcx: context.as_u64(),
        gs_base: entry_state.gs_base, personality: ExecutionPersonality::Nt };
    // The record is published the way every other process block is: content
    // supplied at map time. Writing it into the address space being built
    // would need that space's page tables to be the active ones, which they
    // are not until the exec commits, and a child's never are.
    publish_startup_context(as_, started.context, &context_image)?;
    let startup = crate::pe_startup::PeStartupTransaction::begin_with_transfer(as_, &image, &environment,
        stack_base, stack_top, &entry, init)?;
    Ok(RuntimeHandover { image, runtime, environment, entry, context, context_image, startup, thread_start })
}

/// Register the two kernel-mapped images of a runtime handover.
/// # C: O(PE metadata + export tables)
fn register_runtime_images(as_: &AddressSpace, blob: &[u8], image: &PeLoadedImage,
    runtime_blob: &[u8], runtime: &PeLoadedImage, files: ImageFiles) -> Result<(), pe::Error>
{
    let parsed = [pe::parse(blob)?, pe::parse(runtime_blob)?];
    let images = [image, runtime];
    let files = [files.image, files.runtime];
    let mut modules = alloc::vec::Vec::new();
    for ((image, parsed), file) in images.iter().zip(&parsed).zip(files) {
        modules.push(crate::pe_modules::PeRuntimeModule {
            base: image.base, size: image.size,
            exception_rva: image.exception_directory.0, exception_size: image.exception_directory.1,
            exception_functions: parsed.exception_functions()?,
            file: file.map(crate::pe_modules::ImageFile),
        });
    }
    crate::pe_modules::register(as_, &modules);
    for (image, parsed) in images.iter().zip(&parsed) {
        if let Some(rvas) = parsed.export_rvas()? { crate::pe_modules::register_exports(as_, image.base, rvas); }
    }
    Ok(())
}

/// Map the pages the startup record occupies, carrying the record itself, over
/// the stack range it was placed in. The rest of the stack stays anonymous, so
/// the extent the runtime scrubs before it resumes is ordinary stack.
/// # C: O(record pages)
fn publish_startup_context(as_: &AddressSpace, context: u64,
    image: &[u8; nt_context::CONTEXT_BYTES]) -> Result<(), pe::Error>
{
    let page = hal::PAGE_SIZE_BYTES;
    let first = context & !(page - 1);
    let last = context.checked_add(nt_context::CONTEXT_BYTES as u64).ok_or(pe::Error::Einval)?;
    let end = last.checked_add(page - 1).ok_or(pe::Error::Einval)? & !(page - 1);
    let bytes = end.checked_sub(first).ok_or(pe::Error::Einval)? as usize;
    let offset = context.checked_sub(first).ok_or(pe::Error::Einval)? as usize;
    let mut data = alloc::vec![0u8; bytes];
    data.get_mut(offset..offset + nt_context::CONTEXT_BYTES).ok_or(pe::Error::Einval)?.copy_from_slice(image);
    let at = UserVirtAddr::new(first).ok_or(pe::Error::Einval)?;
    as_.mmap(Some(at), bytes, vmm::VmaProt::READ | vmm::VmaProt::WRITE, vmm::VmaFlags::PRIVATE,
        vmm::VmaBacking::KernelBytes { data: alloc::sync::Arc::from(data.into_boxed_slice()), off: 0 }, true)
        .map_err(|_| pe::Error::Einval)?;
    Ok(())
}

/// Pair each runtime-owned data slot with the support-region address it must
/// hold. A module missing any of the three cannot be entered: its own
/// initialisation would call through a slot nothing ever writes.
/// # C: O(N_slots * export names)
pub fn runtime_slots(parsed: &pe::Image<'_>, support: &crate::pe_loader::nt_support::NtRuntimeSupport)
    -> Result<[(u32, u64); RUNTIME_SLOT_NAMES.len()], pe::Error>
{
    let values = [support.wine_dispatcher, support.wine_unix_dispatcher, syscall::nt::WINE_UNIXLIB_HANDLE];
    let mut slots = [(0u32, 0u64); RUNTIME_SLOT_NAMES.len()];
    for (index, name) in RUNTIME_SLOT_NAMES.iter().enumerate() {
        let thunk = pe::ImportThunk::Name { hint: 0, name };
        let rva = parsed.export_rva(&thunk)?.ok_or(pe::Error::Unsupported)?;
        slots[index] = (rva, values[index]);
    }
    Ok(slots)
}

/// Resolve the runtime's initialization entry to a mapped user address.
/// # C: O(export names)
pub fn runtime_init_entry(parsed: &pe::Image<'_>, base: u64) -> Result<UserVirtAddr, pe::Error> {
    runtime_entry(parsed, base, RUNTIME_INIT_ENTRY)
}

/// Resolve both thread-start entries of a runtime mapped at `base`. A module
/// missing either cannot start a thread. # C: O(export names)
pub fn runtime_thread_start(parsed: &pe::Image<'_>, base: u64) -> Result<nt_context::RuntimeThreadStart, pe::Error> {
    Ok(nt_context::RuntimeThreadStart {
        init_thunk: runtime_entry(parsed, base, RUNTIME_INIT_ENTRY)?.as_u64(),
        start_routine: runtime_entry(parsed, base, RUNTIME_THREAD_START)?.as_u64(),
    })
}

fn runtime_entry(parsed: &pe::Image<'_>, base: u64, name: &[u8]) -> Result<UserVirtAddr, pe::Error> {
    let thunk = pe::ImportThunk::Name { hint: 0, name };
    let rva = parsed.executable_export_rva(&thunk)?.ok_or(pe::Error::Unsupported)?;
    UserVirtAddr::new(base.checked_add(rva as u64).ok_or(pe::Error::Einval)?).ok_or(pe::Error::Einval)
}


fn base_name(path: &str) -> &str { path.rsplit(['\\', '/']).next().unwrap_or(path) }

#[cfg(test)]
#[path = "pe_runtime_loader/tests.rs"]
mod tests;
