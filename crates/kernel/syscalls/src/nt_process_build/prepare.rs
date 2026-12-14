//! Prepare one NT process image without publishing a task (`31e§2`): a
//! private address space, the executable and runtime module mapped through
//! the image-view path, the process blocks, and the native side staged to run
//! first. Exec commits it in place; a child build wraps it in a new task.

use alloc::{format, vec, vec::Vec};
use hal::MmuOps;

pub struct PreparedPeProcess {
    pub mm: alloc::sync::Arc<vmm::AddressSpace>,
    pub stack: hal::UserVirtAddr,
    pub stack_top: u64,
    pub process: alloc::boxed::Box<elf_load::pe_loader::PeProcess>,
    pub initial_entry: u64,
    pub initial_stack: u64,
    /// First argument register at entry: the loader handover's startup context.
    pub initial_argument: u64,
}

/// Private PE launch continuation. The mapped image, environment, and
/// single-use startup transaction stay unpublished until the caller has
/// completed every fallible exec/child preparation step. Dropping it is the
/// rollback for a failed launch: the private address space loses its last Arc
/// and the mapped image is never installed in the task. The prepared process
/// is boxed: the desktop launch builds a child from deep inside a window call,
/// and a by-value result reserved its full size in every frame it passed
/// on the way to the image open and inode build below (KI-1391).
pub(crate) struct PeLaunchContinuation { prepared: Option<alloc::boxed::Box<PreparedPeProcess>> }

impl PeLaunchContinuation {
    pub(crate) fn new(prepared: alloc::boxed::Box<PreparedPeProcess>) -> Result<Self, i64> {
        if prepared.process.startup.personality != elf_load::pe_loader::ExecutionPersonality::Nt {
            return Err(-(syscall::errno::Errno::Enoexec.as_i32() as i64));
        }
        Ok(Self { prepared: Some(prepared) })
    }
    pub(crate) fn prepared(&self) -> &PreparedPeProcess { self.prepared.as_ref().expect("launch continuation present") }
    pub(crate) fn startup(&self) -> &elf_load::pe_startup::PeStartupFacts { self.prepared().process.startup.facts() }
    pub(crate) fn take(mut self) -> (alloc::boxed::Box<PreparedPeProcess>, elf_load::pe_startup::PeStartupFacts) {
        let prepared = self.prepared.take().expect("launch continuation present");
        let startup = prepared.process.startup.finish();
        (prepared, startup)
    }
}

#[inline(never)]
fn build_pe_address_space(cur: &sched::Task, stack_bytes: usize, replace_current: bool) -> Result<(alloc::sync::Arc<vmm::AddressSpace>, hal::UserVirtAddr, u64), i64> {
    let root = unsafe { hal_x86_64::mmu_ops::new_user_pml4() }.ok_or_else(|| nomem(b"[WINDOWS-PE-NOMEM] pml4\n"))?;
    let old = unsafe { cur.mm_ref() }.cloned();
    let as_ = match (replace_current, old.as_ref()) {
        (true, Some(old)) => vmm::AddressSpace::new_for_exec(root, old),
        _ => vmm::AddressSpace::new(root),
    }
        .map_err(|_| nomem(b"[WINDOWS-PE-NOMEM] address-space\n"))?;
    pmm::user_as::install_teardown(&as_);
    let rnd = crate::exec_transition::exec_rnd(cur, 0);
    as_.set_mmap_layout(rnd.mmap_base(stack_bytes as u64), true);
    let stack_hint = hal::UserVirtAddr::new(rnd.stack_top().saturating_sub(stack_bytes as u64))
        .ok_or_else(|| nomem(b"[WINDOWS-PE-NOMEM] stack-address\n"))?;
    let stack = as_.mmap_with_may(Some(stack_hint), stack_bytes,
        vmm::VmaProt::READ | vmm::VmaProt::WRITE, vmm::VmaProt::READ | vmm::VmaProt::WRITE,
        vmm::EXEC_STACK_VMA_FLAGS, vmm::VmaBacking::Anonymous, false).map_err(|_| nomem(b"[WINDOWS-PE-NOMEM] stack\n"))?;
    let stack_top = stack.as_u64().checked_add(stack_bytes as u64).ok_or_else(|| nomem(b"[WINDOWS-PE-NOMEM] stack-overflow\n"))?;
    Ok((as_, stack, stack_top))
}

/// What one process start maps and publishes.
pub(crate) struct ImageRequest<'a> {
    /// DOS path the PEB and module list carry.
    pub path: &'a str,
    pub blob: &'a [u8],
    /// The file `blob` was read from, for the debug events that name it.
    pub file: Option<vfs::FileRef>,
    /// The file `blob` is (a runtime-marked file lays out another file's
    /// bytes), whose pages the image view maps.
    pub pages: Option<vfs::FileRef>,
    pub command_line: &'a str,
    pub environment: &'a [&'a str],
    pub params: &'a elf_load::process_env::NtProcessParameters<'a>,
    /// A parentless start: its native side binds the desktop (`31e§6`).
    pub initial: bool,
}

/// Prepare a complete PE process image without publishing a task. Exec uses
/// `replace_current = true`; a child uses `false` and receives a fresh
/// address space. # C: O(image + N_vmas)
pub(crate) fn prepare(cur: &sched::Task, request: ImageRequest<'_>, runtime: &super::runtime::ProcessRuntime, process_id: u32, thread_id: u32, replace_current: bool) -> Result<alloc::boxed::Box<PreparedPeProcess>, i64> {
    let ImageRequest { path, blob, file, pages, command_line, environment, params, initial } = request;
    let catalog = &*runtime.catalog;
    let bootstrap = &*runtime.bootstrap;
    let files = elf_load::pe_runtime_loader::ImageFiles { image: file, runtime: runtime.runtime_file.clone(),
        image_pages: pages.as_ref().map(crate::nt_image_section::image_pages).transpose().map_err(crate::namei_common::errno_from_vfs)?,
        runtime_pages: runtime.runtime_pages.as_ref().map(crate::nt_image_section::image_pages).transpose()
            .map_err(crate::namei_common::errno_from_vfs)? };
    // The initial thread's stack is sized like every other thread's: from the
    // image header's reservation and commit (`thread_stack_size`, whose floor
    // carries the extent the runtime's thread-start path scrubs).
    let enoexec = || -(syscall::errno::Errno::Enoexec.as_i32() as i64);
    let stack_bytes = crate::nt_process_policy::thread_stack_size(0, 0, image_stack(blob))
        .ok_or_else(|| refused(b"stack-size", None))? as usize;
    let (as_, stack, stack_top) = build_pe_address_space(cur, stack_bytes, replace_current)?;
    let input = elf_load::process_env::EnvironmentInput {
        // A native side reads its channels from its inherited Unix
        // environment, never from the Windows block this request carries.
        debug: syscall::nt_unix_environ::debug_spec(Some(&bootstrap.unix_environ), environment),
        image_base: 0, image_size: 0, image_path: path,
        command_line, environment, process_id, thread_id,
        // The process API-set map is the catalog's schema namespace: the same
        // owner every kernel resolver and the launcher consult.
        api_set: catalog.api_set(),
    };
    // The runtime module is the process's loader; a catalog without one has
    // nothing that could load the image.
    let runtime_blob = catalog.load(elf_load::pe_runtime_loader::RUNTIME_MODULE)
        .ok_or_else(|| refused(b"runtime-module-missing", None))?;
    let process = load_with_runtime(blob, runtime_blob, &as_, &input, params, stack.as_u64(), stack_top, files).inspect_err(|_| {
        klog::write_raw(b"[WINDOWS-PE-REFUSED] image=");
        klog::write_raw(path.as_bytes());
        klog::write_raw(b"\n");
    })?;
    let startup = process.startup.facts();
    let rnd = crate::exec_transition::exec_rnd(cur, 0);
    // The runtime's Unix side is opened by the process dynamic loader, the
    // same owner it has on a Unix host: relocation classes that execute a
    // resolver, allocate a thread pointer, or run initializers belong to
    // that loader and to nothing else. The bootstrap image therefore runs
    // before the runtime's initialization thunk and publishes the resolved
    // Unix-call tables; without it the runtime's first table query has no
    // registration to find and the kernel has no way to make one.
    // The native side runs first and enters the runtime with the startup
    // context in the first argument register.
    let (entry, stack_pointer) = prepare_native_bootstrap(&as_, bootstrap, NativeEntry {
        pe_entry: startup.transfer_entry.as_u64(), pe_stack: startup.stack_pointer.as_u64(),
        teb: startup.teb.as_u64(), peb: startup.peb.as_u64(), pe_argument: process.entry.rcx, initial,
        record: process.startup_record.as_ref() }, &rnd, enoexec())?;
    Ok(alloc::boxed::Box::new(PreparedPeProcess { mm: as_, stack, stack_top, initial_entry: entry,
        initial_stack: stack_pointer, initial_argument: process.entry.rcx, process }))
}

/// Map the image and the catalog-staged runtime module; the process enters
/// the runtime's own initialization thunk. The kernel does not walk the module
/// graph, bind an import or publish an export page: that is the runtime's
/// work in user mode. Its own frame (`noinline_for_stack`): the parsed images
/// are dead before the bootstrap load below runs its path through image open
/// and inode build (KI-1391). # C: O(image)
#[inline(never)]
fn load_with_runtime(blob: &[u8], runtime_blob: &[u8], as_: &alloc::sync::Arc<vmm::AddressSpace>,
    input: &elf_load::process_env::EnvironmentInput<'_>, params: &elf_load::process_env::NtProcessParameters<'_>,
    stack: u64, stack_top: u64, files: elf_load::pe_runtime_loader::ImageFiles) -> Result<alloc::boxed::Box<elf_load::pe_loader::PeProcess>, i64> {
    let handover = elf_load::pe_runtime_loader::load(blob, runtime_blob, as_, input, params, stack, stack_top,
        pe::nt_context::UserSelectors { cs: hal_x86_64::USER_CS_SELECTOR as u16, ss: hal_x86_64::USER_SS_SELECTOR as u16 }, files)
        .map_err(|error| refused(b"runtime-handover", Some(error)))?;
    Ok(alloc::boxed::Box::new(handover.into_process()))
}

/// The image header's stack fields; an image that does not parse names none
/// (its load refuses it). # C: O(image headers)
#[inline(never)]
fn image_stack(blob: &[u8]) -> crate::nt_process_policy::ImageStack {
    pe::parse(blob).ok().and_then(|image| pe::image_information(&image, blob.len() as u64).ok())
        .map_or_else(Default::default, |info| crate::nt_process_policy::ImageStack { reserve: info.maximum_stack_size, commit: info.committed_stack_size })
}

/// Where the native side hands over and what it is told about the process.
struct NativeEntry<'a> { pe_entry: u64, pe_stack: u64, teb: u64, peb: u64, pe_argument: u64, initial: bool,
    /// The initial thread's startup record, written into its stack.
    record: Option<&'a elf_load::pe_runtime_loader::startup_stack::StartupRecord> }

/// Variable telling the native side it starts a parentless process.
const INITIAL_PROCESS: &[u8] = b"OXIDE_NT_INITIAL_PROCESS";
/// Variable naming the Unix library the native side attaches first.
const UNIXLIB_ENTRY: &[u8] = b"OXIDE_WINE_UNIXLIB_PATH";
const BOOTSTRAP_STACK_BYTES: usize = 2 * 1024 * 1024;

fn prepare_native_bootstrap(as_: &alloc::sync::Arc<vmm::AddressSpace>, bootstrap: &sched::nt_bootstrap::NtBootstrap,
    entry: NativeEntry, rnd: &aslr::ExecRnd, enoexec: i64) -> Result<(u64, u64), i64> {
    let stack = as_.mmap_with_may(None, BOOTSTRAP_STACK_BYTES,
        vmm::VmaProt::READ | vmm::VmaProt::WRITE, vmm::VmaProt::READ | vmm::VmaProt::WRITE,
        vmm::EXEC_STACK_VMA_FLAGS, vmm::VmaBacking::Anonymous, false).map_err(|_| enoexec)?;
    let stack_top = stack.as_u64().checked_add(BOOTSTRAP_STACK_BYTES as u64).ok_or(enoexec)?;
    let image = match elf_load::load_image(elf_load::Image::embedded(&bootstrap.image), None, as_, rnd) {
        Ok(image) => image,
        Err(error) => {
            log_bootstrap_failure(b"elf-load", error);
            return Err(enoexec);
        }
    };
    populate_native_stack(as_, bootstrap, entry, rnd, enoexec, stack_top, &image)
}

// Keep argument formatting and the initial stack plan out of the interpreter
// path walk. The image is fully mapped before these temporaries are needed.
#[inline(never)]
fn populate_native_stack(as_: &alloc::sync::Arc<vmm::AddressSpace>, bootstrap: &sched::nt_bootstrap::NtBootstrap,
    entry: NativeEntry, rnd: &aslr::ExecRnd, enoexec: i64, stack_top: u64, image: &elf_load::LoadedImage) -> Result<(u64, u64), i64> {
    let NativeEntry { pe_entry, pe_stack, teb, peb, pe_argument, initial, record } = entry;
    let argv_storage = vec![winlayout::NT_HOST.as_bytes().to_vec()];
    // The native side's libc `environ` is the process's Unix environment,
    // never the PEB's Windows block: native libraries read the host names
    // (`XDG_RUNTIME_DIR`, `HOME`, `PATH`) the Windows block renames.
    let (pe_entry, pe_stack, teb, peb, pe_argument) = (format!("0x{pe_entry:x}"), format!("0x{pe_stack:x}"),
        format!("0x{teb:x}"), format!("0x{peb:x}"), format!("0x{pe_argument:x}"));
    let initial_value: &[u8] = if initial { b"1" } else { b"0" };
    let owned: [(&[u8], &[u8]); 7] = [
        (UNIXLIB_ENTRY, winlayout::UNIXLIB_ENTRY.as_bytes()), (INITIAL_PROCESS, initial_value),
        (b"OXIDE_PE_ENTRY", pe_entry.as_bytes()), (b"OXIDE_PE_STACK", pe_stack.as_bytes()),
        // The source-owned Wine adapter uses these canonical Oxide addresses to
        // attach its existing thread_data record before any native constructor
        // calls NtCurrentTeb(). They are bootstrap-only inputs, not a replacement
        // for the kernel's GS/TEB publication.
        (b"OXIDE_NT_TEB", teb.as_bytes()), (b"OXIDE_NT_PEB", peb.as_bytes()),
        // The runtime's initialization thunk reads its startup context from the
        // first integer argument; the bootstrap restores it across the jump.
        (b"OXIDE_PE_ARG", pe_argument.as_bytes()),
    ];
    let Some(env_storage) = syscall::nt_unix_environ::bootstrap_envp(&bootstrap.unix_environ, &owned) else {
        klog::write_raw(b"[WINDOWS-PE-BOOTSTRAP-FAIL] stage=unix-environ\n");
        return Err(enoexec);
    };
    let argv: Vec<&[u8]> = argv_storage.iter().map(|value| value.as_slice()).collect();
    let envp: Vec<&[u8]> = env_storage.iter().map(|value| value.as_slice()).collect();
    let plan = match elf_load::stack::plan_initial_stack(stack_top, BOOTSTRAP_STACK_BYTES as u64, &argv, &envp, winlayout::NT_HOST.as_bytes(), rnd, false) {
        Some(plan) => plan,
        None => {
            klog::write_raw(b"[WINDOWS-PE-BOOTSTRAP-FAIL] stage=stack-plan\n");
            return Err(enoexec);
        }
    };
    let random16 = crate::auxrandom::at_random_bytes();
    // The generic prefault path resolves pages through the active MmuOps root;
    // this task still owns its old Linux mm while the NT replacement is private.
    // Keep the non-sleeping prefault/write interval on the new root and prevent
    // a scheduler switch until the old root is restored.
    let previous_root = hal_x86_64::read_cr3() & !(hal::PAGE_SIZE_BYTES - 1);
    let preempt = sched::preempt::PreemptGuard::new();
    // SAFETY: `as_` is the unpublished replacement with a shared kernel half;
    // preemption is disabled for the explicit-root page population interval.
    unsafe { <hal_x86_64::mmu_ops::X86Mmu as MmuOps>::activate(as_.root_pa()); }
    let prefault = pmm::user_as::prefault_user_range(as_, plan.start(), plan.write_len()).is_ok();
    // The startup record goes into the PE stack's own pages: the stack stays
    // one allocation, which is what a query of a stack address reports.
    let recorded = record.is_none_or(|record| write_startup_record(as_, record));
    let layout = if prefault && recorded {
        elf_load::stack::build_user_stack_in(as_, plan, &argv, &envp, image, &random16,
            winlayout::NT_HOST.as_bytes(), 0, 0, 0, elf_load::stack::AuxCreds::default(), 0)
    } else { None };
    // SAFETY: `previous_root` is the running task's still-owned Linux mm root;
    // it is restored before the preemption guard can schedule another task.
    unsafe { <hal_x86_64::mmu_ops::X86Mmu as MmuOps>::activate(previous_root); }
    drop(preempt);
    if !prefault {
        klog::write_raw(b"[WINDOWS-PE-BOOTSTRAP-FAIL] stage=stack-prefault\n");
        return Err(enoexec);
    }
    if !recorded {
        klog::write_raw(b"[WINDOWS-PE-BOOTSTRAP-FAIL] stage=startup-record\n");
        return Err(enoexec);
    }
    let layout = match layout {
        Some(layout) => layout,
        None => {
            klog::write_raw(b"[WINDOWS-PE-BOOTSTRAP-FAIL] stage=stack-build\n");
            return Err(enoexec);
        }
    };
    Ok((image.user_ip(), layout.sp))
}

/// Populate the record's stack pages and copy the record in. Runs with `as_`
/// active and preemption disabled (`prepare_native_bootstrap`), the only way
/// the population path reaches a space that is not yet the task's own.
/// # C: O(record pages)
fn write_startup_record(as_: &vmm::AddressSpace, record: &elf_load::pe_runtime_loader::startup_stack::StartupRecord) -> bool {
    let bytes = &record.image[..];
    pmm::user_as::prefault_user_range_with_access(as_, record.context, bytes.len() as u64, vmm::FaultAccess::Write).is_ok()
        // SAFETY: the target is the unpublished replacement whose record pages
        // were just populated writable; `bytes` is kernel-owned.
        && unsafe { pmm::user_as::write_foreign_user(as_, record.context, bytes, true) } == bytes.len()
}

fn log_bootstrap_failure(stage: &'static [u8], error: elf_load::LoadError) {
    klog::write_raw(b"[WINDOWS-PE-BOOTSTRAP-FAIL] stage=");
    klog::write_raw(stage);
    klog::write_raw(b" error=");
    klog::write_raw(match error {
        elf_load::LoadError::Enoexec => b"enoexec",
        elf_load::LoadError::Einval => b"einval",
        elf_load::LoadError::Enomem => b"enomem",
    });
    klog::write_raw(b"\n");
}

/// Report why a PE launch was refused before the single image-format status
/// the execution boundary returns erases the distinction. Every refusal
/// leaves the same status; without this line the serial log cannot tell an
/// unloadable image from an incomplete catalog from a failed mapping.
/// # C: O(1)
fn refused(stage: &'static [u8], error: Option<pe::Error>) -> i64 {
    klog::write_raw(b"[WINDOWS-PE-REFUSED] stage=");
    klog::write_raw(stage);
    if let Some(error) = error {
        klog::write_raw(b" error=");
        klog::write_raw(match error {
            pe::Error::Enoexec => b"enoexec".as_slice(),
            pe::Error::Einval => b"einval".as_slice(),
            pe::Error::Unsupported => b"unsupported".as_slice(),
        });
    }
    klog::write_raw(b"\n");
    -(syscall::errno::Errno::Enoexec.as_i32() as i64)
}

pub(super) fn nomem(message: &'static [u8]) -> i64 {
    klog::write_raw(message);
    -(syscall::errno::Errno::Enomem.as_i32() as i64)
}
