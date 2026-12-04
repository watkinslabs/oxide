//! PE task commit for the W1 no-Win32 entry path.

#![cfg(target_os = "oxide-kernel")]

use alloc::string::String;
#[cfg(target_arch = "x86_64")]
use alloc::{format, vec, vec::Vec};

#[cfg(target_arch = "x86_64")]
use hal::MmuOps;
#[cfg(target_arch = "x86_64")]
use hal::CpuOps;
#[cfg(all(target_arch = "x86_64", feature = "debug-faultdiag"))]
use vmm::{VmaBacking, VmaProt};

#[cfg(target_arch = "x86_64")]
pub struct PreparedPeProcess {
    pub mm: alloc::sync::Arc<vmm::AddressSpace>,
    pub stack: hal::UserVirtAddr,
    pub stack_top: u64,
    pub process: elf_load::pe_loader::PeProcess,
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
#[cfg(target_arch = "x86_64")]
pub(crate) struct PeLaunchContinuation { prepared: Option<alloc::boxed::Box<PreparedPeProcess>> }

#[cfg(target_arch = "x86_64")]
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

#[cfg(target_arch = "x86_64")]
struct NtStandardHandles {
    raw: [u64; 3],
    handles: [sched::nt_object::NtHandle; 3],
}

#[cfg(target_arch = "x86_64")]
impl NtStandardHandles {
    fn close(self, table: &sched::nt_object::NtHandleTable) {
        for handle in self.handles { let _ = table.close(handle); }
    }
}

/// Wrap the invoking Linux fd 0/1/2 descriptions as inherited NT file
/// objects. The NT process parameters point at these same VFS open
/// descriptions; no second console or output buffer is created.
#[cfg(target_arch = "x86_64")]
fn inherit_nt_standard_handles(cur: &sched::Task) -> Option<NtStandardHandles> {
    const FILE_READ_DATA: u32 = 0x0001;
    const FILE_WRITE_DATA: u32 = 0x0002;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    let fdt = cur.clone_fd_table()?;
    let files = [fdt.get(0).ok()?, fdt.get(1).ok()?, fdt.get(2).ok()?];
    if !files[0].f_mode().contains(vfs::Fmode::READ)
        || !files[1].f_mode().contains(vfs::Fmode::WRITE)
        || !files[2].f_mode().contains(vfs::Fmode::WRITE) { return None; }
    let table = cur.thread_group.nt_handles();
    let access = [FILE_READ_DATA | SYNCHRONIZE, FILE_WRITE_DATA | SYNCHRONIZE, FILE_WRITE_DATA | SYNCHRONIZE];
    let mut handles = [sched::nt_object::NtHandle::invalid(); 3];
    for index in 0..3 {
        let handle = table.insert(table.new_file(files[index].clone()), access[index]);
        let Some(handle) = handle else {
            for previous in handles.into_iter().filter(|handle| *handle != sched::nt_object::NtHandle::invalid()) { let _ = table.close(previous); }
            return None;
        };
        // The process's standard handles are inheritable, as any process
        // creating children with inheritance expects of them.
        let _ = table.set_flags(handle, sched::nt_object::HANDLE_FLAG_INHERIT);
        handles[index] = handle;
    }
    Some(NtStandardHandles { raw: handles.map(|handle| handle.raw() as u64), handles })
}

/// `None` means the image is not PE. `Some(Ok(()))` commits the PE task;
/// `Some(Err(errno))` means it was PE but could not be committed.
/// # C: O(image + N_vmas)
pub fn try_commit(cur: &sched::Task, path: &[u8], blob: &[u8], exec_vp: Option<&vfs::VfsPath>) -> Option<Result<(), i64>> {
    if !matches!(elf_load::format::identify(blob), elf_load::format::BinaryFormat::Pe) { return None; }
    #[cfg(target_arch = "x86_64")]
    { Some(commit_x86(cur, path, blob, exec_vp, None, None, &[], None)) }
    #[cfg(target_arch = "aarch64")]
    { let _ = (cur, path, blob, exec_vp); Some(Err(-(syscall::errno::Errno::Enoexec.as_i32() as i64))) }
}

#[cfg(target_os = "oxide-kernel")]
#[allow(dead_code)]
pub fn try_commit_with_catalog(cur: &sched::Task, path: &[u8], blob: &[u8], catalog: &pe::catalog::ModuleCatalog) -> Result<(), i64> {
    try_commit_with_catalog_and_environment(cur, path, blob, catalog, core::str::from_utf8(path).unwrap_or(""), &[])
}

#[cfg(target_os = "oxide-kernel")]
#[allow(dead_code)]
pub fn try_commit_with_catalog_and_command_line(cur: &sched::Task, path: &[u8], blob: &[u8], catalog: &pe::catalog::ModuleCatalog, command_line: &str) -> Result<(), i64> {
    try_commit_with_catalog_and_environment(cur, path, blob, catalog, command_line, &[])
}

#[cfg(target_os = "oxide-kernel")]
pub fn try_commit_with_catalog_and_environment(cur: &sched::Task, path: &[u8], blob: &[u8], catalog: &pe::catalog::ModuleCatalog, command_line: &str, environment: &[(String, String)]) -> Result<(), i64> {
    try_commit_with_catalog_and_environment_and_bootstrap(cur, path, blob, catalog, command_line, environment, None)
}

#[cfg(target_os = "oxide-kernel")]
pub fn try_commit_with_catalog_and_environment_and_bootstrap(cur: &sched::Task, path: &[u8], blob: &[u8], catalog: &pe::catalog::ModuleCatalog, command_line: &str, environment: &[(String, String)], bootstrap: Option<&sched::nt_bootstrap::NtBootstrap>) -> Result<(), i64> {
    #[cfg(target_arch = "x86_64")]
    {
        let environment_refs: alloc::vec::Vec<(&str, &str)> = environment.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
        commit_x86(cur, path, blob, None, Some(catalog), Some(command_line), &environment_refs, bootstrap)
    }
    #[cfg(target_arch = "aarch64")]
    { let _ = (cur, path, blob, catalog, command_line, environment, bootstrap); Err(-(syscall::errno::Errno::Enoexec.as_i32() as i64)) }
}

#[cfg(target_arch = "x86_64")]
fn commit_x86(cur: &sched::Task, path: &[u8], blob: &[u8], exec_vp: Option<&vfs::VfsPath>, catalog: Option<&pe::catalog::ModuleCatalog>, command_line: Option<&str>, environment: &[(&str, &str)], bootstrap: Option<&sched::nt_bootstrap::NtBootstrap>) -> Result<(), i64> {
    let enoexec = || -(syscall::errno::Errno::Enoexec.as_i32() as i64);
    let table = cur.thread_group.nt_handles();
    let mut stdio = inherit_nt_standard_handles(cur);
    // A process started from a Unix task begins in that task's working
    // directory on its drive, as a Windows shortcut's start-in directory does.
    let defaults = elf_load::process_env::NtProcessParameters::default_for();
    let directory = crate::nt_file_name_vfs::initial_directory(cur, defaults.current_directory);
    let params = elf_load::process_env::NtProcessParameters { current_directory: &directory,
        console_handle: crate::nt_condrv_policy::INITIAL_CONSOLE_HANDLE,
        standard_handles: stdio.as_ref().map_or(defaults.standard_handles, |stdio| stdio.raw), ..defaults };
    let params = Some(&params);
    let prepared = match prepare_pe_process(cur, path, blob, command_line, environment, params, exec_vp, catalog,
        cur.tgid.load(core::sync::atomic::Ordering::Acquire), cur.tid, true, bootstrap) {
        Ok(prepared) => prepared,
        Err(error) => { close_stdio(&mut stdio, &table); return Err(error); },
    };
    let continuation = match PeLaunchContinuation::new(prepared) { Ok(value) => value, Err(error) => { close_stdio(&mut stdio, &table); return Err(error); } };
    let path = match core::str::from_utf8(path) { Ok(path) => path, Err(_) => { close_stdio(&mut stdio, &table); return Err(enoexec()); } };
    let mut creds = match decide_exec_box(cur, exec_vp) { Ok(creds) => creds, Err(error) => { close_stdio(&mut stdio, &table); return Err(error); } };
    let selinux = match decide_selinux_box(cur, exec_vp) { Ok(selinux) => selinux, Err(error) => { close_stdio(&mut stdio, &table); return Err(error); } };
    creds.secure_exec |= selinux.secure_exec;
    // Diagnostic experiment for the AMD64 relay first-touch failure: populate
    // executable PE/runtime pages before the first user instruction. This is
    // deliberately feature-gated; if it changes the failure, the permanent
    // fix belongs in the fault/PTE retry path rather than here.
    #[cfg(feature = "debug-faultdiag")]
    let as_ = &continuation.prepared().mm;
    #[cfg(feature = "debug-faultdiag")]
    for vma in as_.snapshot_vmas() {
        if !vma.prot.contains(VmaProt::EXEC) || !matches!(vma.backing, VmaBacking::KernelBytes { .. }) { continue; }
        pmm::user_as::prefault_user_range_with_access(
            as_, vma.start.as_u64(), vma.end.as_u64() - vma.start.as_u64(), vmm::FaultAccess::Exec,
        ).map_err(|_| { close_stdio(&mut stdio, &table); enoexec() })?;
    }
    // Validate the only live-task mutation target before activating or
    // publishing the replacement address space. A missing frame is a failed
    // commit, so the caller must retain its Linux mm and personality.
    let regs = hal_x86_64::current_pt_regs();
    if regs.is_null() { close_stdio(&mut stdio, &table); return Err(nomem(b"[WINDOWS-PE-NOMEM] regs\n")); }
    crate::io_uring::cancel_task(cur);
    // The outgoing user must survive the commit lock, including on unwind.
    let old_mm;
    let exec_update = match cur.thread_group.try_exec_update() {
        Some(guard) => guard,
        None => {
            close_stdio(&mut stdio, &table);
            return Err(syscall::restart::restart_nointr());
        }
    };
    let (prepared, startup) = continuation.take();
    let PreparedPeProcess { mm: as_, stack, stack_top, process, initial_entry, initial_stack, initial_argument } = *prepared;
    let incoming = alloc::sync::Arc::clone(&as_);
    cur.set_nt_personality(true);
    // SAFETY: exec owns this task's MM slot; root activation and residency
    // publication are one local IRQ-excluded transition, followed by mmput.
    old_mm = unsafe { cur.replace_mm_with(Some(as_), || {
        let cpu = (hal_x86_64::X86CpuOps::current_cpu() as usize).min(cpu::MAX_CPUS - 1);
        incoming.mark_cpu(cpu);
        <hal_x86_64::mmu_ops::X86Mmu as MmuOps>::activate(incoming.root_pa());
        if let Some(old) = cur.mm_ref() { old.clear_cpu(cpu); }
        sched::ldt::clear_local();
    }) };
    // SAFETY: the PE environment owns the TEB address and this task's context
    // is exclusively writable during the exec commit.
    unsafe {
        hal_x86_64::set_user_gs_base(startup.gs_base.as_u64());
        let ctx = cur.arch_ctx_ptr::<hal_x86_64::ContextX86_64>();
        (*ctx).gs_base = startup.gs_base.as_u64();
    }
    sched::initialize_current_process(cur);
    cur.set_nt_peb(process.environment.peb.as_u64());
    cur.set_nt_teb(process.environment.teb.as_u64());
    cur.thread_group.set_nt_thread_start(process.thread_start);
    crate::exec_transition::commit(cur, &creds);
    crate::exec_transition::selinux_commit(cur, &selinux);
    drop(exec_update);
    drop(old_mm);
    super::execve_common::reset_caught_signals(cur);
    super::execve_common::reset_per_execve_state(cur);
    cur.set_comm_exec(crate::nt_process_naming::comm_of(path));
    // This task was the Linux launcher a moment ago; without these its procfs
    // identity still describes that launcher, not the image now running in it.
    // `exec_vp` is the pinned host file this exec actually resolved, so `exe`
    // is published only when one exists rather than from the request's name.
    if let Some(command_line) = command_line.filter(|line| !line.is_empty()) {
        cur.set_cmdline(Some(alloc::string::String::from(command_line)));
    }
    if exec_vp.is_some() {
        cur.set_exe_path(Some(alloc::string::String::from(path)));
        // SAFETY: the replacement mm was installed above by this exec commit and
        // no concurrent exec can replace it while identity is being published.
        if let Some(mm) = unsafe { cur.mm_ref() } { mm.set_exe_path(alloc::string::String::from(path)); }
    }
    // SAFETY: current_pt_regs is the live syscall frame of this running task;
    // the exec path owns it until the common return-to-user epilogue.
    let frame = unsafe { &mut *regs };
    crate::nt_milestone::reset();
    klog::write_raw(b"[WINDOWS-PE-START] entry=");
    klog::write_hex_u64(initial_entry);
    klog::write_raw(b" rsp=");
    klog::write_hex_u64(initial_stack);
    klog::write_raw(b" stack=");
    klog::write_hex_u64(stack.as_u64());
    klog::write_raw(b"-");
    klog::write_hex_u64(stack_top);
    klog::write_raw(b" tid=");
    klog::write_hex_u64(cur.tid as u64);
    klog::write_raw(b" image=");
    klog::write_raw(path.as_bytes());
    klog::write_raw(b"\n");
    *frame = hal_x86_64::PtRegs { rip: initial_entry, rsp: initial_stack, rcx: initial_argument, rflags: 0x202,
        cs: hal_x86_64::USER_CS_SELECTOR, ss: hal_x86_64::USER_SS_SELECTOR,
        vector: frame.vector, error: frame.error, ..Default::default() };
    sched::live::vfork_done(cur);
    klog::write_raw(b"[WINDOWS-PE-COMMIT] success\n");
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn close_stdio(stdio: &mut Option<NtStandardHandles>, table: &sched::nt_object::NtHandleTable) {
    if let Some(handles) = stdio.take() { handles.close(table); }
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn decide_exec_box(cur: &sched::Task, file: Option<&vfs::VfsPath>) -> Result<alloc::boxed::Box<crate::exec_creds::ExecTransition>, i64> {
    crate::exec_transition::decide(cur, file).map(alloc::boxed::Box::new).map_err(|e| -(e.as_i32() as i64))
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn decide_selinux_box(cur: &sched::Task, file: Option<&vfs::VfsPath>) -> Result<alloc::boxed::Box<sched::selinux_label::ExecPlan>, i64> {
    crate::exec_transition::selinux_decide(cur, file).map(alloc::boxed::Box::new).map_err(|e| -(e.as_i32() as i64))
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn map_nt_runtime_box(as_: &vmm::AddressSpace) -> Result<alloc::boxed::Box<elf_load::pe_loader::NtRuntime>, pe::Error> {
    elf_load::pe_loader::map_nt_runtime(as_).map(alloc::boxed::Box::new)
}

#[cfg(target_arch = "x86_64")]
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
    let stack = as_.mmap(Some(stack_hint), stack_bytes, vmm::VmaProt::READ | vmm::VmaProt::WRITE,
        vmm::EXEC_STACK_VMA_FLAGS, vmm::VmaBacking::Anonymous, false).map_err(|_| nomem(b"[WINDOWS-PE-NOMEM] stack\n"))?;
    let stack_top = stack.as_u64().checked_add(stack_bytes as u64).ok_or_else(|| nomem(b"[WINDOWS-PE-NOMEM] stack-overflow\n"))?;
    Ok((as_, stack, stack_top))
}

/// Prepare a complete PE process image without publishing a task. Exec uses
/// `replace_current = true`; native child creation uses `false` and receives a
/// fresh address space. # C: O(image + N_vmas)
#[cfg(target_arch = "x86_64")]
pub fn prepare_pe_process(cur: &sched::Task, path: &[u8], blob: &[u8], command_line: Option<&str>, environment: &[(&str, &str)], params: Option<&elf_load::process_env::NtProcessParameters<'_>>, _exec_vp: Option<&vfs::VfsPath>, catalog: Option<&pe::catalog::ModuleCatalog>, process_id: u32, thread_id: u32, replace_current: bool, bootstrap: Option<&sched::nt_bootstrap::NtBootstrap>) -> Result<alloc::boxed::Box<PreparedPeProcess>, i64> {
    const STACK_BYTES: usize = 8 * 1024 * 1024;
    // The runtime's thread-start path scrubs a fixed extent below the startup
    // context before it resumes; the initial stack has to carry it.
    const _: () = assert!(STACK_BYTES as u64 >= elf_load::pe_runtime_loader::startup_stack::MIN_START_STACK_BYTES);
    let enoexec = || -(syscall::errno::Errno::Enoexec.as_i32() as i64);
    let path = core::str::from_utf8(path).map_err(|_| refused(b"image-path-not-utf8", None))?;
    let (as_, stack, stack_top) = build_pe_address_space(cur, STACK_BYTES, replace_current)?;
    let input = elf_load::process_env::EnvironmentInput {
        // A native side reads its channels from its inherited Unix
        // environment, never from the Windows block this request carries.
        debug: syscall::nt_unix_environ::debug_spec(bootstrap.map(|bootstrap| &*bootstrap.unix_environ), environment),
        image_base: 0, image_size: 0, image_path: path,
        command_line: command_line.unwrap_or(path), environment, process_id, thread_id,
        // The process API-set map is the catalog's schema namespace: the same
        // owner every kernel resolver and the launcher consult.
        api_set: catalog.and_then(pe::catalog::ModuleCatalog::api_set),
    };
    let process = match catalog.and_then(|catalog| catalog.load(elf_load::pe_runtime_loader::RUNTIME_MODULE)) {
        Some(runtime_blob) => load_with_runtime(blob, runtime_blob, &as_, &input,
            params.unwrap_or(&elf_load::process_env::NtProcessParameters::default_for()), stack.as_u64(), stack_top)?,
        None => load_with_kernel_loader(blob, &as_, &input, stack.as_u64(), stack_top, catalog, params)?,
    };
    let startup = process.startup.facts();
    let rnd = crate::exec_transition::exec_rnd(cur, 0);
    // The runtime's Unix side is opened by the process dynamic loader, the
    // same owner it has on a Unix host: relocation classes that execute a
    // resolver, allocate a thread pointer, or run initializers belong to
    // that loader and to nothing else. The bootstrap image therefore runs
    // before the runtime's initialization thunk and publishes the resolved
    // Unix-call tables; without it the runtime's first table query has no
    // registration to find and the kernel has no way to make one.
    let staged = match bootstrap {
        Some(bootstrap) => Some(prepare_native_bootstrap(&as_, bootstrap,
            startup.transfer_entry.as_u64(), startup.stack_pointer.as_u64(),
            startup.teb.as_u64(), startup.peb.as_u64(), process.entry.rcx, &rnd, enoexec())?),
        None => None,
    };
    let resolved = crate::pe_transfer::transfer(crate::pe_transfer::PeTransfer {
        entry: startup.transfer_entry.as_u64(), stack: startup.stack_pointer.as_u64(),
        argument: process.entry.rcx }, staged);
    Ok(alloc::boxed::Box::new(PreparedPeProcess { mm: as_, stack, stack_top, initial_entry: resolved.entry,
        initial_stack: resolved.stack, initial_argument: resolved.argument, process }))
}

/// Map the image and the catalog-staged runtime module; the process enters
/// the runtime's own initialization thunk. The kernel does not walk the module
/// graph, bind an import or publish an export page: that is the runtime's
/// work in user mode. Its own frame (`noinline_for_stack`): the parsed images
/// are dead before the bootstrap load below runs its path through image open
/// and inode build (KI-1391). # C: O(image)
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn load_with_runtime(blob: &[u8], runtime_blob: &[u8], as_: &alloc::sync::Arc<vmm::AddressSpace>,
    input: &elf_load::process_env::EnvironmentInput<'_>, params: &elf_load::process_env::NtProcessParameters<'_>,
    stack: u64, stack_top: u64) -> Result<elf_load::pe_loader::PeProcess, i64> {
    let handover = elf_load::pe_runtime_loader::load(blob, runtime_blob, as_, input, params, stack, stack_top,
        pe::nt_context::UserSelectors { cs: hal_x86_64::USER_CS_SELECTOR as u16, ss: hal_x86_64::USER_SS_SELECTOR as u16 })
        .map_err(|error| refused(b"runtime-handover", Some(error)))?;
    Ok(handover.into_process())
}

/// Map the image with the kernel's own loader over the boxed runtime. Its own
/// frame for the same reason as `load_with_runtime`. # C: O(image + imports)
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn load_with_kernel_loader(blob: &[u8], as_: &alloc::sync::Arc<vmm::AddressSpace>, input: &elf_load::process_env::EnvironmentInput<'_>,
    stack: u64, stack_top: u64, catalog: Option<&pe::catalog::ModuleCatalog>,
    params: Option<&elf_load::process_env::NtProcessParameters<'_>>) -> Result<elf_load::pe_loader::PeProcess, i64> {
    let runtime = map_nt_runtime_box(as_).map_err(|error| refused(b"map-nt-runtime", Some(error)))?;
    let runtime_module = elf_load::process_env::NtModuleInput {
        base: runtime.base.as_u64(), entry: 0, size: runtime.bytes as u32,
        full_name: "C:\\Windows\\System32\\ntdll.dll", base_name: "ntdll.dll",
    };
    catalog.map_or_else(
        || elf_load::pe_loader::load_pe_process_with_resolver_and_modules_and_params_with_stack_bounds(blob, as_, input, stack, stack_top, &*runtime, &[runtime_module], params),
        |catalog| elf_load::pe_loader::load_pe_process_with_catalog_and_params_with_stack_bounds(blob, as_, input, stack, stack_top, &runtime, catalog, params),
    ).map_err(|error| {
        let _ = elf_load::nt_unmap::unmap_range(as_, runtime.base, runtime.bytes);
        refused(b"load-pe-process", Some(error))
    })
}

#[cfg(target_arch = "x86_64")]
fn prepare_native_bootstrap(
    as_: &alloc::sync::Arc<vmm::AddressSpace>,
    bootstrap: &sched::nt_bootstrap::NtBootstrap,
    pe_entry: u64,
    pe_stack: u64,
    teb: u64,
    peb: u64,
    pe_argument: u64,
    rnd: &aslr::ExecRnd,
    enoexec: i64,
) -> Result<(u64, u64), i64> {
    const BOOTSTRAP_STACK_BYTES: usize = 2 * 1024 * 1024;
    let stack = as_.mmap(None, BOOTSTRAP_STACK_BYTES, vmm::VmaProt::READ | vmm::VmaProt::WRITE,
        vmm::EXEC_STACK_VMA_FLAGS, vmm::VmaBacking::Anonymous, false).map_err(|_| enoexec)?;
    let stack_top = stack.as_u64().checked_add(BOOTSTRAP_STACK_BYTES as u64).ok_or(enoexec)?;
    let image = match elf_load::load_image(elf_load::Image::embedded(&bootstrap.image), None, as_, rnd) {
        Ok(image) => image,
        Err(error) => {
            log_bootstrap_failure(b"elf-load", error);
            return Err(enoexec);
        }
    };
    let argv_storage = vec![b"windows-runtime".to_vec(), b"--native-bootstrap".to_vec()];
    // The native side's libc `environ` is the launcher's own Unix
    // environment, never the PEB's Windows block: native libraries read the
    // host names (`XDG_RUNTIME_DIR`, `HOME`, `PATH`) the Windows block renames.
    let (pe_entry, pe_stack, teb, peb, pe_argument) = (format!("0x{pe_entry:x}"), format!("0x{pe_stack:x}"),
        format!("0x{teb:x}"), format!("0x{peb:x}"), format!("0x{pe_argument:x}"));
    let owned: [(&[u8], &[u8]); 5] = [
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
    let plan = match elf_load::stack::plan_initial_stack(stack_top, BOOTSTRAP_STACK_BYTES as u64, &argv, &envp, rnd) {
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
    let layout = if prefault {
        elf_load::stack::build_user_stack_in(as_, plan, &argv, &envp, &image, &random16,
            b"/usr/local/bin/windows-runtime", 0, 0, 0, elf_load::stack::AuxCreds::default(), 0)
    } else { None };
    // SAFETY: `previous_root` is the running task's still-owned Linux mm root;
    // it is restored before the preemption guard can schedule another task.
    unsafe { <hal_x86_64::mmu_ops::X86Mmu as MmuOps>::activate(previous_root); }
    drop(preempt);
    if !prefault {
        klog::write_raw(b"[WINDOWS-PE-BOOTSTRAP-FAIL] stage=stack-prefault\n");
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

#[cfg(target_arch = "x86_64")]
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

#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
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

#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
fn nomem(message: &'static [u8]) -> i64 {
    klog::write_raw(message);
    -(syscall::errno::Errno::Enomem.as_i32() as i64)
}
