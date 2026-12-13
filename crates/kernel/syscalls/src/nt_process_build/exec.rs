//! The exec door (`31e§2`): `execve(2)` of a built-in PE image turns the
//! calling task into that image's NT process in place. The start's inputs come
//! from the exec itself (argv, envp, working directory, standard descriptors)
//! and from the system layout; nothing is handed in by a helper.

use alloc::{string::String, vec::Vec};
use hal::{CpuOps, MmuOps};
#[cfg(feature = "debug-faultdiag")]
use vmm::{VmaBacking, VmaProt};
use super::prepare::{nomem, ImageRequest, PeLaunchContinuation, PreparedPeProcess};
use super::runtime::ProcessRuntime;

struct NtStandardHandles {
    raw: [u64; 3],
    handles: [sched::nt_object::NtHandle; 3],
}

fn enoexec() -> i64 { -(syscall::errno::Errno::Enoexec.as_i32() as i64) }

impl NtStandardHandles {
    fn close(self, table: &sched::nt_object::NtHandleTable) {
        for handle in self.handles { let _ = table.close(handle); }
    }
}

/// Wrap the invoking Linux fd 0/1/2 descriptions as inherited NT file
/// objects. The NT process parameters point at these same VFS open
/// descriptions; no second console or output buffer is created.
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

/// Run the PE image the exec rewrite loop left. Before the commit point every
/// failure leaves the caller's Linux image unchanged. # C: O(image + envp)
/// # Sleeps: yes
pub(crate) fn exec_image(cur: &sched::Task, bprm: &elf_load::binprm::Binprm<crate::execve_common::ExecImage>, envp: &[Vec<u8>]) -> i64 {
    let Some(vp) = bprm.file.vp.as_ref() else { return enoexec(); };
    let file = match crate::execve_common::image_file(vp) { Ok(file) => file, Err(rc) => return rc };
    let Some(unix_path) = crate::nt_file_name_vfs::unix_name(&file) else { return enoexec(); };
    let roots = crate::nt_file_name_vfs::drive_roots();
    let image_path = crate::nt_process_start::command_line::dos_path(&crate::nt_file_name::object_name(&unix_path, &roots));
    if let Err(rc) = super::start::await_boot(cur) { return rc; }
    // The display a start draws on is the session desktop's, which it joins
    // at commit; the launcher's display variables are never consulted.
    let unix = crate::nt_session_desktop::with_display(crate::nt_process_start::environment::unix_environment(envp), &crate::nt_session_desktop::display());
    let Some(block) = syscall::nt_unix_environ::encode(unix.iter().map(|(name, value)| (name.as_slice(), value.as_slice()))) else { return enoexec(); };
    let runtime = match ProcessRuntime::from_layout(cur, block) { Ok(runtime) => runtime, Err(rc) => return rc };
    let environment = super::start::windows_environment(&unix, &roots);
    let argv = crate::nt_process_start::command_line::image_argv(&image_path, &bprm.argv);
    let Some(command_line) = crate::nt_process_start::command_line::build(&argv) else { return -(syscall::errno::Errno::E2big.as_i32() as i64); };
    // The main image is an image section like any other: a placeholder or
    // runtime-marked file lays out the runtime module (`31p§3`).
    // The image-sized copy is fallible: before the commit point ENOMEM still reaches the caller.
    let mut image = Vec::new();
    if image.try_reserve_exact(bprm.file.blob.len()).is_err() { return -(syscall::errno::Errno::Enomem.as_i32() as i64); }
    image.extend_from_slice(&bprm.file.blob);
    let (blob, pages) = match crate::nt_image_section::select_image_bytes(image, &file, unix_path.as_bytes(), Some(&runtime.unixlib), true) {
        Ok(selected) => selected, Err(_) => return enoexec(),
    };
    let start = Start { image_path: &image_path, unix_path: &unix_path, blob: &blob, pages, file, vp, command_line: &command_line, environment: &environment };
    match commit(cur, start, runtime) { Ok(()) => 0, Err(rc) => rc }
}

/// One exec start's inputs, owned by the caller.
struct Start<'a> {
    image_path: &'a str, unix_path: &'a str, blob: &'a [u8], pages: vfs::FileRef, file: vfs::FileRef, vp: &'a vfs::VfsPath,
    command_line: &'a str, environment: &'a [(String, String)],
}

/// Commit one start in place: the task becomes the NT process.
/// # C: O(image + N_vmas)
fn commit(cur: &sched::Task, start: Start<'_>, runtime: ProcessRuntime) -> Result<(), i64> {
    let Start { image_path: path, unix_path, blob, pages, file, vp, command_line, environment } = start;
    let exec_vp = Some(vp);
    // The block a parentless start publishes is built from names and values.
    let entries: Vec<alloc::string::String> = environment.iter().map(|(name, value)| alloc::format!("{name}={value}")).collect();
    let environment: Vec<&str> = entries.iter().map(alloc::string::String::as_str).collect();
    let table = cur.thread_group.nt_handles();
    let mut stdio = inherit_nt_standard_handles(cur);
    // A process started from a Unix task begins in that task's working
    // directory on its drive, as a Windows shortcut's start-in directory does.
    let defaults = elf_load::process_env::NtProcessParameters::default_for();
    let directory = crate::nt_file_name_vfs::initial_directory(cur, defaults.current_directory);
    let params = elf_load::process_env::NtProcessParameters { current_directory: &directory,
        console_handle: crate::nt_condrv_policy::INITIAL_CONSOLE_HANDLE,
        standard_handles: stdio.as_ref().map_or(defaults.standard_handles, |stdio| stdio.raw), ..defaults };
    let request = ImageRequest { path, blob, file: Some(file), pages: Some(pages), command_line, environment: &environment, params: &params, initial: true };
    // The exec'ing task keeps its process and thread objects, so their NT
    // client ids (`31f§4`) are the ones its PEB/TEB carry.
    let prepared = match super::prepare::prepare(cur, request, &runtime,
        sched::nt_cid::process_id(&cur.thread_group), sched::nt_cid::thread_id(cur), true) {
        Ok(prepared) => prepared,
        Err(error) => { close_stdio(&mut stdio, &table); return Err(error); },
    };
    let continuation = match PeLaunchContinuation::new(prepared) { Ok(value) => value, Err(error) => { close_stdio(&mut stdio, &table); return Err(error); } };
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
    let old_tid = cur.ptrace_pid_message(cur);
    if let Err(error) = crate::s059_execve::de_thread::run(cur) { close_stdio(&mut stdio, &table); return Err(-(error.as_i32() as i64)); }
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
    let ponr = crate::execve_common::point_of_no_return(cur);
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
    // is exclusively writable during the exec commit; the old image's TLS base
    // goes with it.
    unsafe {
        hal_x86_64::set_user_fs_base(0);
        hal_x86_64::set_user_gs_base(startup.gs_base.as_u64());
        let ctx = cur.arch_ctx_ptr::<hal_x86_64::ContextX86_64>();
        (*ctx).fs_base = 0;
        (*ctx).gs_base = startup.gs_base.as_u64();
    }
    if let Err(rc) = crate::s059_execve::fd_table::unshare_fd_table_and_close_on_exec(cur) { return Err(ponr.fail(rc)); }
    sched::initialize_current_process(cur);
    cur.set_nt_peb(process.environment.peb.as_u64());
    cur.set_nt_teb(process.environment.teb.as_u64());
    cur.set_nt_start_address(process.image.entry.as_u64());
    cur.thread_group.set_nt_thread_start(process.thread_start);
    // The native side runs first and enters the runtime through `START`.
    cur.nt_native_thread.begin_start();
    crate::exec_transition::commit(cur, &creds);
    crate::exec_transition::selinux_commit(cur, &selinux);
    drop(exec_update);
    drop(old_mm);
    ::fs::inotify::fire_open_exec(vp.inode());
    if let Err(error) = crate::exec_time::promote_time_namespace_at_exec(cur) { return Err(ponr.fail(-(error.as_i32() as i64))); }
    crate::execve_common::reset_caught_signals(cur);
    crate::execve_common::reset_per_execve_state(cur);
    runtime.install(&cur.thread_group);
    super::start::attach_interactive_desktop(cur);
    cur.set_comm_exec(crate::nt_process_naming::comm_of(path));
    // An NT command line is one string; `exe` is the file this exec opened.
    cur.set_cmdline(Some(String::from(command_line)));
    cur.set_exe_path(Some(String::from(unix_path)));
    // SAFETY: the replacement mm was installed above by this exec commit and
    // no concurrent exec can replace it while identity is being published.
    if let Some(mm) = unsafe { cur.mm_ref() } { mm.set_exe_path(String::from(unix_path)); }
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
    crate::ptrace::stop::ptrace_event(crate::s101_ptrace_uapi::EVENT_EXEC, old_tid);
    Ok(())
}

fn close_stdio(stdio: &mut Option<NtStandardHandles>, table: &sched::nt_object::NtHandleTable) {
    if let Some(handles) = stdio.take() { handles.close(table); }
}

#[inline(never)]
pub(super) fn decide_exec_box(cur: &sched::Task, file: Option<&vfs::VfsPath>) -> Result<alloc::boxed::Box<crate::exec_creds::ExecTransition>, i64> {
    crate::exec_transition::decide(cur, file).map(alloc::boxed::Box::new).map_err(|e| -(e.as_i32() as i64))
}

#[inline(never)]
pub(super) fn decide_selinux_box(cur: &sched::Task, file: Option<&vfs::VfsPath>) -> Result<alloc::boxed::Box<sched::selinux_label::ExecPlan>, i64> {
    crate::exec_transition::selinux_decide(cur, file).map(alloc::boxed::Box::new).map_err(|e| -(e.as_i32() as i64))
}

