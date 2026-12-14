//! A new NT process as a child (`31e§2`): image, command line, environment
//! and parameters already copied out of any user memory. NtCreateUserProcess
//! and the desktop-process start (`31fl§6`) build their child here;
//! publication stays with the caller.
use alloc::{string::String, sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;
use crate::nt_process_create_attrs as attrs;
use super::prepare::{ImageRequest, PeLaunchContinuation};
use super::runtime::ProcessRuntime;

const NO_MEMORY: u64 = 0xc000_0017;

/// Every input the transaction consumes, owned.
pub(crate) struct OwnedRequest {
    /// The process the child is created under (`PS_ATTRIBUTE_PARENT_PROCESS`);
    /// `None` is the creator.
    pub parent: Option<Arc<sched::Task>>,
    /// VFS path to open and the DOS spelling the child's PEB carries.
    pub image: String, pub image_path: String,
    pub command: String, pub environment: Vec<String>,
    pub current_directory: String, pub current_directory_handle: u64,
    pub image_key_missing: bool,
    /// The child's starting handles and the values its parameters carry.
    pub handles: crate::nt_process_create::handles::ChildHandles,
    /// The creator's startup fields; `None` publishes the defaults.
    pub startup: Option<OwnedStartup>,
    /// The token the child's primary token duplicates: the creator's, or the
    /// creation's explicit one.
    pub token: Arc<sched::nt_object::NtToken>,
}

/// Creator startup fields copied out of its process parameters.
#[derive(Default)]
pub(crate) struct OwnedStartup {
    pub debug_flags: u32, pub console_flags: u32,
    pub window: [u32; elf_load::process_env::PARAM_WINDOW_FIELDS],
    pub dll_path: Vec<u16>, pub title: Vec<u16>, pub desktop: Vec<u16>, pub shell_info: Vec<u16>,
    pub runtime_info: Vec<u8>,
}

impl OwnedStartup {
    /// Borrowed view the parameter builder publishes. # C: O(1)
    pub(crate) fn view(&self) -> elf_load::process_env::NtStartupInfo<'_> {
        elf_load::process_env::NtStartupInfo { debug_flags: self.debug_flags, console_flags: self.console_flags,
            window: self.window, dll_path: &self.dll_path, title: &self.title, desktop: &self.desktop,
            shell_info: &self.shell_info, runtime_info: &self.runtime_info }
    }
}

/// Build the unpublished child of `cur` for `request`, member of `cur`'s
/// station and desktop, entry armed. The caller publishes it, or drops it
/// with the continuation on failure. # C: O(image + environment); # Sleeps: yes
pub(crate) fn build_child(cur: &sched::Task, request: alloc::boxed::Box<OwnedRequest>)
    -> Result<(Arc<sched::Task>, PeLaunchContinuation), u64> {
    // Borrow the caller's request in place through image preparation. Only
    // the handle table needs to move into the assembled child.
    let environment_refs: Vec<&str> = request.environment.iter().map(String::as_str).collect();
    let params = elf_load::process_env::NtProcessParameters {
        current_directory: &request.current_directory, current_directory_handle: request.current_directory_handle,
        console_handle: request.handles.console, standard_handles: request.handles.standard,
        startup: request.startup.as_ref().map(OwnedStartup::view), image_key_missing: request.image_key_missing,
    };
    let (blob, vp) = crate::nt_process_image::open_for_read(cur, &request.image)?;
    // The main image is an image section like any other: a placeholder or
    // runtime-marked file lays out the runtime module (`31p§3`).
    let opened = crate::execve_common::image_file(&vp).ok();
    let (blob, pages) = match &opened {
        Some(file) => {
            let (blob, pages) = crate::nt_image_section::select_image_bytes(blob, file, &vp.dentry().absolute_path(),
                cur.thread_group.nt_unixlib_search().as_deref(), true)?;
            (blob, Some(pages))
        }
        None => (blob, None),
    };
    // A foreign-machine image is refused as its image section would be.
    if crate::nt_process_policy::foreign_machine(&blob) { return Err(crate::nt_section_image::STATUS_INVALID_IMAGE_FORMAT); }
    let tid = sched::live::next_tid();
    // The PEB/TEB carry NT client ids reserved before the child exists and
    // bound to it once built (`31f§4`).
    let ids = ChildIds { process: sched::nt_cid::reserve().ok_or(NO_MEMORY)?, thread: sched::nt_cid::reserve().ok_or(NO_MEMORY)? };
    // A child runs its creator's runtime, with a registry connection of its own.
    let runtime = ProcessRuntime::inherit(cur)?;
    let image = ImageRequest { path: &request.image_path, blob: &blob, file: opened, pages,
        command_line: &request.command, environment: &environment_refs, params: &params, initial: false };
    let prepared = super::prepare::prepare(cur, image, &runtime, ids.process.id(), ids.thread.id(), false)
        .map_err(|_| crate::nt_process_create::refused(b"prepare"))?;
    let continuation = PeLaunchContinuation::new(prepared).map_err(|_| crate::nt_process_create::refused(b"personality"))?;
    let vp = Some(vp);
    // A resolved VfsPath is the proof that this request's image name is also a
    // real host pathname; without one the bytes came from the rootfs blob and
    // name no file a reader could open.
    let host_path = vp.as_ref().map(|_| request.image.as_str());
    let identity = ChildIdentity { image_path: &request.image_path, host_path, command: &request.command, file: vp.as_ref(), token: &request.token };
    assemble_child(cur, tid, ids, continuation, identity, runtime, request.handles.table, request.parent.as_deref())
}

/// NT client ids reserved for the child's process and initial thread.
struct ChildIds { process: sched::nt_cid::Reservation, thread: sched::nt_cid::Reservation }

/// Names the assembled child publishes as its identity, the image file its
/// exec credential transition reads, and the token its primary token copies.
struct ChildIdentity<'a> {
    image_path: &'a str, host_path: Option<&'a str>, command: &'a str,
    file: Option<&'a vfs::VfsPath>, token: &'a sched::nt_object::NtToken,
}

/// Build the unpublished task around a prepared image. Its own frame
/// (`noinline_for_stack`): the registry socket and task records it builds are
/// never live while the image preparation above runs its deep path through
/// image open, loader and inode build (KI-1391).
/// # C: O(descriptors); # Sleeps: yes
#[inline(never)]
fn assemble_child(cur: &sched::Task, tid: u32, ids: ChildIds, continuation: PeLaunchContinuation, identity: ChildIdentity<'_>,
    runtime: ProcessRuntime, handles: sched::nt_object::NtHandleTable, parent: Option<&sched::Task>)
    -> Result<(Arc<sched::Task>, PeLaunchContinuation), u64> {
    let prepared = continuation.prepared();

    // Everything above is private and fallible.  From here the task is built
    // unpublished, so a caller cannot observe an image without its PEB/TEB.
    // The child is its creator's fork that execs this image (`31e§2`): it
    // starts with the creator's credentials and confinement.
    // SAFETY: new_nt_process_unpublished builds a task nobody can observe until
    // publish_new_task; every failure below drops it unpublished.
    let child = match unsafe { sched::live::new_nt_process_unpublished(tid,
        "nt-process", Arc::clone(&prepared.mm)) } {
        Ok(task) => task,
        Err(_) => return Err(NO_MEMORY),
    };
    let parent = parent.unwrap_or(cur);
    child.thread_group.set_nt_process_affinity(parent.thread_group.nt_process_affinity());
    if child.alloc_pid_mappings(&[], true).is_err() { return Err(NO_MEMORY); }
    ids.process.bind_process(&child.thread_group);
    ids.thread.bind_thread(&child);
    child.parent_tid.store(cur.tid, Ordering::Release);
    if let Some(parent) = sched::live::current_arc() {
        child.set_parent_weak(Some(Arc::downgrade(&parent)));
    }
    child.exit_signal.store(sched::signum::Signum::Sigchld as u8, Ordering::Release);
    child.inherit_fs_context_from(cur, false);
    // The exec half: the image's credential and domain transition, decided
    // on the child's inherited identity as an execve of it would be.
    let creds = super::exec::decide_exec_box(&child, identity.file).map_err(crate::nt_file_status::status_from_errno)?;
    let selinux = super::exec::decide_selinux_box(&child, identity.file).map_err(crate::nt_file_status::status_from_errno)?;
    crate::exec_transition::commit_creds(&child, &creds);
    crate::exec_transition::selinux_commit(&child, &selinux);
    // Its primary token is a duplicate of the creation's token, installed
    // before anything can derive one from its credentials.
    sched::nt_object::inherit_process_token(&child.thread_group, identity.token);
    child.set_pgrp(cur.pgrp());
    child.set_session(cur.session());
    child.inherit_audit_identity(cur);
    child.set_nt_personality(true);
    // Planned handles take their values before anything else is inserted,
    // so the values the parameters carry stay theirs.
    child.thread_group.nt_handles().adopt(handles);
    sched::initialize_new_thread(&child);
    child.set_nt_peb(prepared.process.environment.peb.as_u64());
    child.set_nt_teb(prepared.process.environment.teb.as_u64());
    child.set_nt_start_address(prepared.process.image.entry.as_u64());
    child.thread_group.set_nt_thread_start(prepared.process.thread_start);
    // The native side runs first and enters the runtime through `START`.
    child.nt_native_thread.begin_start();
    crate::nt_process_create::identity::publish(&child, crate::nt_process_naming::comm_of(identity.image_path), identity.host_path, identity.command);
    runtime.install(&child.thread_group);
    // The child joins its parent's station and desktop before publication. A
    // child without membership could create no window that resolves against
    // the desktop root, and inheriting the objects rather than their names is
    // what keeps one canonical hierarchy instead of a per-process lookup.
    child.thread_group.nt_parent_pid.store(sched::nt_cid::process_id(&parent.thread_group), core::sync::atomic::Ordering::Release);
    if let Err(error) = crate::nt_process_create::inherit_desktop_membership(parent, &child) {
        return Err(crate::nt_process_create::refused(error.stage()));
    }
    // The child owns an independent descriptor snapshot, as after fork and
    // exec; a shared Arc would make parent-side closes visible in the child.
    if let Some(fd) = cur.clone_fd_table() {
        let Ok(table) = attrs::child_descriptors(&fd) else { return Err(crate::nt_dispatch::STATUS_NO_MEMORY) };
        // SAFETY: replace_fd_table runs on the unpublished child, which no other
        // context can reach before publication.
        unsafe { child.replace_fd_table(Some(Arc::new(table))); }
    }
    let startup = continuation.startup();
    // SAFETY: arm_user_entry_with_argument writes the unpublished child's
    // context; the entry, stack and argument come from its prepared image.
    unsafe { sched::live::arm_user_entry_with_argument(&child, prepared.initial_entry, prepared.initial_stack, prepared.initial_argument); }
    // The NT TEB is addressed through GS on x86-64.  `arm_user_entry` builds
    // a generic user context, so the native process transaction must publish
    // the image-specific GS base before the task becomes visible to the
    // scheduler; otherwise the first instruction in ntdll/user32 observes a
    // zero TEB even though the task metadata points at the right one.
    // SAFETY: arch_ctx_ptr names the unpublished child's own context record,
    // written once here before the scheduler can run it.
    unsafe {
        let ctx = child.arch_ctx_ptr::<hal_x86_64::ContextX86_64>();
        (*ctx).gs_base = startup.gs_base.as_u64();
    }
    Ok((child, continuation))
}
