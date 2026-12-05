//! The process-creation transaction on owned inputs: image, command line,
//! environment and parameters already copied out of any user memory. Both
//! NtCreateUserProcess and the desktop-process launch (`31fl§6`) build their
//! child here; publication stays with the caller.
use alloc::{string::String, sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;
use crate::nt_process_create_attrs as attrs;
use super::{INVALID_PARAMETER, NO_MEMORY};

/// Every input the transaction consumes, owned.
pub(crate) struct OwnedRequest {
    /// The process the child is created under (`PS_ATTRIBUTE_PARENT_PROCESS`);
    /// `None` is the creator.
    pub parent: Option<Arc<sched::Task>>,
    /// VFS path to open and the DOS spelling the child's PEB carries.
    pub image: String, pub image_path: String,
    pub command: String, pub environment: Vec<(String, String)>,
    pub current_directory: String, pub current_directory_handle: u64,
    /// The child's starting handles and the values its parameters carry.
    pub handles: super::handles::ChildHandles,
}

/// Build the unpublished child of `cur` for `request`, member of `cur`'s
/// station and desktop, entry armed. The caller publishes it, or drops it
/// with the continuation on failure. # C: O(image + environment); # Sleeps: yes
pub(crate) fn build_child(cur: &sched::Task, request: OwnedRequest)
    -> Result<(Arc<sched::Task>, crate::pe_exec::PeLaunchContinuation), u64> {
    let OwnedRequest { parent, image, image_path, command, environment, current_directory,
        current_directory_handle, handles } = request;
    let super::handles::ChildHandles { table: handles, console: console_handle, standard: standard_handles } = handles;
    let catalog = cur.thread_group.nt_module_catalog();
    let bootstrap = cur.thread_group.nt_bootstrap();
    let unixlib_search = cur.thread_group.nt_unixlib_search();
    let environment_refs: Vec<(&str, &str)> = environment.iter().map(|(name, value)|
        (name.as_str(), value.as_str())).collect();
    let params = elf_load::process_env::NtProcessParameters {
        current_directory: current_directory.as_str(), current_directory_handle,
        console_handle, standard_handles,
    };
    let (blob, vp) = match crate::nt_process_image::open_for_read(cur, &image) { Ok(v) => v, Err(status) => return Err(status) };
    let vp = Some(vp);
    let tid = sched::live::next_tid();
    // A child is loaded by the runtime module its parent's launch staged; a
    // process with no catalog has no loader to give it.
    let Some(module_catalog) = catalog.as_deref() else { return Err(INVALID_PARAMETER); };
    // The child's image is the file just opened; its runtime module is the
    // file the parent's launch read it from.
    let files = elf_load::pe_runtime_loader::ImageFiles {
        image: vp.as_ref().and_then(|vp| crate::execve_common::image_file(vp).ok()),
        runtime: cur.thread_group.nt_runtime_file.lock().clone(),
    };
    let Ok(prepared) = crate::pe_exec::prepare_pe_process(cur, image_path.as_bytes(), &blob,
        Some(command.as_str()), &environment_refs, Some(&params), vp.as_ref(), module_catalog, tid, tid, false, bootstrap.as_deref(), files) else { return Err(INVALID_PARAMETER); };
    let Ok(continuation) = crate::pe_exec::PeLaunchContinuation::new(prepared) else { return Err(INVALID_PARAMETER); };
    // A resolved VfsPath is the proof that this request's image name is also a
    // real host pathname; without one the bytes came from the rootfs blob and
    // name no file a reader could open.
    let host_path = vp.as_ref().map(|_| image.as_str());
    assemble_child(cur, tid, continuation, ChildIdentity { image_path: &image_path, host_path, command: &command },
        catalog, bootstrap, unixlib_search, handles, parent.as_deref())
}

/// Names the assembled child publishes as its identity.
struct ChildIdentity<'a> { image_path: &'a str, host_path: Option<&'a str>, command: &'a str }

/// Build the unpublished task around a prepared image. Its own frame
/// (`noinline_for_stack`): the registry socket and task records it builds are
/// never live while the image preparation above runs its deep path through
/// image open, loader and inode build (KI-1391).
/// # C: O(descriptors); # Sleeps: yes
#[inline(never)]
fn assemble_child(cur: &sched::Task, tid: u32, continuation: crate::pe_exec::PeLaunchContinuation, identity: ChildIdentity<'_>,
    catalog: Option<Arc<pe::catalog::ModuleCatalog>>, bootstrap: Option<Arc<sched::nt_bootstrap::NtBootstrap>>,
    unixlib_search: Option<Arc<elf::UnixlibSearch>>, handles: sched::nt_object::NtHandleTable, parent: Option<&sched::Task>)
    -> Result<(Arc<sched::Task>, crate::pe_exec::PeLaunchContinuation), u64> {
    let prepared = continuation.prepared();
    // Each process owns its registry connection, as each process owns its
    // own server channel: the child gets a new stream to the same service,
    // never its creator's, so no two processes' frames meet on one stream.
    let registry = match cur.thread_group.nt_registry_endpoint() {
        Some(endpoint) => match crate::nt_registry_connect::for_child(&endpoint) { Ok(own) => Some(own), Err(status) => return Err(status) },
        None => None,
    };

    // Everything above is private and fallible.  From here the task is built
    // unpublished, so a caller cannot observe an image without its PEB/TEB.
    // SAFETY: new_user_task_unpublished builds a task nobody can observe until
    // publish_new_task; every failure below drops it unpublished.
    let child = match unsafe { sched::live::new_user_task_unpublished(tid, 0, 0,
        "nt-process", Arc::clone(&prepared.mm)) } {
        Ok(task) => task,
        Err(_) => return Err(NO_MEMORY),
    };
    if child.alloc_pid_mappings(&[], true).is_err() { return Err(NO_MEMORY); }
    child.parent_tid.store(cur.tid, Ordering::Release);
    child.exit_signal.store(sched::signum::Signum::Sigchld as u8, Ordering::Release);
    child.inherit_fs_context_from(cur, false);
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
    child.thread_group.set_nt_thread_start(prepared.process.thread_start);
    super::identity::publish(&child, crate::nt_process_naming::comm_of(identity.image_path), identity.host_path, identity.command);
    if let Some(catalog) = catalog { child.thread_group.set_nt_module_catalog(catalog); }
    *child.thread_group.nt_runtime_file.lock() = cur.thread_group.nt_runtime_file.lock().clone();
    child.thread_group.set_nt_bootstrap(bootstrap);
    child.thread_group.set_nt_unixlib_search(unixlib_search);
    child.thread_group.set_nt_registry_endpoint(registry);
    // The child joins its parent's station and desktop before publication. A
    // child without membership could create no window that resolves against
    // the desktop root, and inheriting the objects rather than their names is
    // what keeps one canonical hierarchy instead of a per-process lookup.
    let parent = parent.unwrap_or(cur);
    child.thread_group.nt_parent_pid.store(parent.tgid.load(core::sync::atomic::Ordering::Acquire), core::sync::atomic::Ordering::Release);
    if let Err(error) = super::inherit_desktop_membership(parent, &child) {
        let _ = error;
        return Err(INVALID_PARAMETER);
    }
    // The child owns an independent descriptor snapshot, as after fork and
    // exec; a shared Arc would make parent-side closes visible in the child.
    if let Some(fd) = cur.clone_fd_table() {
        // SAFETY: replace_fd_table runs on the unpublished child, which no other
        // context can reach before publication.
        unsafe { child.replace_fd_table(Some(Arc::new(attrs::child_descriptors(&fd)))); }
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
