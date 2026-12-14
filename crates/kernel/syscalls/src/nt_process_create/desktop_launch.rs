//! Starting the desktop process for the calling thread's desktop (`31fl§6`).
//!
//! The first desktop-window request that finds none starts the desktop
//! process image in desktop mode, a child of the requester carrying the
//! requester's environment and standard-error handle, joined to the
//! requester's station and desktop, running at once, with a duplicate of the
//! requester's primary token and its credentials. Inputs are fixed by
//! `nt_desktop_process`; the transaction is NtCreateUserProcess's own.
use alloc::{string::String, sync::Arc, vec::Vec};
use crate::nt_desktop_process as policy;

/// Process-parameter offsets the launch reads from the requester.
const PEB_PROCESS_PARAMETERS_OFF: u64 = 0x20;
const PARAM_STD_ERROR_OFF: u64 = 0x30;

/// Start the desktop process; its thread group, or `None` when the image or
/// any creation step fails (the requester then forces the thread-less
/// desktop window). # C: O(image + environment); # Sleeps: yes
/// # Ctx: NT syscall work fn of the requester, no GUI lock held
pub(crate) fn start_for_current() -> Option<Arc<sched::thread_group::ThreadGroup>> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    let request = desktop_request(&cur)?;
    let (child, continuation) = crate::nt_process_build::child::build_child(&cur, request).ok()?;
    sched::nt_object::place_new_process(&cur.thread_group, &child.thread_group,
        sched::nt_cid::process_id(&child.thread_group), false, &[]).ok()?;
    let _ = continuation.take();
    sched::live::publish_new_task(&child);
    sched::live::wake_new_task(&child);
    Some(Arc::clone(&child.thread_group))
}

// Finish copying the requester's parameters before entering the image loader.
// Only the owned request pointer remains live across the interpreter lookup.
#[inline(never)]
fn desktop_request(cur: &sched::Task) -> Option<alloc::boxed::Box<crate::nt_process_build::child::OwnedRequest>> {
    let params = uaccess::get_user_u64(cur.nt_peb().checked_add(PEB_PROCESS_PARAMETERS_OFF)?).ok()?;
    let environment = super::read_environment(uaccess::get_user_u64(params.checked_add(super::PARAM_ENVIRONMENT_OFF)?).ok()?)?;
    let std_error = uaccess::get_user_u64(params.checked_add(PARAM_STD_ERROR_OFF)?).ok()?;
    let units: Vec<u16> = policy::IMAGE_NAME.encode_utf16().collect();
    let (image, image_path) = crate::nt_process_create_attrs::image_paths(&units)?;
    let request = crate::nt_process_build::child::OwnedRequest { parent: None, image, image_path, command: String::from(policy::COMMAND_LINE), environment,
        current_directory: String::from(policy::SYSTEM_DIRECTORY), current_directory_handle: 0, image_key_missing: true,
        handles: super::handles::plan(cur.thread_group.nt_handles(), false, None, 0, [0, 0, std_error]), startup: None,
        token: sched::nt_object::process_token(cur) };
    Some(alloc::boxed::Box::new(request))
}
