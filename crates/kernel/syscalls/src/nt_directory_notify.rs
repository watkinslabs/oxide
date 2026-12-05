//! Native `NtNotifyChangeDirectoryFile` over the VFS directory-entry
//! observer: creations, deletions, renames, writes and metadata changes.
//!
//! Waits are queued on the directory's file object (`sched::nt_object`
//! `DirWatch`) and report through `nt_io_report` into the issuing process.

#![cfg(target_os = "oxide-kernel")]

use alloc::{boxed::Box, sync::{Arc, Weak}, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};
use sched::nt_object::{ChangeRecord, DirWatch, DirWatchEnd, IoCancel, IoOwner, NotifySpec, NtObject};
use sync::{Spinlock, TaskList as NtDirectoryWatchLock};
use syscall::nt::NtCall;
use crate::nt_io_report::{Delivery, IoReport};

const STATUS_SUCCESS: u64 = 0;
const STATUS_PENDING: u64 = 0x0000_0103;
const STATUS_CANCELLED: u32 = 0xc000_0120;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;
const EVENT_MODIFY_STATE: u32 = 0x0002;

/// Directory file objects that have queued change waits, for the VFS dirent
/// observer to find by inode. Weak: the waits live on the object and retire
/// with its last handle; this index never keeps an object alive.
static WATCHED: Spinlock<Vec<Weak<NtObject>>, NtDirectoryWatchLock> = Spinlock::new(Vec::new());
static HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);

pub fn dispatch(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Some(buffer_size) = crate::nt_dispatch::stack_argument(6) else { return STATUS_INVALID_PARAMETER; };
    let Some(filter) = crate::nt_dispatch::stack_argument(7) else { return STATUS_INVALID_PARAMETER; };
    let Some(subtree) = crate::nt_dispatch::stack_argument(8) else { return STATUS_INVALID_PARAMETER; };
    let args = [call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4, call.args.a5];
    let Some(request) = crate::nt_file_sig::directory_watch(args, [buffer_size, filter, subtree]) else {
        return STATUS_INVALID_PARAMETER;
    };
    if let Err(status) = crate::nt_directory_notify_policy::admit(request.io_status, request.filter) { return status; }
    let (filter, subtree) = (request.filter, request.subtree);
    // The directory is judged by type alone; a wait needs no right on it.
    let table = cur.thread_group.nt_handles();
    let file_handle = sched::nt_object::NtHandle::from_raw(request.directory);
    let Some(file_object) = table.get(file_handle, 0) else { return STATUS_INVALID_HANDLE; };
    let is_directory = file_object.kind() == sched::nt_object::NtObjectType::File
        && file_object.file().is_some_and(|file| file.inode().file_type() == vfs::FileType::Directory);
    if !is_directory { return STATUS_OBJECT_TYPE_MISMATCH; }
    // The event is optional; a named one must be an event the caller may set.
    if request.event != 0 {
        let event_handle = sched::nt_object::NtHandle::from_raw(request.event);
        if let Err(error) = table.get_checked(event_handle, Some(sched::nt_object::NtObjectType::Event), EVENT_MODIFY_STATE) { return u64::from(error.status()); }
    }
    // The record, status block, APC or port packet, and event are delivered
    // into the issuing process wherever the change is observed. A wait on a
    // synchronous handle returns pending as well.
    let report = IoReport { event: u64::from(request.event), apc: request.apc, apc_context: request.apc_context, io_status: request.io_status, buffer: request.buffer };
    let Some(delivery) = Delivery::new(&cur, &file_object, report) else { return STATUS_INVALID_PARAMETER; };
    delivery.arm();
    let length = crate::nt_directory_notify_policy::record_capacity(request.buffer, request.length);
    let owner = IoOwner::issued(&cur, &file_object, request.io_status, request.apc_context, u64::from(request.event));
    let spec = NotifySpec { filter, subtree, want_data: request.buffer != 0 };
    file_object.add_dir_watch(spec, DirWatch::new(owner, Box::new(move |end| match end {
        DirWatchEnd::Changes(records) => {
            let (status, data) = change_report(records, length);
            delivery.deliver(status as u32, data.len() as u64, &data);
        }
        DirWatchEnd::Status(status) => delivery.deliver(status, 0, &[]),
    })));
    if !HOOK_INSTALLED.swap(true, Ordering::AcqRel) { vfs::set_dirent_observer_hook(observe); }
    let mut watched = WATCHED.lock();
    watched.retain(|entry| entry.strong_count() != 0);
    if !watched.iter().any(|entry| core::ptr::eq(entry.as_ptr(), Arc::as_ptr(&file_object))) { watched.push(Arc::downgrade(&file_object)); }
    STATUS_PENDING
}

/// `NtCancelIoFile[Ex]` over the change waits queued on `object`. # C: O(N_watches)
pub fn cancel(cur: &sched::Task, object: &NtObject, ex: bool, io: Option<u64>) -> bool {
    let pid = cur.thread_group.leader_pid().tid;
    object.cancel_dir_watches(if ex { IoCancel::Process { pid, io_status: io } } else { IoCancel::Thread { pid, tid: cur.tid } }, STATUS_CANCELLED)
}

/// The VFS directory-entry observer: queue the change on every watched
/// directory it falls in, the directory itself or, for a subtree watch,
/// one above it. # C: O(N_watched × depth)
fn observe(parent: &vfs::InodeRef, leaf: &str, child_dir: bool, class: u32, cookie: u32) {
    use crate::nt_directory_notify_policy as policy;
    let filter = policy::filter_of(class, child_dir);
    if filter == 0 { return; }
    let action = policy::action_of(class);
    let objects: Vec<Arc<NtObject>> = {
        let mut watched = WATCHED.lock();
        watched.retain(|entry| entry.strong_count() != 0);
        watched.iter().filter_map(Weak::upgrade).collect()
    };
    for object in objects {
        let Some(directory) = object.file() else { continue };
        if Arc::ptr_eq(directory.inode(), parent) {
            object.dir_changed(filter, false, ChangeRecord { action, cookie, name: leaf.into() });
            continue;
        }
        if !object.dir_notify_spec().is_some_and(|spec| spec.subtree) { continue; }
        let Some(name) = nested_name(directory.inode(), parent, leaf) else { continue };
        object.dir_changed(filter, true, ChangeRecord { action, cookie, name });
    }
}

/// Deepest directory chain a nested change is traced through.
const MAX_NESTING: usize = 256;

/// Path of `leaf` below `directory` when `parent` lies under it, found by
/// walking the parent's named dentry up to the watched directory. # C: O(depth)
fn nested_name(directory: &vfs::InodeRef, parent: &vfs::InodeRef, leaf: &str) -> Option<alloc::string::String> {
    let mut inner_first = Vec::new();
    let mut dentry = vfs::d_find_hashed_alias(parent)?;
    for _ in 0..MAX_NESTING {
        inner_first.push(dentry.name());
        let up = dentry.parent()?;
        if Arc::ptr_eq(&up, &dentry) { return None; }
        if up.inode().is_some_and(|inode| Arc::ptr_eq(&inode, directory)) {
            return Some(crate::nt_directory_notify_policy::relative_name(&inner_first, leaf));
        }
        dentry = up;
    }
    None
}

/// Status and bytes a wait completes with for `records` in a `length`-byte
/// buffer: renames paired within the list, too many or none
/// `STATUS_NOTIFY_ENUM_DIR`. # C: O(records)
fn change_report(records: &[ChangeRecord], length: usize) -> (u64, Vec<u8>) {
    let actions = crate::nt_directory_notify_policy::paired_actions(&records.iter().map(|record| (record.action, record.cookie)).collect::<Vec<_>>());
    let named: Vec<(u32, &str)> = actions.iter().zip(records).map(|(action, record)| (*action, record.name.as_str())).collect();
    match crate::nt_directory_notify_policy::encode_records(&named, length) { Ok(bytes) => (STATUS_SUCCESS, bytes), Err(status) => (status, Vec::new()) }
}
