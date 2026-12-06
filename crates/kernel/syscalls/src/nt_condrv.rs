//! Console-device ABI shim: opens of `\Device\ConDrv` names, control
//! requests, reads, writes and flushes on console handles, and the host's
//! request pump. Session state and queue order are
//! `sched::nt_object::condrv`'s; name and reply decisions are
//! `nt_condrv_policy`'s.

#![cfg(target_os = "oxide-kernel")]

extern crate alloc;
use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;
use sched::nt_object::condrv::uapi::*;
use sched::nt_object::condrv::{self as cd, ConDrvConsole, ConDrvObject, ConDrvServer, ConDrvSession, ConDrvSubmit};
use sched::nt_object::NtObject;
use crate::nt_condrv_policy::{self as policy, DeviceMember, RelativeMember};

const STATUS_NOT_SUPPORTED: u32 = 0xc000_00bb;
const STATUS_NOT_IMPLEMENTED: u32 = 0xc000_0002;
const STATUS_OBJECT_TYPE_MISMATCH: u32 = 0xc000_0024;
const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xc000_0010;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;

/// One answered console operation.
pub(crate) struct Reply { pub status: u32, pub information: u64, pub output: Vec<u8> }

impl Reply {
    fn status(status: u32) -> Self { Self { status, information: 0, output: Vec::new() } }
}

fn console_object(table: &sched::nt_object::NtHandleTable, console: Arc<ConDrvConsole>) -> Arc<NtObject> {
    let sync = console.session().console_sync();
    table.new_condrv(ConDrvObject::Console(console), Some(sync))
}

fn buffer_object(table: &sched::nt_object::NtHandleTable, buffer: Arc<cd::ConDrvScreenBuffer>) -> Arc<NtObject> {
    let sync = buffer.session().console_sync();
    table.new_condrv(ConDrvObject::ScreenBuffer(buffer), Some(sync))
}

/// Open of a name relative to a console-device root handle; `None` when
/// the root is not a console-device handle. # C: O(name)
pub(crate) fn open_at_root(cur: &sched::Task, output: u64, desired: u32, attrs: u64) -> Option<u64> {
    use crate::nt_object_name as record;
    let table = cur.thread_group.nt_handles();
    let root = uaccess::get_user_u64(attrs.checked_add(record::ATTRIBUTES_ROOT_DIRECTORY)?).ok()?;
    if root == 0 || root > u32::MAX as u64 { return None; }
    let root = table.get(sched::nt_object::NtHandle::from_raw(root as u32), 0)?;
    let root = root.condrv()?;
    let name = crate::nt_directory::read_name(uaccess::get_user_u64(attrs.checked_add(record::ATTRIBUTES_OBJECT_NAME)?).ok()?);
    let opened = match name { Some(name) => open_relative(cur, &table, root, &name), None => Err(policy::STATUS_OBJECT_NAME_NOT_FOUND) };
    Some(install(&table, output, desired, opened))
}

/// Open of an object path below `\Device\ConDrv`; `None` for any other
/// name. # C: O(depth × N_namespace)
pub(crate) fn open_named(cur: &sched::Task, output: u64, desired: u32, attrs: u64) -> Option<u64> {
    let table = cur.thread_group.nt_handles();
    let path = crate::nt_directory::resolve_object_path(attrs, &table).ok()?;
    let opened = match policy::device_member(&path)? {
        Ok(member) => open_member(cur, &table, member, crate::nt_file_policy::granted_access(desired)),
        Err(status) => Err(status),
    };
    Some(install(&table, output, desired, opened))
}

fn install(table: &sched::nt_object::NtHandleTable, output: u64, desired: u32, opened: Result<Arc<NtObject>, u32>) -> u64 {
    let object = match opened { Ok(object) => object, Err(status) => return u64::from(status) };
    let Some(handle) = table.insert(object, crate::nt_file_policy::granted_access(desired)) else { return u64::from(cd::STATUS_NO_MEMORY); };
    if uaccess::put_user_u64(output, u64::from(handle.raw())).is_err() {
        let _ = crate::nt_dispatch::close_native_handle(table, handle.raw());
        return u64::from(cd::STATUS_INVALID_PARAMETER);
    }
    u64::from(cd::STATUS_SUCCESS)
}

fn open_member(cur: &sched::Task, table: &sched::nt_object::NtHandleTable, member: DeviceMember, access: u32) -> Result<Arc<NtObject>, u32> {
    let attached = cur.thread_group.nt_console();
    let need = || attached.clone().ok_or(cd::STATUS_INVALID_HANDLE);
    let active = |console: &Arc<ConDrvConsole>| console.session().active(console.generation()).ok_or(cd::STATUS_INVALID_HANDLE);
    Ok(match member {
        DeviceMember::Bare | DeviceMember::Console => {
            let output = policy::bare_device_is_output(access, attached.is_some())?;
            let console = need()?;
            if output { buffer_object(table, active(&console)?) } else { console_object(table, console) }
        }
        DeviceMember::CurrentIn => console_object(table, need()?),
        DeviceMember::CurrentOut => buffer_object(table, active(&need()?)?),
        DeviceMember::Input => table.new_condrv(ConDrvObject::Input, Some(need()?.session().console_sync())),
        DeviceMember::Output => table.new_condrv(ConDrvObject::Output, Some(need()?.session().console_sync())),
        DeviceMember::ScreenBuffer => {
            let console = need()?;
            buffer_object(table, console.session().create_screen_buffer(console.generation())?)
        }
        DeviceMember::Server => {
            let server = ConDrvServer::new();
            let sync = server.session().server_sync();
            table.new_condrv(ConDrvObject::Server(server), Some(sync))
        }
        DeviceMember::Connection => {
            if attached.is_some() { return Err(cd::STATUS_ACCESS_DENIED); }
            table.new_condrv(ConDrvObject::Connection, None)
        }
    })
}

fn open_relative(cur: &sched::Task, table: &sched::nt_object::NtHandleTable, root: &ConDrvObject, name: &str) -> Result<Arc<NtObject>, u32> {
    let member = policy::relative_member(name, matches!(root, ConDrvObject::Console(_)))?;
    match (root, member) {
        (ConDrvObject::Server(server), RelativeMember::Reference) => Ok(console_object(table, server.session().create_console()?)),
        (ConDrvObject::Connection, RelativeMember::Reference) =>
            Ok(console_object(table, cur.thread_group.nt_console().ok_or(cd::STATUS_INVALID_HANDLE)?)),
        (ConDrvObject::Console(console), RelativeMember::Connection) => {
            if !cur.thread_group.attach_nt_console(Arc::clone(console)) { return Err(cd::STATUS_ACCESS_DENIED); }
            Ok(table.new_condrv(ConDrvObject::Connection, None))
        }
        _ => Err(policy::STATUS_OBJECT_NAME_NOT_FOUND),
    }
}

/// Wait for a queued request's answer. # Sleeps: yes
fn finish(session: &ConDrvSession, submit: ConDrvSubmit) -> Reply {
    match submit {
        ConDrvSubmit::Done(status) => Reply::status(status),
        // SAFETY: NT syscall work runs in process context and holds no
        // session lock; the session Arc outlives the wait.
        ConDrvSubmit::Queued(id) => match unsafe { session.wait(id, timekeeper::monotonic_ns) } {
            Some(done) => Reply { status: done.status, information: done.information, output: done.output },
            None => Reply::status(cd::STATUS_CANCELLED),
        },
    }
}

fn console_control(console: &Arc<ConDrvConsole>, code: u32, input: Vec<u8>, out_size: usize) -> Reply {
    match code {
        // Console control events have no delivery path to an NT process
        // yet (KI-1411); the request is refused rather than dropped.
        IOCTL_CONDRV_CTRL_EVENT => Reply::status(if input.len() != 8 { cd::STATUS_INVALID_PARAMETER } else { STATUS_NOT_IMPLEMENTED }),
        IOCTL_CONDRV_GET_PROCESS_LIST => {
            let (status, output) = cd::process_list_reply(&attached_processes(console), out_size);
            Reply { status, information: output.len() as u64, output }
        }
        _ => finish(console.session(), console.session().console_ioctl(console.generation(), code, input, out_size)),
    }
}

fn buffer_control(buffer: &Arc<cd::ConDrvScreenBuffer>, code: u32, input: Vec<u8>, out_size: usize) -> Reply {
    finish(buffer.session(), buffer.session().screen_buffer_ioctl(buffer, code, input, out_size))
}

/// Process ids attached to `console`, ascending. # C: O(N_tasks)
fn attached_processes(console: &Arc<ConDrvConsole>) -> Vec<u32> {
    let mut pids: Vec<u32> = sched::registry::snapshot().into_iter()
        .filter(|task| task.tid == task.tgid.load(Ordering::Acquire) && task.is_nt_personality())
        .filter(|task| task.thread_group.nt_console().is_some_and(|attached| Arc::ptr_eq(&attached, console)))
        .map(|task| sched::nt_cid::process_id(&task.thread_group)).collect();
    pids.sort_unstable();
    pids
}

/// NT client id (`31f§4`) of the caller's parent process; 0 if none.
fn parent_process(cur: &sched::Task) -> u32 {
    let leader = sched::registry::lookup(cur.tgid.load(Ordering::Acquire));
    let parent = leader.map_or(0, |leader| leader.parent_tid.load(Ordering::Acquire));
    sched::registry::lookup(parent).map_or(0, |task| sched::nt_cid::process_id(&task.thread_group))
}

fn bind_pid(cur: &sched::Task, input: &[u8]) -> u32 {
    let pid = match cd::bind_pid_target(input, cur.thread_group.nt_console().is_some(), parent_process(cur)) { Ok(pid) => pid, Err(status) => return status };
    let Some(task) = sched::nt_cid::lookup_process(pid).and_then(|group| group.leader_task())
        .filter(|task| task.is_nt_personality()) else { return cd::STATUS_INVALID_PARAMETER; };
    let Some(console) = task.thread_group.nt_console() else { return cd::STATUS_ACCESS_DENIED; };
    if cur.thread_group.attach_nt_console(console) { cd::STATUS_SUCCESS } else { cd::STATUS_INVALID_HANDLE }
}

/// A control request on console-device object `object`. # Sleeps: yes
/// # C: O(input + output)
pub(crate) fn control(cur: &sched::Task, object: &ConDrvObject, code: u32, input: Vec<u8>, out_size: usize) -> Reply {
    match object {
        ConDrvObject::Console(console) => console_control(console, code, input, out_size),
        ConDrvObject::Input => match cur.thread_group.nt_console() {
            Some(console) => console_control(&console, code, input, out_size),
            None => Reply::status(cd::STATUS_INVALID_HANDLE),
        },
        ConDrvObject::ScreenBuffer(buffer) => buffer_control(buffer, code, input, out_size),
        ConDrvObject::Output => match cur.thread_group.nt_console().and_then(|console| console.session().active(console.generation())) {
            Some(buffer) => buffer_control(&buffer, code, input, out_size),
            None => Reply::status(cd::STATUS_INVALID_HANDLE),
        },
        ConDrvObject::Connection => Reply::status(if code == IOCTL_CONDRV_BIND_PID { bind_pid(cur, &input) } else { STATUS_NOT_SUPPORTED }),
        ConDrvObject::Server(server) => Reply::status(match code {
            IOCTL_CONDRV_CTRL_EVENT if input.len() != 8 => cd::STATUS_INVALID_PARAMETER,
            IOCTL_CONDRV_CTRL_EVENT if !server.session().hosts_console() => cd::STATUS_INVALID_HANDLE,
            // Delivery of console control events: KI-1411.
            IOCTL_CONDRV_CTRL_EVENT => STATUS_NOT_IMPLEMENTED,
            IOCTL_CONDRV_SETUP_INPUT if input.len() != 4 || out_size != 0 => cd::STATUS_INVALID_PARAMETER,
            // Clearing the terminal input is the windowed host's only use;
            // taking over a terminal is the unix-console path (KI-1412).
            IOCTL_CONDRV_SETUP_INPUT if input == [0; 4] => cd::STATUS_SUCCESS,
            IOCTL_CONDRV_SETUP_INPUT => STATUS_NOT_IMPLEMENTED,
            _ => cd::STATUS_INVALID_HANDLE,
        }),
    }
}

/// `NtReadFile`/`NtWriteFile` on console-device object `object`: a line
/// read of console input, or a write to a screen buffer. # Sleeps: yes
/// # C: O(length)
pub(crate) fn file_io(cur: &sched::Task, object: &ConDrvObject, buffer: u64, length: u32, write: bool) -> Result<Reply, u64> {
    let console = || cur.thread_group.nt_console();
    if write {
        let target = match object {
            ConDrvObject::ScreenBuffer(buffer) => Some(Arc::clone(buffer)),
            ConDrvObject::Output => console().and_then(|console| console.session().active(console.generation())),
            _ => return Ok(Reply::status(STATUS_OBJECT_TYPE_MISMATCH)),
        };
        let Some(target) = target else { return Ok(Reply::status(cd::STATUS_INVALID_HANDLE)); };
        let mut data = alloc::vec![0u8; length as usize];
        if uaccess::copy_from_user(&mut data, buffer).is_err() { return Err(STATUS_ACCESS_VIOLATION); }
        return Ok(finish(target.session(), target.session().screen_buffer_write(&target, data)));
    }
    let source = match object {
        ConDrvObject::Console(console) => Some(Arc::clone(console)),
        ConDrvObject::Input => console(),
        _ => return Ok(Reply::status(STATUS_OBJECT_TYPE_MISMATCH)),
    };
    let Some(source) = source else { return Ok(Reply::status(cd::STATUS_INVALID_HANDLE)); };
    let reply = finish(source.session(), source.session().console_read(source.generation(), length as usize));
    if !reply.output.is_empty() && uaccess::copy_to_user(buffer, &reply.output).is_err() { return Err(STATUS_ACCESS_VIOLATION); }
    Ok(reply)
}

/// `NtFlushBuffersFile` on console-device object `object`. # C: O(1)
pub(crate) fn flush(cur: &sched::Task, object: &ConDrvObject) -> u32 {
    let console = match object {
        ConDrvObject::Console(console) => Some(Arc::clone(console)),
        ConDrvObject::Input => cur.thread_group.nt_console(),
        _ => return STATUS_OBJECT_TYPE_MISMATCH,
    };
    match console { Some(console) => console.session().console_flush(console.generation()), None => cd::STATUS_INVALID_HANDLE }
}

/// File-system information on console-device object `object`. # C: O(1)
pub(crate) fn volume_information(object: &ConDrvObject, class: u32, length: usize) -> (u32, Vec<u8>) {
    match object {
        ConDrvObject::Server(_) | ConDrvObject::Connection => (STATUS_OBJECT_TYPE_MISMATCH, Vec::new()),
        _ => policy::device_information(class, length),
    }
}

/// File information on a console-device object: none is kept. # C: O(1)
pub(crate) const fn file_information() -> u32 { STATUS_INVALID_DEVICE_REQUEST }
