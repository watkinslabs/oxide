//! Boot-time object namespace: the directories, links and kernel objects a
//! fresh object manager holds before any process runs.
//!
//! Sessions: `\Sessions\<id>\BaseNamedObjects` is where Win32 names live. For
//! session 0 it is a link to the root `\BaseNamedObjects`; any other session
//! owns its own directory. Inside each, `Global` links to `\BaseNamedObjects`,
//! `Local` to the session's own directory and `Session` to
//! `\Sessions\BNOLINKS`, which links every session id to its directory.
use super::*;

/// Session processes run in; its `BaseNamedObjects` is the root one.
pub const SYSTEM_SESSION: u32 = 0;
/// Interactive session seeded beside the system session.
pub const DEFAULT_SESSION: u32 = syscall::nt_exec::INTERACTIVE_SESSION;

/// Root directory holding every session-global Win32 name.
pub const BASE_NAMED_OBJECTS: &str = "\\BaseNamedObjects";
/// Directory of per-session directories.
pub const SESSIONS: &str = "\\Sessions";
/// Directory linking each session id to its `BaseNamedObjects`.
pub const SESSION_BNO_LINKS: &str = "\\Sessions\\BNOLINKS";

/// Root-level directories.
const DIRECTORIES: [&str; 15] = ["\\", "\\KnownDlls", BASE_NAMED_OBJECTS, "\\KernelObjects", "\\Device", "\\Device\\NamedPipe", MAILSLOT_DEVICE, OBJECT_TYPES,
    "\\??", SESSIONS, SESSION_BNO_LINKS, "\\Windows", "\\Windows\\WindowStations", "\\Driver", "\\NLS"];

/// Kernel memory-condition events: low ones start reset, high ones set.
const KERNEL_EVENTS: [(&str, bool); 6] = [
    ("\\KernelObjects\\LowMemoryCondition", false), ("\\KernelObjects\\LowPagedPoolCondition", false),
    ("\\KernelObjects\\LowNonPagedPoolCondition", false), ("\\KernelObjects\\HighMemoryCondition", true),
    ("\\KernelObjects\\HighPagedPoolCondition", true), ("\\KernelObjects\\HighNonPagedPoolCondition", true)];
/// Keyed event critical sections fall back to when out of memory.
const CRIT_SEC_KEYED_EVENT: &str = "\\KernelObjects\\CritSecOutOfMemoryEvent";

/// Directory holding one type object per object type.
pub const OBJECT_TYPES: &str = "\\ObjectTypes";
/// Device whose file open is the Unix null device.
pub const NULL_DEVICE: &str = "\\Device\\Null";
const NULL_DEVICE_PATH: &str = "/dev/null";
/// Mailslot device; every mailslot is named below it.
pub const MAILSLOT_DEVICE: &str = super::super::mailslot::uapi::MAILSLOT_DEVICE;
/// Socket device a Winsock provider opens.
pub const AFD_DEVICE: &str = "\\Device\\Afd";
/// DOS names of the null and mailslot devices.
const DOS_DEVICE_LINKS: [(&str, &str); 2] = [("\\??\\NUL", NULL_DEVICE), ("\\??\\MAILSLOT", MAILSLOT_DEVICE)];

/// `\??` links: `GLOBALROOT` to the root, `Global` to `\??` itself.
const DOS_ROOT_LINKS: [(&str, &str); 2] = [("\\??\\GLOBALROOT", "\\"), ("\\??\\Global", DOS_DEVICES)];

/// Link a permanent seeded object at `path`, whose directory exists.
fn push(namespace: &mut Namespace, path: String, make: impl FnOnce(u64) -> Arc<NtObject>) {
    let id = namespace.next_id.fetch_add(1, Ordering::Relaxed);
    let object = make(id);
    if path == "\\" { namespace.root = Some(object); return; }
    let mut trail = Vec::new();
    let name = NsName::Absolute(path);
    let Place::Free(parent, leaf) = place(namespace, &name, false, &mut trail) else {
        hal::kassert!(false, "seeded object namespace path is not free below a directory");
        return;
    };
    if name.absolute() == Some(super::super::pipe::uapi::NAMED_PIPE_DEVICE) { namespace.pipe_dir = Some(Arc::clone(&object)); }
    if name.absolute() == Some(MAILSLOT_DEVICE) { namespace.mailslot_dir = Some(Arc::clone(&object)); }
    if name.absolute() == Some(AFD_DEVICE) { namespace.socket_device = Some(Arc::clone(&object)); }
    tree::link(namespace, &parent, leaf, &object, true);
}

fn directory(namespace: &mut Namespace, path: String) { push(namespace, path, |id| NtObject::new(NtObjectType::Directory, id)); }

fn link(namespace: &mut Namespace, path: String, target: String) { push(namespace, path, |id| NtObject::new_symbolic_link(id, target)); }

/// Path of session `id`'s `BaseNamedObjects` as seen through `\Sessions`.
/// # C: O(1)
pub fn session_base_named_objects(id: u32) -> String { alloc::format!("{SESSIONS}\\{id}\\BaseNamedObjects") }

fn session(namespace: &mut Namespace, id: u32) {
    let root = alloc::format!("{SESSIONS}\\{id}");
    directory(namespace, root.clone());
    directory(namespace, alloc::format!("{root}\\DosDevices"));
    let bno = if id == SYSTEM_SESSION {
        link(namespace, alloc::format!("{root}\\BaseNamedObjects"), BASE_NAMED_OBJECTS.into());
        link(namespace, alloc::format!("{root}\\Windows"), "\\Windows".into());
        String::from(BASE_NAMED_OBJECTS)
    } else {
        let bno = alloc::format!("{root}\\BaseNamedObjects");
        directory(namespace, bno.clone());
        directory(namespace, alloc::format!("{root}\\Windows"));
        directory(namespace, alloc::format!("{root}\\Windows\\WindowStations"));
        bno
    };
    link(namespace, alloc::format!("{bno}\\Global"), BASE_NAMED_OBJECTS.into());
    link(namespace, alloc::format!("{bno}\\Local"), bno.clone());
    link(namespace, alloc::format!("{bno}\\Session"), SESSION_BNO_LINKS.into());
    link(namespace, alloc::format!("{SESSION_BNO_LINKS}\\{id}"), bno);
}

/// Populate the namespace once. # C: O(seeded names)
pub(super) fn seed(namespace: &mut Namespace) {
    if namespace.root.is_some() { return; }
    for path in DIRECTORIES { directory(namespace, path.into()); }
    session(namespace, SYSTEM_SESSION);
    session(namespace, DEFAULT_SESSION);
    // `\DosDevices` is the root's link to the DOS device directory, so both
    // spellings reach one directory and one set of drive links.
    link(namespace, DOS_DEVICES_LINK.into(), DOS_DEVICES.into());
    for (path, target) in DOS_ROOT_LINKS { link(namespace, path.into(), target.into()); }
    // `\??\PIPE` reaches the named-pipe device that owns every pipe name.
    link(namespace, super::super::pipe::uapi::NAMED_PIPE_LINK.into(), super::super::pipe::uapi::NAMED_PIPE_DEVICE.into());
    // The mount point manager device and its DOS name.
    push(namespace, MOUNT_MANAGER_DEVICE.into(), |id| NtObject::new(NtObjectType::Device, id));
    link(namespace, MOUNT_MANAGER_LINK.into(), MOUNT_MANAGER_DEVICE.into());
    // The console device and the DOS names of the caller's console.
    push(namespace, super::super::condrv::CONDRV_DEVICE.into(), |id| NtObject::new(NtObjectType::Device, id));
    for (path, target) in CONSOLE_LINKS { link(namespace, path.into(), target.into()); }
    push(namespace, NULL_DEVICE.into(), |id| NtObject::new_unix_device(id, NULL_DEVICE_PATH));
    push(namespace, AFD_DEVICE.into(), |id| NtObject::new(NtObjectType::Device, id));
    for (path, target) in DOS_DEVICE_LINKS { link(namespace, path.into(), target.into()); }
    for name in super::super::TYPE_NAMES {
        push(namespace, alloc::format!("{OBJECT_TYPES}\\{name}"), |id| NtObject::new(NtObjectType::Type, id));
    }
    for (path, signaled) in KERNEL_EVENTS { push(namespace, path.into(), |id| NtObject::new_event(id, true, signaled)); }
    push(namespace, CRIT_SEC_KEYED_EVENT.into(), NtObject::new_keyed_event);
}
