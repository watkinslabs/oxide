// Access masks for the NT object types this shim creates handles to. Every
// type names the rights it answers for and the four generic rights a caller
// may ask in place of them; a generic right names the specific set the type
// maps it to and reaches the handle only in that mapped form. Ungated so the
// mapping each type publishes is testable without a target build.

/// Rights every object type carries together.
pub const STANDARD_RIGHTS_REQUIRED: u32 = 0x000f_0000;
/// Read of the object's own security, which the three directional standard
/// rights all resolve to.
pub const READ_CONTROL: u32 = 0x0002_0000;
pub const STANDARD_RIGHTS_READ: u32 = READ_CONTROL;
pub const STANDARD_RIGHTS_WRITE: u32 = READ_CONTROL;
pub const STANDARD_RIGHTS_EXECUTE: u32 = READ_CONTROL;
/// Wait on the object as a synchronisation object.
pub const SYNCHRONIZE: u32 = 0x0010_0000;
/// Ask for every right the type grants, resolved at handle creation.
pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

pub const GENERIC_READ: u32 = 0x8000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
pub const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_MASK: u32 = GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL;

/// One object type's access contract: the rights it answers for, and the
/// specific rights each of the four generic rights expands to.
pub struct ObjectAccess {
    pub valid: u32, pub read: u32, pub write: u32, pub exec: u32, pub all: u32,
    /// Rights a grant carries implicitly once it holds every right of the
    /// first mask: `(held, implied)`, applied after the generic expansion.
    pub implied: &'static [(u32, u32)],
}

impl ObjectAccess {
    /// Expand the generic rights of a request into the specific rights this
    /// type maps them to. A request for the maximum allowed resolves to every
    /// right the type grants. No generic bit survives. # C: O(1)
    pub const fn map(&self, desired: u32) -> u32 {
        let access = if desired & MAXIMUM_ALLOWED != 0 { (desired & !MAXIMUM_ALLOWED) | GENERIC_ALL } else { desired };
        self.map_generic(access)
    }

    /// The type's own mapping of a request: each generic right becomes its
    /// specific rights, then the rights the grant implies are added;
    /// `MAXIMUM_ALLOWED` is left for the access check. # C: O(1)
    pub const fn map_generic(&self, desired: u32) -> u32 {
        let mut access = desired;
        if access & GENERIC_READ != 0 { access |= self.read; }
        if access & GENERIC_WRITE != 0 { access |= self.write; }
        if access & GENERIC_EXECUTE != 0 { access |= self.exec; }
        if access & GENERIC_ALL != 0 { access |= self.all; }
        access &= !GENERIC_MASK;
        let mut at = 0;
        while at < self.implied.len() {
            let (held, implied) = self.implied[at];
            if access & held == held { access |= implied; }
            at += 1;
        }
        access
    }
}

pub const EVENT_QUERY_STATE: u32 = 0x0001;
pub const EVENT_MODIFY_STATE: u32 = 0x0002;
pub const EVENT_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | EVENT_QUERY_STATE | EVENT_MODIFY_STATE;
pub static EVENT: ObjectAccess = ObjectAccess { implied: &[],
    valid: EVENT_ALL_ACCESS,
    read: STANDARD_RIGHTS_READ | EVENT_QUERY_STATE,
    write: STANDARD_RIGHTS_WRITE | EVENT_MODIFY_STATE,
    exec: STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE,
    all: EVENT_ALL_ACCESS,
};

pub const MUTANT_QUERY_STATE: u32 = 0x0001;
pub const MUTANT_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | MUTANT_QUERY_STATE;
pub static MUTANT: ObjectAccess = ObjectAccess { implied: &[],
    valid: MUTANT_ALL_ACCESS,
    read: STANDARD_RIGHTS_READ | MUTANT_QUERY_STATE,
    write: STANDARD_RIGHTS_WRITE,
    exec: STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE,
    all: MUTANT_ALL_ACCESS,
};

pub const SEMAPHORE_QUERY_STATE: u32 = 0x0001;
pub const SEMAPHORE_MODIFY_STATE: u32 = 0x0002;
pub const SEMAPHORE_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | SEMAPHORE_QUERY_STATE | SEMAPHORE_MODIFY_STATE;
pub static SEMAPHORE: ObjectAccess = ObjectAccess { implied: &[],
    valid: SEMAPHORE_ALL_ACCESS,
    read: STANDARD_RIGHTS_READ | SEMAPHORE_QUERY_STATE,
    write: STANDARD_RIGHTS_WRITE | SEMAPHORE_MODIFY_STATE,
    exec: STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE,
    all: SEMAPHORE_ALL_ACCESS,
};

pub const TIMER_QUERY_STATE: u32 = 0x0001;
pub const TIMER_MODIFY_STATE: u32 = 0x0002;
pub const TIMER_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | TIMER_QUERY_STATE | TIMER_MODIFY_STATE;
pub static TIMER: ObjectAccess = ObjectAccess { implied: &[],
    valid: TIMER_ALL_ACCESS,
    read: STANDARD_RIGHTS_READ | TIMER_QUERY_STATE,
    write: STANDARD_RIGHTS_WRITE | TIMER_MODIFY_STATE,
    exec: STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE,
    all: TIMER_ALL_ACCESS,
};

pub const IO_COMPLETION_QUERY_STATE: u32 = 0x0001;
pub const IO_COMPLETION_MODIFY_STATE: u32 = 0x0002;
pub const IO_COMPLETION_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | IO_COMPLETION_QUERY_STATE | IO_COMPLETION_MODIFY_STATE;
pub static IO_COMPLETION: ObjectAccess = ObjectAccess { implied: &[],
    valid: IO_COMPLETION_ALL_ACCESS,
    read: STANDARD_RIGHTS_READ | IO_COMPLETION_QUERY_STATE,
    write: STANDARD_RIGHTS_WRITE | IO_COMPLETION_MODIFY_STATE,
    exec: STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE,
    all: IO_COMPLETION_ALL_ACCESS,
};

pub const JOB_OBJECT_ASSIGN_PROCESS: u32 = 0x0001;
pub const JOB_OBJECT_SET_ATTRIBUTES: u32 = 0x0002;
pub const JOB_OBJECT_QUERY: u32 = 0x0004;
pub const JOB_OBJECT_TERMINATE: u32 = 0x0008;
pub const JOB_OBJECT_SET_SECURITY_ATTRIBUTES: u32 = 0x0010;
pub const JOB_OBJECT_IMPERSONATE: u32 = 0x0020;
pub const JOB_OBJECT_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | JOB_OBJECT_ASSIGN_PROCESS
    | JOB_OBJECT_SET_ATTRIBUTES | JOB_OBJECT_QUERY | JOB_OBJECT_TERMINATE | JOB_OBJECT_SET_SECURITY_ATTRIBUTES
    | JOB_OBJECT_IMPERSONATE;
pub static JOB: ObjectAccess = ObjectAccess { implied: &[],
    valid: JOB_OBJECT_ALL_ACCESS,
    read: STANDARD_RIGHTS_READ | JOB_OBJECT_QUERY,
    write: STANDARD_RIGHTS_WRITE | JOB_OBJECT_TERMINATE | JOB_OBJECT_SET_ATTRIBUTES | JOB_OBJECT_ASSIGN_PROCESS,
    exec: STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE,
    all: JOB_OBJECT_ALL_ACCESS,
};

pub const KEYEDEVENT_WAIT: u32 = 0x0001;
pub const KEYEDEVENT_WAKE: u32 = 0x0002;
pub const KEYEDEVENT_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | KEYEDEVENT_WAIT | KEYEDEVENT_WAKE;
/// A keyed event grants no wait-object right through any generic right, yet
/// answers for one asked by name, so a handle to it is waitable only when the
/// caller named the right itself.
pub static KEYED_EVENT: ObjectAccess = ObjectAccess { implied: &[],
    valid: KEYEDEVENT_ALL_ACCESS | SYNCHRONIZE,
    read: STANDARD_RIGHTS_READ | KEYEDEVENT_WAIT,
    write: STANDARD_RIGHTS_WRITE | KEYEDEVENT_WAKE,
    exec: STANDARD_RIGHTS_EXECUTE,
    all: KEYEDEVENT_ALL_ACCESS,
};

pub const DIRECTORY_QUERY: u32 = 0x0001;
pub const DIRECTORY_TRAVERSE: u32 = 0x0002;
pub const DIRECTORY_CREATE_OBJECT: u32 = 0x0004;
pub const DIRECTORY_CREATE_SUBDIRECTORY: u32 = 0x0008;
pub const DIRECTORY_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED
    | DIRECTORY_QUERY | DIRECTORY_TRAVERSE | DIRECTORY_CREATE_OBJECT | DIRECTORY_CREATE_SUBDIRECTORY;
pub static DIRECTORY: ObjectAccess = ObjectAccess { implied: &[],
    valid: DIRECTORY_ALL_ACCESS,
    read: STANDARD_RIGHTS_READ | DIRECTORY_TRAVERSE | DIRECTORY_QUERY,
    write: STANDARD_RIGHTS_WRITE | DIRECTORY_CREATE_SUBDIRECTORY | DIRECTORY_CREATE_OBJECT,
    exec: STANDARD_RIGHTS_EXECUTE | DIRECTORY_TRAVERSE | DIRECTORY_QUERY,
    all: DIRECTORY_ALL_ACCESS,
};

// Key rights and mapping are the NT security model's, which the registry
// owner's access checks use too.
pub use ntsec::access::KEY_ALL_ACCESS;
/// Selects which view of the registry a request means rather than granting a
/// right, so a request carrying it is admitted and it reaches the handle.
pub const KEY_WOW64_RES: u32 = ntsec::access::KEY_WOW64_64KEY | ntsec::access::KEY_WOW64_32KEY;
pub static KEY: ObjectAccess = ObjectAccess { implied: &[],
    valid: KEY_ALL_ACCESS | SYNCHRONIZE | KEY_WOW64_RES,
    read: ntsec::access::KEY.read, write: ntsec::access::KEY.write, exec: ntsec::access::KEY.execute, all: ntsec::access::KEY.all,
};

/// Every right a process or thread handle can carry: the standard rights the
/// object types share, synchronisation, and all sixteen type-specific bits —
/// including the ones no right is named for yet.
pub const SPECIFIC_RIGHTS_ALL: u32 = 0x0000_ffff;
pub const PROCESS_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | SPECIFIC_RIGHTS_ALL;
pub const THREAD_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | SPECIFIC_RIGHTS_ALL;

pub const PROCESS_TERMINATE: u32 = 0x0001;
pub const PROCESS_CREATE_THREAD: u32 = 0x0002;
pub const PROCESS_VM_OPERATION: u32 = 0x0008;
pub const PROCESS_VM_READ: u32 = 0x0010;
pub const PROCESS_VM_WRITE: u32 = 0x0020;
pub const PROCESS_DUP_HANDLE: u32 = 0x0040;
pub const PROCESS_CREATE_PROCESS: u32 = 0x0080;
pub const PROCESS_SET_QUOTA: u32 = 0x0100;
pub const PROCESS_SET_INFORMATION: u32 = 0x0200;
pub const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
pub const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
pub const PROCESS_SET_LIMITED_INFORMATION: u32 = 0x2000;
/// A full query or set right carries its limited form, and the pair of
/// memory-write rights carries limited query.
pub static PROCESS: ObjectAccess = ObjectAccess {
    implied: &[(PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION),
        (PROCESS_SET_INFORMATION, PROCESS_SET_LIMITED_INFORMATION),
        (PROCESS_VM_OPERATION | PROCESS_VM_WRITE, PROCESS_QUERY_LIMITED_INFORMATION)],
    valid: PROCESS_ALL_ACCESS,
    read: STANDARD_RIGHTS_READ | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
    write: STANDARD_RIGHTS_WRITE | PROCESS_SUSPEND_RESUME | PROCESS_SET_INFORMATION | PROCESS_SET_QUOTA
        | PROCESS_CREATE_PROCESS | PROCESS_DUP_HANDLE | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD,
    exec: STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
    all: PROCESS_ALL_ACCESS,
};

pub const THREAD_TERMINATE: u32 = 0x0001;
pub const THREAD_SUSPEND_RESUME: u32 = 0x0002;
/// Alert right: unnamed in the public headers, mapped by generic write.
pub const THREAD_ALERT: u32 = 0x0004;
pub const THREAD_GET_CONTEXT: u32 = 0x0008;
pub const THREAD_SET_CONTEXT: u32 = 0x0010;
pub const THREAD_SET_INFORMATION: u32 = 0x0020;
pub const THREAD_QUERY_INFORMATION: u32 = 0x0040;
pub const THREAD_SET_LIMITED_INFORMATION: u32 = 0x0400;
pub const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
pub const THREAD_RESUME: u32 = 0x1000;
/// A full query or set right carries its limited form.
pub static THREAD: ObjectAccess = ObjectAccess {
    implied: &[(THREAD_QUERY_INFORMATION, THREAD_QUERY_LIMITED_INFORMATION),
        (THREAD_SET_INFORMATION, THREAD_SET_LIMITED_INFORMATION)],
    valid: THREAD_ALL_ACCESS,
    read: STANDARD_RIGHTS_READ | THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT,
    write: STANDARD_RIGHTS_WRITE | THREAD_SET_LIMITED_INFORMATION | THREAD_SET_INFORMATION | THREAD_SET_CONTEXT
        | THREAD_SUSPEND_RESUME | THREAD_TERMINATE | THREAD_ALERT,
    exec: STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE | THREAD_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
    all: THREAD_ALL_ACCESS,
};

pub const SYMBOLIC_LINK_QUERY: u32 = 0x0001;
pub const SYMBOLIC_LINK_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYMBOLIC_LINK_QUERY;
pub static SYMBOLIC_LINK: ObjectAccess = ObjectAccess { implied: &[],
    valid: SYMBOLIC_LINK_ALL_ACCESS | SYNCHRONIZE,
    read: STANDARD_RIGHTS_READ | SYMBOLIC_LINK_QUERY,
    write: STANDARD_RIGHTS_WRITE,
    exec: STANDARD_RIGHTS_EXECUTE | SYMBOLIC_LINK_QUERY,
    all: SYMBOLIC_LINK_ALL_ACCESS,
};

use crate::nt_section_image::{SECTION_ALL_ACCESS, SECTION_MAP_EXECUTE, SECTION_MAP_READ, SECTION_MAP_WRITE,
    SECTION_QUERY, SECTION_VALID_ACCESS};
pub static SECTION: ObjectAccess = ObjectAccess { implied: &[],
    valid: SECTION_VALID_ACCESS,
    read: STANDARD_RIGHTS_READ | SECTION_QUERY | SECTION_MAP_READ,
    write: STANDARD_RIGHTS_WRITE | SECTION_MAP_WRITE,
    exec: STANDARD_RIGHTS_EXECUTE | SECTION_MAP_EXECUTE,
    all: SECTION_ALL_ACCESS,
};

pub const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
pub const TOKEN_DUPLICATE: u32 = 0x0002;
pub const TOKEN_IMPERSONATE: u32 = 0x0004;
pub const TOKEN_QUERY: u32 = 0x0008;
pub const TOKEN_QUERY_SOURCE: u32 = 0x0010;
pub const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
pub const TOKEN_ADJUST_GROUPS: u32 = 0x0040;
pub const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
pub const TOKEN_ADJUST_SESSIONID: u32 = 0x0100;
pub const TOKEN_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | 0x01ff;
pub static TOKEN: ObjectAccess = ObjectAccess { implied: &[],
    valid: TOKEN_ALL_ACCESS | SYNCHRONIZE,
    read: STANDARD_RIGHTS_READ | TOKEN_QUERY_SOURCE | TOKEN_QUERY | TOKEN_DUPLICATE,
    write: STANDARD_RIGHTS_WRITE | TOKEN_ADJUST_SESSIONID | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_GROUPS | TOKEN_ADJUST_PRIVILEGES,
    exec: STANDARD_RIGHTS_EXECUTE | TOKEN_IMPERSONATE | TOKEN_ASSIGN_PRIMARY,
    all: TOKEN_ALL_ACCESS,
};

/// File, pipe end and device objects share the file mapping.
pub const FILE_GENERIC_READ: u32 = 0x0012_0089;
pub const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
pub const FILE_GENERIC_EXECUTE: u32 = 0x0012_00a0;
pub const FILE_ALL_ACCESS: u32 = 0x001f_01ff;
pub static FILE: ObjectAccess = ObjectAccess { implied: &[],
    valid: FILE_ALL_ACCESS, read: FILE_GENERIC_READ, write: FILE_GENERIC_WRITE, exec: FILE_GENERIC_EXECUTE, all: FILE_ALL_ACCESS,
};

const WINSTA_ENUMDESKTOPS: u32 = 0x0001;
const WINSTA_READATTRIBUTES: u32 = 0x0002;
const WINSTA_ACCESSCLIPBOARD: u32 = 0x0004;
const WINSTA_CREATEDESKTOP: u32 = 0x0008;
const WINSTA_WRITEATTRIBUTES: u32 = 0x0010;
const WINSTA_ACCESSGLOBALATOMS: u32 = 0x0020;
const WINSTA_EXITWINDOWS: u32 = 0x0040;
const WINSTA_ENUMERATE: u32 = 0x0100;
const WINSTA_READSCREEN: u32 = 0x0200;
pub const WINSTA_ALL_ACCESS: u32 = 0x037f;
pub static WINDOW_STATION: ObjectAccess = ObjectAccess { implied: &[],
    valid: STANDARD_RIGHTS_REQUIRED | WINSTA_ALL_ACCESS,
    read: STANDARD_RIGHTS_READ | WINSTA_READSCREEN | WINSTA_ENUMERATE | WINSTA_READATTRIBUTES | WINSTA_ENUMDESKTOPS,
    write: STANDARD_RIGHTS_WRITE | WINSTA_WRITEATTRIBUTES | WINSTA_CREATEDESKTOP | WINSTA_ACCESSCLIPBOARD,
    exec: STANDARD_RIGHTS_EXECUTE | WINSTA_EXITWINDOWS | WINSTA_ACCESSGLOBALATOMS,
    all: STANDARD_RIGHTS_REQUIRED | WINSTA_ALL_ACCESS,
};

const DESKTOP_READOBJECTS: u32 = 0x0001;
const DESKTOP_CREATEWINDOW: u32 = 0x0002;
const DESKTOP_CREATEMENU: u32 = 0x0004;
const DESKTOP_HOOKCONTROL: u32 = 0x0008;
const DESKTOP_JOURNALRECORD: u32 = 0x0010;
const DESKTOP_JOURNALPLAYBACK: u32 = 0x0020;
const DESKTOP_ENUMERATE: u32 = 0x0040;
const DESKTOP_WRITEOBJECTS: u32 = 0x0080;
const DESKTOP_SWITCHDESKTOP: u32 = 0x0100;
pub const DESKTOP_ALL_ACCESS: u32 = 0x01ff;
pub static DESKTOP: ObjectAccess = ObjectAccess { implied: &[],
    valid: STANDARD_RIGHTS_REQUIRED | DESKTOP_ALL_ACCESS,
    read: STANDARD_RIGHTS_READ | DESKTOP_ENUMERATE | DESKTOP_READOBJECTS,
    write: STANDARD_RIGHTS_WRITE | DESKTOP_WRITEOBJECTS | DESKTOP_JOURNALPLAYBACK | DESKTOP_JOURNALRECORD
        | DESKTOP_HOOKCONTROL | DESKTOP_CREATEMENU | DESKTOP_CREATEWINDOW,
    exec: STANDARD_RIGHTS_EXECUTE | DESKTOP_SWITCHDESKTOP,
    all: STANDARD_RIGHTS_REQUIRED | DESKTOP_ALL_ACCESS,
};

const DELETE: u32 = 0x0001_0000;
/// Type objects (`\ObjectTypes\*`).
pub static OBJECT_TYPE: ObjectAccess = ObjectAccess { implied: &[],
    valid: STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x1, read: STANDARD_RIGHTS_READ, write: STANDARD_RIGHTS_WRITE,
    exec: STANDARD_RIGHTS_EXECUTE, all: STANDARD_RIGHTS_REQUIRED | 0x1,
};
const DEBUG_READ_EVENT: u32 = 0x0001;
const DEBUG_PROCESS_ASSIGN: u32 = 0x0002;
pub const DEBUG_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x0f;
pub static DEBUG_OBJECT: ObjectAccess = ObjectAccess { implied: &[],
    valid: DEBUG_ALL_ACCESS | SYNCHRONIZE, read: STANDARD_RIGHTS_READ | DEBUG_READ_EVENT,
    write: STANDARD_RIGHTS_WRITE | DEBUG_PROCESS_ASSIGN, exec: STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE, all: DEBUG_ALL_ACCESS,
};
/// The two reserve-object types share one contract.
pub static RESERVE: ObjectAccess = ObjectAccess { implied: &[],
    valid: STANDARD_RIGHTS_REQUIRED | 0x3, read: STANDARD_RIGHTS_READ | 0x1, write: STANDARD_RIGHTS_WRITE | 0x2,
    exec: STANDARD_RIGHTS_EXECUTE, all: STANDARD_RIGHTS_REQUIRED | 0x3,
};
const ALPC_PORT_QUERY_STATE: u32 = 0x0001;
pub const ALPC_PORT_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | ALPC_PORT_QUERY_STATE;
pub static ALPC_PORT: ObjectAccess = ObjectAccess { implied: &[],
    valid: ALPC_PORT_ALL_ACCESS, read: STANDARD_RIGHTS_READ | ALPC_PORT_QUERY_STATE,
    write: DELETE | ALPC_PORT_QUERY_STATE, exec: 0, all: ALPC_PORT_ALL_ACCESS,
};

/// Access contract of the type at index `index` of the type table
/// (`sched::nt_object::TYPE_NAMES`). # C: O(1)
pub fn for_type_index(index: usize) -> Option<&'static ObjectAccess> {
    const TABLE: [&ObjectAccess; 23] = [&OBJECT_TYPE, &DIRECTORY, &SYMBOLIC_LINK, &TOKEN, &JOB, &PROCESS, &THREAD,
        &DEBUG_OBJECT, &EVENT, &MUTANT, &SEMAPHORE, &TIMER, &KEYED_EVENT, &WINDOW_STATION, &DESKTOP, &FILE,
        &IO_COMPLETION, &FILE, &SECTION, &KEY, &RESERVE, &RESERVE, &ALPC_PORT];
    TABLE.get(index).copied()
}

/// A type with no generic mapping of its own: generic rights grant nothing.
pub static UNMAPPED: ObjectAccess = ObjectAccess { implied: &[], valid: !0, read: 0, write: 0, exec: 0, all: 0 };

/// The access contract of an object type: the one place a handle operation
/// that does not know the type in advance (duplication, an open by pointer)
/// finds the generic mapping. # C: O(1)
pub fn for_type(kind: sched::nt_object::NtObjectType) -> &'static ObjectAccess {
    kind.type_index().and_then(|index| for_type_index(index as usize)).unwrap_or(&UNMAPPED)
}

/// Rights a handle records when no access check applies (a new object, a
/// widened duplicate): `MAXIMUM_ALLOWED` stands for every right, generic rights
/// become the type's specific ones, and the reserved handle-flag bits are
/// dropped. # C: O(1)
pub const fn handle_access(access: &ObjectAccess, desired: u32) -> u32 {
    let desired = if desired & MAXIMUM_ALLOWED != 0 { GENERIC_ALL } else { desired };
    access.map(desired) & !RESERVED_HANDLE_BITS
}

/// Rights an open of an existing object records. No right at all opens
/// nothing (`STATUS_ACCESS_DENIED`); an object without a security
/// descriptor grants whatever is asked, `MAXIMUM_ALLOWED` meaning every
/// right. # C: O(1)
pub const fn open_access(access: &ObjectAccess, desired: u32) -> Result<u32, u64> {
    let mapped = access.map(desired & !MAXIMUM_ALLOWED) & !RESERVED_HANDLE_BITS;
    if desired & MAXIMUM_ALLOWED != 0 { return Ok(access.all); }
    if mapped == 0 { return Err(STATUS_ACCESS_DENIED); }
    Ok(mapped)
}

/// The type's generic mapping as the access check reads it. # C: O(1)
pub const fn mapping(access: &ObjectAccess) -> ntsec::Mapping {
    ntsec::Mapping { read: access.map_generic(GENERIC_READ), write: access.map_generic(GENERIC_WRITE),
        execute: access.map_generic(GENERIC_EXECUTE), all: access.map_generic(GENERIC_ALL) }
}

/// Rights an open of an object carrying `sd` records: the request mapped
/// (nothing asked: `STATUS_ACCESS_DENIED`), then, when the object holds a
/// descriptor, checked against it for `subject` — any refusal is
/// `STATUS_ACCESS_DENIED`. # C: O(aces * groups)
pub fn checked_access(access: &ObjectAccess, desired: u32, sd: Option<&ntsec::Descriptor>, subject: &dyn Fn() -> ntsec::Subject) -> Result<u32, u64> {
    let Some(sd) = sd else { return open_access(access, desired); };
    let rules = mapping(access);
    let mapped = access.map_generic(desired) & !RESERVED_HANDLE_BITS;
    if mapped == 0 { return Err(STATUS_ACCESS_DENIED); }
    ntsec::access_check(sd, &subject(), mapped, &rules).map_err(|_| STATUS_ACCESS_DENIED)
}

/// Bits of an access word the handle table keeps for its own flags.
const RESERVED_HANDLE_BITS: u32 = 0x0c00_0000;
pub const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;

/// The right one keyed-event operation needs. # C: O(1)
pub const fn keyed_event_access(release: bool) -> u32 {
    if release { KEYEDEVENT_WAKE } else { KEYEDEVENT_WAIT }
}

#[cfg(test)] #[path = "tests/nt_access.rs"] mod tests;
