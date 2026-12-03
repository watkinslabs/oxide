//! The prefix boot event (`31ab§3`): one named notification event in the
//! object namespace per object-server generation. Setup (`wineboot.exe`)
//! opens it inheritable and passes it to the service manager, so the name
//! exists exactly while that generation's setup or service manager lives.
//! A parentless launch creates it with `OBJ_OPENIF` before its handoff: a
//! created name means no generation is running and setup must run; an
//! existing one means setup ran or is running, and the launch waits for it.

use syscall::nt::NtService;

/// Object-namespace name of the boot event.
pub const BOOT_EVENT: &str = r"\KernelObjects\__wineboot_event";
/// `EVENT_ALL_ACCESS`.
const EVENT_ALL_ACCESS: u32 = 0x001f_0003;
/// `EVENT_TYPE` NotificationEvent (manual reset).
const NOTIFICATION_EVENT: u32 = 0;
/// `OBJ_OPENIF`: open a same-typed object already holding the name.
const OBJ_OPENIF: u32 = 0x0000_0080;
/// x64 `OBJECT_ATTRIBUTES` size.
const OBJECT_ATTRIBUTES_BYTES: u32 = 48;
pub const STATUS_SUCCESS: u64 = 0;
pub const STATUS_OBJECT_NAME_EXISTS: u64 = 0x4000_0000;
pub const STATUS_TIMEOUT: u64 = 0x0000_0102;
/// 100 ns units per millisecond, for an NT relative timeout.
const TICKS_PER_MS: i64 = 10_000;

/// What a parentless launch does about setup, from the boot event's create
/// status. # C: O(1)
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step { RunSetup, AwaitSetup, NoEvent }

/// Created: no generation is running, so this launch runs setup. Opened:
/// setup ran or is running in this generation; wait for it. Anything else:
/// the event could not be made and the launch proceeds without setup.
/// # C: O(1)
pub const fn step(status: u64) -> Step {
    match status {
        STATUS_SUCCESS => Step::RunSetup,
        STATUS_OBJECT_NAME_EXISTS => Step::AwaitSetup,
        _ => Step::NoEvent,
    }
}

#[repr(C)]
struct UnicodeString { length: u16, maximum_length: u16, buffer: *const u16 }

#[repr(C)]
struct ObjectAttributes { length: u32, root: u64, name: *const UnicodeString, attributes: u32, security: u64, qos: u64 }

/// One handle to the boot event in this launcher, closed on drop.
pub struct BootEvent { handle: u64 }

impl BootEvent {
    /// Create or open the boot event; the status decides the `Step`.
    /// # C: O(N_namespace) in the kernel
    pub fn open() -> (Option<Self>, u64) {
        let name = BOOT_EVENT.encode_utf16().collect::<Vec<u16>>();
        let bytes = (name.len() * 2) as u16;
        let unicode = UnicodeString { length: bytes, maximum_length: bytes, buffer: name.as_ptr() };
        let attributes = ObjectAttributes { length: OBJECT_ATTRIBUTES_BYTES, root: 0, name: &unicode, attributes: OBJ_OPENIF, security: 0, qos: 0 };
        let mut handle = 0u64;
        // SAFETY: NtCreateEvent reads the attributes, the name record and its buffer, and writes one handle word; all are live locals for the call.
        let status = unsafe { libc::syscall(NtService::CreateEvent.entry() as libc::c_long, &mut handle as *mut u64, EVENT_ALL_ACCESS as u64, &attributes as *const ObjectAttributes, NOTIFICATION_EVENT as u64, 0u64) } as u64;
        match step(status) { Step::NoEvent => (None, status), _ => (Some(Self { handle }), status) }
    }

    /// Wait up to `ms` for setup to signal the event. # C: O(wait)
    pub fn wait(&self, ms: u64) -> u64 {
        let timeout = -(ms as i64).saturating_mul(TICKS_PER_MS);
        // SAFETY: NtWaitForSingleObject reads one timeout word from this live local; the handle is this value's own.
        unsafe { libc::syscall(NtService::WaitForSingleObject.entry() as libc::c_long, self.handle, 0u64, &timeout as *const i64) as u64 }
    }
}

impl Drop for BootEvent {
    fn drop(&mut self) {
        // SAFETY: NtClose of the handle this value owns; nothing else names it.
        unsafe { libc::syscall(NtService::Close.entry() as libc::c_long, self.handle) };
    }
}

#[cfg(test)]
#[path = "tests/boot_event.rs"]
mod tests;
