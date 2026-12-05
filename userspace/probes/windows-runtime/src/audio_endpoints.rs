//! Audio endpoint store descriptor (`31ac§3`). Windows' endpoint builder
//! service writes `MMDevices\Audio` and users only read it; here each
//! account's mmdevapi writes the endpoints of its own session's sound
//! server, so machine setup gives Users read and write on the subtree.
//! Deliberate deviation, recorded in the ledger (KI-1514).

use windows_registry::ntsec::{access::{KEY_ALL_ACCESS, KEY_READ, KEY_WRITE}, acl::{Ace, Acl, CONTAINER_INHERIT_ACE, INHERIT_ONLY_ACE}, descriptor::*, sid, Descriptor};
use windows_registry::{Client, Request, Response, Root};

/// Machine key holding the render and capture endpoint stores.
pub const AUDIO_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\MMDevices\Audio";
/// Rights Users hold on every key below `AUDIO_KEY`.
pub const USER_RIGHTS: u32 = KEY_READ | KEY_WRITE;

/// Protected descriptor of `AUDIO_KEY`: the machine defaults, with Users
/// granted `USER_RIGHTS` in place of read. # C: O(1)
pub fn descriptor() -> Descriptor {
    Descriptor { control: SE_DACL_PRESENT | SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED,
        owner: Some(sid::administrators()), group: Some(sid::local_system()), sacl: None,
        dacl: Some(Acl::new(vec![
            Ace::allow(CONTAINER_INHERIT_ACE, KEY_ALL_ACCESS, sid::administrators()),
            Ace::allow(CONTAINER_INHERIT_ACE | INHERIT_ONLY_ACE, KEY_ALL_ACCESS, sid::creator_owner()),
            Ace::allow(CONTAINER_INHERIT_ACE, KEY_ALL_ACCESS, sid::local_system()),
            Ace::allow(CONTAINER_INHERIT_ACE, USER_RIGHTS, sid::users()),
        ])) }
}

/// Create `AUDIO_KEY` with `descriptor()`, or give an existing one that
/// descriptor, through an administrator's registry session. # C: O(1) requests
pub fn record(machine: &mut Client) -> Result<(), String> {
    let bytes = descriptor().encode().ok_or("audio endpoint descriptor exceeds its size fields")?;
    let request = Request::Create { root: Root::LocalMachine, subkey: AUDIO_KEY.to_owned().into(), options: 0, access: KEY_ALL_ACCESS, security: Some(bytes.clone()), class: windows_registry::Name::new() };
    let (key, created) = match machine.create_path(request) {
        Ok(Response::Created { handle, created, .. }) => (handle, created),
        other => return Err(format!("create {AUDIO_KEY}: {other:?}")),
    };
    let result = if created { Ok(()) } else {
        match machine.execute(Request::SetSecurity { key, info: OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, descriptor: bytes }) {
            Ok(Response::Success) => Ok(()),
            other => Err(format!("secure {AUDIO_KEY}: {other:?}")),
        }
    };
    let _ = machine.execute(Request::Close { key });
    result
}

#[cfg(test)]
#[path = "tests/audio_endpoints.rs"]
mod tests;
