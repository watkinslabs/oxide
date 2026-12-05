//! Access-checked key operations one connected caller requests (`31ac§3`).
//!
//! An open checks the caller's desired access against the key's descriptor
//! and records the granted rights on the handle; every later operation
//! through the handle needs its own right from that grant. A create checks
//! `KEY_CREATE_SUB_KEY` on the parent it creates below, assigns the new
//! key's descriptor by inheritance, and grants the creator its desired
//! access; a create that finds the key opens it with the open check.
use super::*;
use ntsec::{access::{self as rights, KEY}, descriptor::*, Descriptor, Subject};
use security::{denial, Creator};

/// Access bits that select a registry view rather than name a right.
const VIEW_FLAGS: u32 = rights::KEY_WOW64_64KEY | rights::KEY_WOW64_32KEY;

impl Registry {
    /// Rights `subject` holds through `handle`: the grant recorded when it
    /// was opened, or for a predefined root handle every right the root
    /// key's descriptor allows. # C: O(log N + ACEs)
    pub(crate) fn granted(&self, handle: KeyHandle, subject: &Subject) -> Result<u32, Error> {
        let opened = self.handles.get(&handle).ok_or(Error::MissingKey)?;
        if !matches!(handle.0, HKEY_LOCAL_MACHINE | HKEY_CURRENT_USER | HKEY_CLASSES_ROOT) { return Ok(opened.granted); }
        let key = self.keys.get(&opened.path).ok_or(Error::MissingKey)?;
        Ok(ntsec::access_check(&key.security, subject, rights::MAXIMUM_ALLOWED, &KEY).unwrap_or(0))
    }

    /// Refuse unless `handle` carries every right in `needed`. # C: O(log N + ACEs)
    pub(crate) fn require(&self, handle: KeyHandle, subject: &Subject, needed: u32) -> Result<(), Error> {
        if self.granted(handle, subject)? & needed == needed { Ok(()) } else { Err(Error::AccessDenied) }
    }

    /// Open existing `path` for `subject` with `access`. # C: O(log N + ACEs)
    pub(crate) fn open_as(&mut self, path: String, access: u32, subject: &Subject) -> Result<(KeyHandle, u32), Error> {
        let key = self.keys.get(&path).ok_or(Error::MissingKey)?;
        let granted = ntsec::access_check(&key.security, subject, access & !VIEW_FLAGS, &KEY).map_err(denial)?;
        Ok((self.allocate_handle(path, granted)?, granted))
    }

    /// `NtCreateKey` of `subkey` below the existing key `start` for
    /// `subject`: an existing key opens with the open check (a link create
    /// collides); only the last element may be missing, and it is created
    /// below its parent, a link key when the options say so. A link on the
    /// way reparses. # C: O(depth log N + ACEs)
    pub(crate) fn create_below(&mut self, start: &str, subkey: &str, options: u32, access: u32, explicit: Option<&[u8]>, class: &str, subject: &Subject) -> Result<Response, Error> {
        let explicit = explicit.map(|bytes| Descriptor::decode(bytes).ok_or(Error::InvalidSecurity)).transpose()?;
        let link = options & registry_wire::REG_OPTION_CREATE_LINK != 0;
        let (parent, element) = match self.walk(start, subkey, link || options & registry_wire::REG_OPTION_OPEN_LINK != 0)? {
            Walk::Reparse { target, rest } => return Ok(Response::Reparse { target, rest }),
            Walk::Found(_) if link => return Err(Error::NameCollision),
            Walk::Found(identity) => { let (handle, granted) = self.open_as(identity, access, subject)?; return Ok(Response::Created { handle, created: false, granted }); }
            Walk::Missing { parent, mut rest } if rest.len() == 1 => (parent, rest.remove(0)),
            Walk::Missing { .. } => return Err(Error::MissingKey),
        };
        let display = format!("{}\\{}", self.keys.get(&parent).ok_or(Error::Deleted)?.path, element);
        let skip = display.split('\\').count() - 1;
        let creator = Creator { subject, explicit: explicit.as_ref(), checked: true };
        let (identity, _) = self.create_components(&display, skip, options & registry_wire::REG_OPTION_VOLATILE != 0, &creator)?;
        if let Some(key) = self.keys.get_mut(&identity) { key.class = class.to_string(); key.link = link; }
        let desired = access & !VIEW_FLAGS;
        let granted = if desired & rights::MAXIMUM_ALLOWED != 0 { rights::KEY_ALL_ACCESS } else { KEY.map(desired) };
        Ok(Response::Created { handle: self.allocate_handle(identity, granted)?, created: true, granted })
    }

    /// `NtOpenKey` of `subkey` below the existing key `start` for `subject`.
    /// # C: O(depth log N + ACEs)
    pub(crate) fn open_below(&mut self, start: &str, subkey: &str, access: u32, options: u32, subject: &Subject) -> Result<Response, Error> {
        match self.walk(start, subkey, options & registry_wire::REG_OPTION_OPEN_LINK != 0)? {
            Walk::Found(identity) => { let (handle, granted) = self.open_as(identity, access, subject)?; Ok(Response::Handle { handle, granted }) }
            Walk::Missing { .. } => Err(Error::MissingKey),
            Walk::Reparse { target, rest } => Ok(Response::Reparse { target, rest }),
        }
    }

    /// Self-relative descriptor parts `info` names; reading the SACL needs
    /// `ACCESS_SYSTEM_SECURITY`, every other part `READ_CONTROL`. # C: O(descriptor)
    pub(crate) fn query_security(&self, handle: KeyHandle, info: u32, subject: &Subject) -> Result<Vec<u8>, Error> {
        self.require(handle, subject, rights::query_rights(info))?;
        let path = self.live_handle_path(handle)?;
        self.security(&path)?.select(info).encode().ok_or(Error::InvalidSecurity)
    }

    /// Replace the parts `info` names: owner and group need `WRITE_OWNER`,
    /// the DACL `WRITE_DAC`, the SACL `ACCESS_SYSTEM_SECURITY`. A new owner
    /// must be one the caller may assign. # C: O(descriptor)
    pub(crate) fn set_security(&mut self, handle: KeyHandle, info: u32, bytes: &[u8], subject: &Subject) -> Result<(), Error> {
        self.require(handle, subject, rights::set_rights(info))?;
        let path = self.live_handle_path(handle)?;
        let incoming = Descriptor::decode(bytes).ok_or(Error::InvalidSecurity)?;
        if info & OWNER_SECURITY_INFORMATION != 0 {
            let owner = incoming.owner.as_ref().ok_or(Error::InvalidOwner)?;
            if !subject.may_own(owner) { return Err(Error::InvalidOwner); }
        }
        if info & GROUP_SECURITY_INFORMATION != 0 && incoming.group.is_none() { return Err(Error::InvalidSecurity); }
        self.keys.get_mut(&path).ok_or(Error::MissingKey)?.security.apply(info, &incoming);
        Ok(())
    }
}
