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

    /// Create (or open) `path`, whose first `skip` components exist, for
    /// `subject`. Returns the handle, whether the key is new, and the grant.
    /// # C: O(depth log N + ACEs)
    pub(crate) fn create_as(&mut self, path: &str, skip: usize, options: u32, access: u32, explicit: Option<&[u8]>, subject: &Subject) -> Result<(KeyHandle, bool, u32), Error> {
        let explicit = explicit.map(|bytes| Descriptor::decode(bytes).ok_or(Error::InvalidSecurity)).transpose()?;
        let identity = canonical(path);
        if self.keys.contains_key(&identity) {
            let (handle, granted) = self.open_as(identity, access, subject)?;
            return Ok((handle, false, granted));
        }
        let creator = Creator { subject, explicit: explicit.as_ref(), checked: true };
        let (identity, created) = self.create_components(path, skip, options & registry_wire::REG_OPTION_VOLATILE != 0, &creator)?;
        let desired = access & !VIEW_FLAGS;
        let granted = if desired & rights::MAXIMUM_ALLOWED != 0 { rights::KEY_ALL_ACCESS } else { KEY.map(desired) };
        Ok((self.allocate_handle(identity, granted)?, created, granted))
    }

    /// Self-relative descriptor parts `info` names; reading the SACL needs
    /// `ACCESS_SYSTEM_SECURITY`, every other part `READ_CONTROL`. # C: O(descriptor)
    pub(crate) fn query_security(&self, handle: KeyHandle, info: u32, subject: &Subject) -> Result<Vec<u8>, Error> {
        self.require(handle, subject, security_rights(info, rights::READ_CONTROL, rights::READ_CONTROL))?;
        let path = self.live_handle_path(handle)?;
        self.security(&path)?.select(info).encode().ok_or(Error::InvalidSecurity)
    }

    /// Replace the parts `info` names: owner and group need `WRITE_OWNER`,
    /// the DACL `WRITE_DAC`, the SACL `ACCESS_SYSTEM_SECURITY`. A new owner
    /// must be one the caller may assign. # C: O(descriptor)
    pub(crate) fn set_security(&mut self, handle: KeyHandle, info: u32, bytes: &[u8], subject: &Subject) -> Result<(), Error> {
        self.require(handle, subject, security_rights(info, rights::WRITE_OWNER, rights::WRITE_DAC))?;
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

/// Rights a query or set of `info` needs: `owner` for owner, group and
/// label; `dacl` for the DACL; system security for the SACL. # C: O(1)
fn security_rights(info: u32, owner: u32, dacl: u32) -> u32 {
    let mut needed = 0;
    if info & (OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION) != 0 { needed |= owner; }
    if info & DACL_SECURITY_INFORMATION != 0 { needed |= dacl; }
    if info & SACL_SECURITY_INFORMATION != 0 { needed |= rights::ACCESS_SYSTEM_SECURITY; }
    needed
}
