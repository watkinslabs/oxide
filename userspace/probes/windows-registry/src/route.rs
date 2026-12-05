//! Account-service routing of machine roots, handles and watches (`31ac§3`).
//!
//! An account service serves HKCU itself and forwards every HKLM/HKCR request
//! to the system service over a connection opened with the account's own
//! credentials. Machine handles and watch ids carry `MACHINE_TAG` on the
//! account side; the system service never sees the tag.
use std::{io, os::unix::net::UnixStream, path::Path, sync::Arc};
use crate::{notifier, Client, Error, KeyHandle, Request, Response, Root, Sink, HKEY_CLASSES_ROOT, HKEY_LOCAL_MACHINE, HKEY_USERS};

/// Bit marking a handle or watch id the system service allocated. Both
/// services allocate below it.
pub const MACHINE_TAG: u64 = 1 << 62;

/// Where one account-side request executes; the request is already untagged.
#[derive(Debug)]
pub enum Target { Account(Request), Machine(Request) }

/// Select the owner of one request and strip the routing tag. # C: O(1)
pub fn classify(request: Request) -> Target {
    use Request as R;
    match request {
        R::Open { root, .. } | R::Create { root, .. } | R::LoadHive { root, .. } | R::Unload { root, .. } if root != Root::CurrentUser => Target::Machine(request),
        R::Open { .. } | R::Create { .. } | R::LoadHive { .. } | R::Unload { .. } => Target::Account(request),
        R::UnloadRelative { key, subkey } => by_key(key, |key| R::UnloadRelative { key, subkey }),
        R::SetWriteTime { key, time } => by_key(key, |key| R::SetWriteTime { key, time }),
        R::Restore { key, bytes } => by_key(key, |key| R::Restore { key, bytes }),
        // The subject travels with the request to whichever service runs it.
        R::As { subject, request } => match classify(*request) {
            Target::Account(request) => Target::Account(R::As { subject, request: Box::new(request) }),
            Target::Machine(request) => Target::Machine(R::As { subject, request: Box::new(request) }),
        },
        R::OpenRelative { key, subkey, access, options } => by_key(key, |key| R::OpenRelative { key, subkey, access, options }),
        R::CreateRelative { key, subkey, options, access, security, class } => by_key(key, |key| R::CreateRelative { key, subkey, options, access, security, class }),
        R::Rename { key, name } => by_key(key, |key| R::Rename { key, name }),
        R::Set { key, name, value } => by_key(key, |key| R::Set { key, name, value }),
        R::DeleteValue { key, name } => by_key(key, |key| R::DeleteValue { key, name }),
        R::DeleteKey { key } => by_key(key, |key| R::DeleteKey { key }),
        R::Query { key, name } => by_key(key, |key| R::Query { key, name }),
        R::EnumKeys { key } => by_key(key, |key| R::EnumKeys { key }),
        R::EnumValues { key } => by_key(key, |key| R::EnumValues { key }),
        R::QueryKey { key } => by_key(key, |key| R::QueryKey { key }),
        R::Close { key } => by_key(key, |key| R::Close { key }),
        R::Flush { key } => by_key(key, |key| R::Flush { key }),
        R::SaveHive { key } => by_key(key, |key| R::SaveHive { key }),
        R::LoadHiveRelative { key, subkey, bytes } => by_key(key, |key| R::LoadHiveRelative { key, subkey, bytes }),
        R::QueryPath { key } => by_key(key, |key| R::QueryPath { key }),
        R::Subscribe { key, filter, subtree } => by_key(key, |key| R::Subscribe { key, filter, subtree }),
        R::NotifyToken | R::NotifyAttach { .. } => Target::Account(request),
        R::Unsubscribe { subscription } => by_watch(subscription, |subscription| R::Unsubscribe { subscription }),
        R::QuerySecurity { key, info } => by_key(key, |key| R::QuerySecurity { key, info }),
        R::SetSecurity { key, info, descriptor } => by_key(key, |key| R::SetSecurity { key, info, descriptor }),
    }
}

fn by_key(key: KeyHandle, rebuild: impl FnOnce(KeyHandle) -> Request) -> Target {
    let raw = key.raw();
    // The machine predefined handles name system-service roots untagged.
    if raw == HKEY_LOCAL_MACHINE || raw == HKEY_CLASSES_ROOT || raw == HKEY_USERS { return Target::Machine(rebuild(key)); }
    if raw & MACHINE_TAG != 0 { Target::Machine(rebuild(KeyHandle(raw & !MACHINE_TAG))) } else { Target::Account(rebuild(key)) }
}

fn by_watch(id: u64, rebuild: impl FnOnce(u64) -> Request) -> Target {
    if id & MACHINE_TAG != 0 { Target::Machine(rebuild(id & !MACHINE_TAG)) } else { Target::Account(rebuild(id)) }
}

/// Tag the handle or watch id a system-service reply carries. # C: O(1)
pub fn tag(response: Response) -> Response {
    match response {
        Response::Handle { handle, granted } => Response::Handle { handle: KeyHandle(handle.raw() | MACHINE_TAG), granted },
        Response::Created { handle, created, granted } => Response::Created { handle: KeyHandle(handle.raw() | MACHINE_TAG), created, granted },
        Response::Subscription(id) => Response::Subscription(id | MACHINE_TAG),
        other => other,
    }
}

/// One account connection's lazily opened system-service session, and the
/// system service's notification stream for it, relayed (tagged) to the
/// account connection's own `sink` once that is attached.
pub struct Upstream<'a> { endpoint: &'a Path, client: Option<Client>, sink: Arc<Sink>, relay: Option<UnixStream> }

impl<'a> Upstream<'a> {
    /// # C: O(1)
    pub fn new(endpoint: &'a Path, sink: Arc<Sink>) -> Self { Self { endpoint, client: None, sink, relay: None } }

    /// Forward one untagged request; transport failure is this request's I/O
    /// error and drops the session, whose handles the system service closes.
    /// # C: one framed exchange
    pub fn forward(&mut self, request: Request) -> Response {
        match self.exchange(request) {
            Ok(response) => tag(response),
            Err(error) => { self.client = None; Response::Failure(Error::Io(error.to_string())) }
        }
    }

    fn exchange(&mut self, request: Request) -> io::Result<Response> {
        if self.client.is_none() { self.client = Some(Client::connect(self.endpoint)?); self.relay = None; }
        let client = self.client.as_mut().ok_or_else(|| io::Error::other("no machine session"))?;
        // The relay is attached before the first machine subscription, so
        // none can fire unseen; it is pointless while nobody reads the sink.
        if subscribes(&request) && self.relay.is_none() && self.sink.attached() {
            let stream = notifier::open_stream(client, self.endpoint)?;
            let (reader, sink) = (stream.try_clone()?, Arc::clone(&self.sink));
            std::thread::Builder::new().name("registry-relay".into()).spawn(move || { let _ = notifier::relay(reader, MACHINE_TAG, sink); })?;
            self.relay = Some(stream);
        }
        client.execute(request)
    }
}

fn subscribes(request: &Request) -> bool {
    match request { Request::Subscribe { .. } => true, Request::As { request, .. } => subscribes(request), _ => false }
}

impl Drop for Upstream<'_> {
    /// The relay ends with the session: its stream's end stops the thread.
    fn drop(&mut self) { if let Some(stream) = &self.relay { let _ = stream.shutdown(std::net::Shutdown::Both); } }
}

#[cfg(test)]
#[path = "route/tests.rs"]
mod tests;
