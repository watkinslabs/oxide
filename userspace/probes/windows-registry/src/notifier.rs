//! Change-notification delivery (`31ac§1`): each connection may pair one
//! push-only notification stream with itself (`NOTIFY_TOKEN`, then
//! `NOTIFY_ATTACH` on a second connection), and every subscription that
//! fires, whichever writer caused it, is written there as its 8-byte id.
//! The store decides what fires (`RegistryStore::take_fired`); this module
//! only delivers. An account service relays its machine subscriptions from
//! the system service's stream to its own client's (`route::Upstream`).
use std::{collections::BTreeMap, io::{self, Read, Write}, os::unix::net::UnixStream, sync::{Arc, Mutex, Weak}};

/// One connection's notification stream, once attached.
#[derive(Default)]
pub struct Sink { stream: Mutex<Option<UnixStream>> }

impl Sink {
    /// Write one fired subscription id; a stream whose reader is gone is
    /// dropped. # C: O(1)
    pub fn push(&self, id: u64) {
        let Ok(mut stream) = self.stream.lock() else { return };
        if stream.as_mut().is_some_and(|out| out.write_all(&id.to_le_bytes()).is_err()) { *stream = None; }
    }

    /// Whether a notification stream is attached. # C: O(1)
    pub fn attached(&self) -> bool { self.stream.lock().is_ok_and(|stream| stream.is_some()) }

    /// Take `stream` as this sink, echoing `token` first so the attacher
    /// knows every later push follows the attach. # C: O(1)
    fn attach(&self, token: u64, mut stream: UnixStream) -> io::Result<()> {
        let mut slot = self.stream.lock().map_err(|_| io::Error::other("notification sink poisoned"))?;
        stream.write_all(&token.to_le_bytes())?;
        *slot = Some(stream); Ok(())
    }
}

/// The service's pairing tokens and the sink each live subscription
/// delivers to.
#[derive(Default)]
pub struct Notifier { tokens: Mutex<BTreeMap<u64, Weak<Sink>>>, watchers: Mutex<BTreeMap<u64, Weak<Sink>>> }

impl Notifier {
    /// A fresh unguessable token naming `sink`. # C: O(log N)
    pub fn issue(&self, sink: &Arc<Sink>) -> io::Result<u64> {
        let mut token = [0u8; 8];
        // SAFETY: getrandom writes at most the 8 bytes of the frame-owned buffer.
        if unsafe { libc::getrandom(token.as_mut_ptr().cast(), token.len(), 0) } != token.len() as isize { return Err(io::Error::last_os_error()); }
        let token = u64::from_le_bytes(token);
        let mut tokens = self.tokens.lock().map_err(|_| io::Error::other("notifier poisoned"))?;
        tokens.retain(|_, sink| sink.strong_count() != 0);
        tokens.insert(token, Arc::downgrade(sink)); Ok(token)
    }

    /// Make `stream` the notification stream `token` names; a token is used
    /// once. # C: O(log N)
    pub fn attach(&self, token: u64, stream: UnixStream) -> io::Result<()> {
        let sink = self.tokens.lock().map_err(|_| io::Error::other("notifier poisoned"))?.remove(&token).and_then(|sink| sink.upgrade());
        sink.ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "unknown notification token"))?.attach(token, stream)
    }

    /// Subscription `id` delivers to `sink`. # C: O(log N)
    pub fn watch(&self, id: u64, sink: &Arc<Sink>) { if let Ok(mut watchers) = self.watchers.lock() { watchers.insert(id, Arc::downgrade(sink)); } }

    /// Subscription `id` ended without firing. # C: O(log N)
    pub fn forget(&self, id: u64) { if let Ok(mut watchers) = self.watchers.lock() { watchers.remove(&id); } }

    /// Deliver each fired subscription to its sink. # C: O(fired × log N)
    pub fn deliver(&self, fired: &[u64]) {
        for id in fired {
            let sink = self.watchers.lock().ok().and_then(|mut watchers| watchers.remove(id)).and_then(|sink| sink.upgrade());
            if let Some(sink) = sink { sink.push(*id); }
        }
    }
}

/// Open the notification stream of `client`'s connection to the service at
/// `endpoint`: a token, a second connection attached with it, and the echo
/// that orders the attach before any later subscription. # C: two exchanges
pub fn open_stream(client: &mut crate::Client, endpoint: &std::path::Path) -> io::Result<UnixStream> {
    let crate::Response::Token(token) = client.execute(crate::Request::NotifyToken)? else { return Err(io::Error::other("no notification token")); };
    let mut stream = UnixStream::connect(endpoint)?;
    let mut frame = vec![syscall::registry_wire::NOTIFY_ATTACH]; frame.extend_from_slice(&token.to_le_bytes());
    stream.write_all(&(frame.len() as u32).to_le_bytes())?; stream.write_all(&frame)?;
    let mut echo = [0u8; 8];
    stream.read_exact(&mut echo)?;
    if u64::from_le_bytes(echo) != token { return Err(io::Error::other("notification stream echoed another token")); }
    Ok(stream)
}

/// Forward each fired id from `stream` to `sink` with `tag` set, until the
/// stream ends. # C: O(ids)
pub fn relay(mut stream: UnixStream, tag: u64, sink: Arc<Sink>) -> io::Result<()> {
    let mut record = [0u8; 8];
    loop {
        match stream.read_exact(&mut record) {
            Ok(()) => sink.push(u64::from_le_bytes(record) | tag),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
#[path = "notifier/tests.rs"]
mod tests;
