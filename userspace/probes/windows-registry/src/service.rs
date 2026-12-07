//! Bounded persistent clients sharing one canonical registry transaction owner.
use std::{collections::BTreeSet, io, num::NonZeroUsize, os::unix::{io::AsRawFd, net::{UnixListener, UnixStream}}, path::PathBuf,
    sync::{Arc, Mutex, atomic::{AtomicUsize, Ordering}}, thread};
use ntsec::Subject;
use crate::{KeyHandle, Notifier, RegistryStore, Request, Response, Sink, limits::LAZY_FLUSH_INTERVAL, route, wire};

#[derive(Clone, Copy, Debug)]
pub struct ServerLimits { pub max_clients: NonZeroUsize }

/// Which service one listener is (`31ac§3`).
#[derive(Clone, Debug)]
pub enum Role {
    /// System service over the machine hive; `peers` names its callers.
    Machine { peers: Peers },
    /// Account service over HKCU; machine roots go to `machine`.
    Account { machine: PathBuf },
}

/// Whose identity a machine-service caller acts with.
#[derive(Clone, Debug)]
pub enum Peers {
    /// The connecting peer's credentials (`peer_subject`).
    Credentials,
    /// Every caller acts as this subject: a hosted test's stand-in for an
    /// administrator or a standard account it cannot log in as.
    As(Subject),
}

/// Maximum supplementary groups read from a peer.
const MAX_PEER_GROUPS: usize = 256;

/// Token identity of the connecting peer, from the credentials the kernel
/// recorded at connect: effective uid and gid and supplementary groups.
/// # C: O(groups)
pub fn peer_subject(stream: &UnixStream) -> io::Result<Subject> {
    let mut credentials = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `length` bytes into the local ucred owned by this frame for a live socket fd.
    let status = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut credentials as *mut libc::ucred).cast(), &mut length) };
    if status != 0 { return Err(io::Error::last_os_error()); }
    if length as usize != std::mem::size_of::<libc::ucred>() { return Err(io::Error::other("short peer credentials")); }
    let mut groups = vec![0 as libc::gid_t; MAX_PEER_GROUPS];
    let mut length = (groups.len() * std::mem::size_of::<libc::gid_t>()) as libc::socklen_t;
    // SAFETY: getsockopt writes at most `length` bytes into the frame-owned gid vector for a live socket fd.
    let status = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERGROUPS, groups.as_mut_ptr().cast(), &mut length) };
    if status != 0 { return Err(io::Error::last_os_error()); }
    groups.truncate(length as usize / std::mem::size_of::<libc::gid_t>());
    Ok(Subject::from_unix(credentials.uid, credentials.gid, &groups))
}

struct Permit { active: Arc<AtomicUsize> }
impl Permit {
    fn acquire(active: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        active.fetch_update(Ordering::AcqRel, Ordering::Acquire,
            |count| if count < limit { Some(count + 1) } else { None }).ok()?;
        Some(Self { active: Arc::clone(active) })
    }
}
impl Drop for Permit { fn drop(&mut self) { self.active.fetch_sub(1, Ordering::AcqRel); } }

/// Admit bounded persistent clients; database and sidecar remain one retained owner.
/// Socket admission errors propagate; excess clients are closed without registry success.
pub fn serve_listener(listener: UnixListener, store: RegistryStore, limits: ServerLimits, role: Role) -> io::Result<()> {
    let store = Arc::new(Mutex::new(store));
    let notifier = Arc::new(Notifier::default());
    let active = Arc::new(AtomicUsize::new(0));
    spawn_lazy_writer(Arc::clone(&store))?;
    crate::shutdown::spawn_stop_writer(Arc::clone(&store))?;
    loop {
        let (stream, _) = match listener.accept() {
            Ok(connection) => connection,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let Some(permit) = Permit::acquire(&active, limits.max_clients.get()) else {
            eprintln!("registry client rejected: active client limit reached");
            drop(stream); continue;
        };
        let owner = Arc::clone(&store); let role = role.clone(); let notifier = Arc::clone(&notifier);
        // Failed spawn drops the closure, releasing both accepted stream and admission permit.
        match thread::Builder::new().name("registry-client".into()).spawn(move || {
            let _permit = permit;
            if let Err(error) = serve_client(stream, &owner, &notifier, &role) { eprintln!("registry client failed: {error}"); }
        }) {
            Ok(worker) => drop(worker),
            Err(error) => eprintln!("registry client rejected: cannot create worker: {error}"),
        }
    }
}

/// Serve one connection for `role`; its remaining handles and watches close
/// when it departs. Machine requests are forwarded outside the store mutex,
/// and fired subscriptions are delivered after it is released.
pub fn serve_client(mut stream: UnixStream, owner: &Mutex<RegistryStore>, notifier: &Notifier, role: &Role) -> io::Result<()> {
    let sink = Arc::new(Sink::default());
    let (subject, machine) = match role {
        Role::Machine { peers: Peers::Credentials } => (peer_subject(&stream)?, None),
        Role::Machine { peers: Peers::As(subject) } => (subject.clone(), None),
        Role::Account { machine } => (peer_subject(&stream)?, Some(route::Upstream::new(machine, Arc::clone(&sink)))),
    };
    let reply = stream.try_clone()?;
    let mut machine = machine; let mut held = Held::default(); let mut attached = false;
    let served = wire::serve_requests(&mut stream, |request| {
        // A notification stream carries pushes only; its peer sends nothing more.
        if attached { return Err(io::Error::new(io::ErrorKind::InvalidData, "request on a notification stream")); }
        let request = match request { Ok(request) => request, Err(error) => return Ok(Some(Response::Failure(error))) };
        match request {
            Request::NotifyToken => return Ok(Some(notifier.issue(&sink).map_or(Response::Failure(crate::Error::Io("no token".into())), Response::Token))),
            Request::NotifyAttach { token } => { notifier.attach(token, reply.try_clone()?)?; attached = true; return Ok(None); }
            _ => {}
        }
        let local = match (&mut machine, route::classify(request)) {
            (Some(upstream), route::Target::Machine(request)) => return Ok(Some(upstream.forward(request))),
            (_, route::Target::Account(request) | route::Target::Machine(request)) => request,
        };
        held.forget(&local, notifier);
        let (response, fired) = { let mut store = locked(owner)?; let response = store.execute_as(local, &subject); (response, store.take_fired()) };
        held.record(&response, &sink, notifier);
        notifier.deliver(&fired);
        Ok(Some(response))
    });
    // A departed client cannot ask for a flush, so its last mutations commit
    // here rather than waiting out the lazy interval.
    for watch in &held.watches { notifier.forget(*watch); }
    let committed = locked(owner).and_then(|mut store| { store.release(held.handles, held.watches); wire::commit(&mut store) });
    served?; committed
}

/// Handles and watches one connection holds in this service's store.
#[derive(Default)]
struct Held { handles: BTreeSet<KeyHandle>, watches: BTreeSet<u64> }
impl Held {
    fn forget(&mut self, request: &Request, notifier: &Notifier) {
        match request {
            Request::As { request, .. } => self.forget(request, notifier),
            Request::Close { key } => { self.handles.remove(key); }
            Request::Unsubscribe { subscription } => { self.watches.remove(subscription); notifier.forget(*subscription); }
            _ => {}
        }
    }
    fn record(&mut self, response: &Response, sink: &Arc<Sink>, notifier: &Notifier) {
        match response {
            Response::Handle { handle, .. } | Response::Created { handle, .. } => { self.handles.insert(*handle); }
            Response::Subscription(id) => { self.watches.insert(*id); notifier.watch(*id, sink); }
            _ => {}
        }
    }
}

/// Write back mutations no client asked to flush, so an owner that is killed
/// loses at most one interval of sets rather than everything since its start.
fn spawn_lazy_writer(store: Arc<Mutex<RegistryStore>>) -> io::Result<()> {
    let worker = thread::Builder::new().name("registry-lazy-writer".into()).spawn(move || loop {
        thread::sleep(LAZY_FLUSH_INTERVAL);
        match locked(&store).and_then(|mut store| wire::commit(&mut store)) {
            Ok(()) => {}
            // A poisoned owner has no consistent state left to write back.
            Err(error) if error.kind() == io::ErrorKind::Other && store.is_poisoned() => {
                eprintln!("registry lazy write stopped: {error}"); return;
            }
            Err(error) => eprintln!("registry lazy write failed: {error}"),
        }
    })?;
    drop(worker);
    Ok(())
}

fn locked(owner: &Mutex<RegistryStore>) -> io::Result<std::sync::MutexGuard<'_, RegistryStore>> {
    owner.lock().map_err(|_| io::Error::other("registry owner poisoned"))
}

#[cfg(test)]
#[path = "service/tests.rs"]
mod tests;
