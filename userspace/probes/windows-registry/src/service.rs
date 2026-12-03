//! Bounded persistent clients sharing one canonical registry transaction owner.
use std::{collections::BTreeSet, io, num::NonZeroUsize, os::unix::{io::AsRawFd, net::{UnixListener, UnixStream}}, path::PathBuf,
    sync::{Arc, Mutex, atomic::{AtomicUsize, Ordering}}, thread};
use crate::{Authority, KeyHandle, RegistryStore, Request, Response, limits::LAZY_FLUSH_INTERVAL, route, wire};

#[derive(Clone, Copy, Debug)]
pub struct ServerLimits { pub max_clients: NonZeroUsize }

/// Which service one listener is (`31ac§3`).
#[derive(Clone, Debug)]
pub enum Role {
    /// System service over the machine hive; a peer whose uid is
    /// `administrator` writes, every other peer reads.
    Machine { administrator: u32 },
    /// Account service over HKCU; machine roots go to `machine`.
    Account { machine: PathBuf },
}

/// Authority one peer uid holds over the machine hive. # C: O(1)
pub fn machine_authority(peer: u32, administrator: u32) -> Authority {
    if peer == administrator { Authority::Writer } else { Authority::Reader }
}

/// Connecting peer's uid, as the kernel recorded it at connect. # C: O(1)
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut credentials = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `length` bytes into the local ucred owned by this frame for a live socket fd.
    let status = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut credentials as *mut libc::ucred).cast(), &mut length) };
    if status != 0 { return Err(io::Error::last_os_error()); }
    if length as usize != std::mem::size_of::<libc::ucred>() { return Err(io::Error::other("short peer credentials")); }
    Ok(credentials.uid)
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
    let active = Arc::new(AtomicUsize::new(0));
    spawn_lazy_writer(Arc::clone(&store))?;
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
        let owner = Arc::clone(&store); let role = role.clone();
        // Failed spawn drops the closure, releasing both accepted stream and admission permit.
        match thread::Builder::new().name("registry-client".into()).spawn(move || {
            let _permit = permit;
            if let Err(error) = serve_client(stream, &owner, &role) { eprintln!("registry client failed: {error}"); }
        }) {
            Ok(worker) => drop(worker),
            Err(error) => eprintln!("registry client rejected: cannot create worker: {error}"),
        }
    }
}

/// Serve one connection for `role`; its remaining handles and watches close
/// when it departs. Machine requests are forwarded outside the store mutex.
pub fn serve_client(mut stream: UnixStream, owner: &Mutex<RegistryStore>, role: &Role) -> io::Result<()> {
    let (authority, machine) = match role {
        Role::Machine { administrator } => (machine_authority(peer_uid(&stream)?, *administrator), None),
        Role::Account { machine } => (Authority::Writer, Some(route::Upstream::new(machine))),
    };
    let mut machine = machine; let mut held = Held::default();
    let served = wire::serve_requests(&mut stream, |request| {
        let request = match request { Ok(request) => request, Err(error) => return Ok(Response::Failure(error)) };
        let local = match (&mut machine, route::classify(request)) {
            (Some(upstream), route::Target::Machine(request)) => return Ok(upstream.forward(request)),
            (_, route::Target::Account(request) | route::Target::Machine(request)) => request,
        };
        held.forget(&local);
        let response = locked(owner)?.execute_as(local, authority);
        held.record(&response); Ok(response)
    });
    // A departed client cannot ask for a flush, so its last mutations commit
    // here rather than waiting out the lazy interval.
    let committed = locked(owner).and_then(|mut store| { store.release(held.handles, held.watches); wire::commit(&mut store) });
    served?; committed
}

/// Handles and watches one connection holds in this service's store.
#[derive(Default)]
struct Held { handles: BTreeSet<KeyHandle>, watches: BTreeSet<u64> }
impl Held {
    fn forget(&mut self, request: &Request) {
        match request {
            Request::Close { key } => { self.handles.remove(key); }
            Request::Unsubscribe { subscription } => { self.watches.remove(subscription); }
            _ => {}
        }
    }
    fn record(&mut self, response: &Response) {
        match response {
            Response::Handle(handle) | Response::Created { handle, .. } => { self.handles.insert(*handle); }
            Response::Subscription(id) => { self.watches.insert(*id); }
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
