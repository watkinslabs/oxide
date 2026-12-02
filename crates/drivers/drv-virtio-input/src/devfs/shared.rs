use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::locking::EvdevLock;
use vfs::{File, Ino, Inode};

use crate::evdev_queue::{EvdevClientQueue, EventTimes, MAX_EVDEV};

/// First number in evdev's reserved range. Sourced from the one owner of
/// pseudo-inode number space so no other subsystem can mint into it: this base
/// used to be `0x7400_0000`, which `epoll_create(2)` also claimed, and
/// `/dev/input/event0` and epoll's first instance reported the same `st_ino`.
/// # C: O(1)
pub(crate) const EVDEV_INO_BASE: Ino = vfs::pseudo_ino::EVDEV.start();

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct EvdevIdentity {
    pub device_key: input::InputDeviceKey,
    pub input_id: u32,
    pub evdev_id: u32,
    pub generation: u64,
}

/// Backend-private identity for one published `/dev/input/eventN` inode.
pub(crate) struct EvdevData {
    pub endpoint: Arc<EvdevEndpoint>,
}

#[derive(Clone)]
struct ClientSlot {
    id: u64,
    queue: Arc<EvdevClientQueue>,
}

struct EndpointState {
    // An IRQ retains a single list reference for the entire packet. Writers
    // copy on membership changes while a reader is visiting the old list.
    clients: Option<Arc<Vec<ClientSlot>>>,
    grab: Option<u64>,
}

/// One Linux evdev object generation. Open files retain this exact object.
pub(crate) struct EvdevEndpoint {
    identity: EvdevIdentity,
    model: Option<input::DeviceHandle>,
    alive: AtomicBool,
    state: EvdevLock<EndpointState>,
}

/// `file->private_data` for one evdev open file description.
pub(crate) struct EvdevOpen {
    endpoint: Arc<EvdevEndpoint>,
    client_id: u64,
    queue: Arc<EvdevClientQueue>,
}

static NEXT_ENDPOINT_GENERATION: AtomicU64 = AtomicU64::new(1);
static NEXT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);

impl EvdevEndpoint {
    /// # C: O(1)
    pub(crate) fn from_device(model: input::DeviceHandle) -> Arc<Self> {
        Self::new(model.device_key, model.input_id, model.evdev_id, Some(model))
    }

    fn new(
        device_key: input::InputDeviceKey,
        input_id: u32,
        evdev_id: u32,
        model: Option<input::DeviceHandle>,
    ) -> Arc<Self> {
        Arc::new(Self {
            identity: EvdevIdentity {
                device_key,
                input_id,
                evdev_id,
                generation: NEXT_ENDPOINT_GENERATION.fetch_add(1, Ordering::Relaxed),
            },
            model,
            alive: AtomicBool::new(true),
            state: EvdevLock::new(EndpointState { clients: Some(Arc::new(Vec::new())), grab: None }),
        })
    }

    /// # C: O(1)
    pub(crate) fn identity(&self) -> EvdevIdentity { self.identity }

    /// # C: O(1)
    pub(crate) fn device(&self) -> Option<&input::DeviceHandle> { self.model.as_ref() }

    /// # C: O(1)
    pub(crate) fn is_alive(&self) -> bool { self.alive.load(Ordering::Acquire) }

    /// # C: O(open clients)
    pub(crate) fn open(self: &Arc<Self>) -> Option<EvdevOpen> {
        let hint = self.model.as_ref().map_or(0, |model| model.hint_events_per_packet);
        let queue = EvdevClientQueue::new(crate::evdev_queue::client_buffer_size(hint));
        let id = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);
        let mut state = self.state.lock();
        Arc::make_mut(state.clients.as_mut()?).push(ClientSlot { id, queue: Arc::clone(&queue) });
        Some(EvdevOpen { endpoint: Arc::clone(self), client_id: id, queue })
    }

    /// # C: O(open clients × packet values)
    pub(crate) fn push_packet(&self, values: &[input::InputValue], times: EventTimes) {
        let (clients, grab) = {
            let state = self.state.lock();
            let Some(clients) = state.clients.as_ref() else { return; };
            (Arc::clone(clients), state.grab)
        };
        for client in clients.iter() {
            if grab.is_none_or(|id| id == client.id) {
                client.queue.push_packet(values, times);
            }
        }
    }

    /// # C: O(open clients)
    pub(crate) fn disconnect(&self) {
        let clients = {
            let mut state = self.state.lock();
            let Some(clients) = state.clients.take() else { return; };
            state.grab = None;
            self.alive.store(false, Ordering::Release);
            clients
        };
        for client in clients.iter() { client.queue.disconnect(); }
    }

    fn detach(&self, id: u64) {
        let mut state = self.state.lock();
        let Some(clients) = state.clients.as_mut() else { return; };
        if let Some(index) = clients.iter().position(|client| client.id == id) {
            Arc::make_mut(clients).remove(index);
        }
        if state.grab == Some(id) { state.grab = None; }
    }

    fn try_grab(&self, id: u64) -> bool {
        let mut state = self.state.lock();
        if state.grab.is_some() { return false; }
        let Some(clients) = state.clients.as_ref() else { return false; };
        if !clients.iter().any(|client| client.id == id) { return false; }
        state.grab = Some(id);
        true
    }

    fn ungrab(&self, id: u64) -> bool {
        let mut state = self.state.lock();
        if state.grab != Some(id) { return false; }
        state.grab = None;
        true
    }
}

impl EvdevOpen {
    /// Immutable metadata of the installation this description opened. # C: O(1)
    pub(crate) fn model(&self) -> Option<&input::InputMetadata> { self.endpoint.model.as_deref() }

    /// # C: O(1)
    pub(crate) fn identity(&self) -> EvdevIdentity { self.endpoint.identity() }

    /// # C: O(1)
    pub(crate) fn is_live(&self) -> bool {
        self.endpoint.is_alive()
            && !self.queue.is_revoked()
            && !self.queue.is_disconnected()
    }

    /// # C: O(1)
    pub(crate) fn has_pending(&self) -> bool { !self.queue.is_empty() }

    /// # C: O(min(queued, dst / input-event size))
    pub(crate) fn try_pop_bytes(&self, dst: &mut [u8]) -> Option<usize> {
        self.queue.try_pop_bytes(dst)
    }

    /// # C: O(1)
    pub(crate) fn queue(&self) -> &EvdevClientQueue { &self.queue }

    /// # C: O(open clients)
    pub(crate) fn try_grab(&self) -> bool { self.endpoint.try_grab(self.client_id) }

    /// # C: O(1)
    pub(crate) fn ungrab(&self) -> bool { self.endpoint.ungrab(self.client_id) }

    /// # C: O(open clients)
    pub(crate) fn revoke(&self) {
        self.queue.revoke();
        self.endpoint.detach(self.client_id);
    }

    /// # C: O(bits + queued)
    pub(crate) fn copy_state_and_flush(
        &self,
        ev_type: u16,
        bits: &[u8],
        out: &mut [u8],
    ) -> usize {
        self.queue.copy_state_and_flush(ev_type, bits, out)
    }

    /// # C: O(queued)
    pub(crate) fn set_clock(&self, clock_id: i32) -> bool { self.queue.set_clock(clock_id) }

    /// # C: O(out)
    pub(crate) fn mask_get(&self, ev_type: u32, out: &mut [u8]) -> Option<usize> {
        self.queue.mask_get(ev_type, out)
    }

    /// # C: O(mask bytes)
    pub(crate) fn mask_set(&self, ev_type: u32, bytes: &[u8]) -> bool {
        self.queue.mask_set(ev_type, bytes)
    }
}

impl Drop for EvdevOpen {
    fn drop(&mut self) {
        self.queue.detach();
        self.endpoint.detach(self.client_id);
    }
}

pub(crate) fn evdev_endpoint(inode: &Inode) -> Option<&Arc<EvdevEndpoint>> {
    inode.private::<EvdevData>().map(|data| &data.endpoint)
}

/// The event index a `/dev/input/eventN` node addresses, from its device
/// NUMBER. `None` for any inode that is not an evdev node. # C: O(1)
pub(crate) fn node_evdev_id(rdev: u32) -> Option<u32> {
    let devt = vfs::Devt::from_raw(rdev);
    if devt.major() != crate::consts::INPUT_MAJOR { return None; }
    let id = devt.minor().checked_sub(crate::consts::EVENT_MINOR_BASE)?;
    if id as usize >= MAX_EVDEV { return None; }
    Some(id)
}

/// The endpoint an `open(2)` of this node must attach to (Linux `chrdev_open`:
/// the device NUMBER selects the live driver object, never a pointer the node
/// captured when it was created). A node cached, bind-mounted, or cloned into
/// another mount namespace before a driver rebind therefore opens the CURRENT
/// device instead of the dead one it was minted against; an already-open file
/// description keeps the endpoint it attached to and stays dead.
/// # C: O(1)
pub(crate) fn open_endpoint(inode: &Inode) -> Option<Arc<EvdevEndpoint>> {
    super::current_endpoint(node_evdev_id(inode.rdev())?)
}

pub(crate) fn install_open(file: &File, opened: EvdevOpen) {
    let raw = Box::into_raw(Box::new(opened)) as u64;
    file.set_private_data(raw);
}

/// Borrow the exact evdev client owned by this open file description.
/// # C: O(1)
pub(crate) fn evdev_open(file: &File) -> Option<&EvdevOpen> {
    let raw = file.private_data();
    if raw == 0 { return None; }
    // SAFETY: install_open stores one live Box<EvdevOpen> until final File release.
    Some(unsafe { &*(raw as *const EvdevOpen) })
}

pub(crate) fn release_open(file: &File) {
    let raw = file.private_data();
    file.set_private_data(0);
    if raw == 0 { return; }
    // SAFETY: final File release consumes the unique Box installed by install_open.
    unsafe { drop(Box::from_raw(raw as *mut EvdevOpen)); }
}

#[cfg(test)]
const TEST_DEVICE_KEY_BASE_RAW: u32 = 0x7e00_0000;

#[cfg(test)]
pub(crate) fn test_endpoint(id: u32, input_id: u32) -> Arc<EvdevEndpoint> {
    EvdevEndpoint::new(
        input::InputDeviceKey::Virtio(input::VirtioChildDeviceKey::from_raw(
            TEST_DEVICE_KEY_BASE_RAW + id,
        )),
        input_id,
        id,
        None,
    )
}
