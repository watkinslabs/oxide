//! One device manager: the devices a driver host owns, its IRP queue, the
//! set of unfinished IRPs and its kernel-object map (`31gi§2`).
//!
//! Lock: `state` (`NtDeviceManager`) is held while the manager inserts host
//! handles and sets or resets its sync event. Handle closes, reference
//! drops and IRP completions run after it is released (`Deferred`).

use alloc::{collections::VecDeque, string::String, sync::Arc, vec::Vec};
use sync::{NtDeviceManager as ManagerLock, Spinlock};
use super::super::{namespace, IoCancel, IoOwner, NamedObjectState, NtEvent, NtHandle, NtObject};
use super::irp::{IrpCompletion, IrpResult, NtIrp, Requester};
use super::kernel_objects::{key_of, KernelKey, KernelObjects, KernelRef, KernelTarget};
use super::uapi::*;

pub(super) struct State {
    pub live: bool,
    pub devices: Vec<Arc<NtObject>>,
    pub queue: VecDeque<Arc<NtIrp>>,
    /// IRP the host holds, with the host file handle a CREATE carried.
    pub current: Option<(Arc<NtIrp>, Option<NtHandle>)>,
    /// Every unfinished IRP that belongs to a device file.
    pub inflight: Vec<Arc<NtIrp>>,
    pub objects: KernelObjects,
}

/// Work released by a manager transition, run after its lock drops.
#[derive(Default)]
pub(super) struct Deferred {
    pub completions: Vec<(IrpCompletion, IrpResult)>,
    pub refs: Vec<KernelRef>,
    pub objects: Vec<Arc<NtObject>>,
    /// IRPs leaving the manager: each holds its requesting thread.
    pub irps: Vec<Arc<NtIrp>>,
}

impl Deferred {
    pub fn run(self) {
        for (completion, result) in self.completions { completion(result); }
        drop(self.refs);
        drop(self.objects);
        drop(self.irps);
    }
}

/// The server side of one driver host.
pub struct NtDeviceManager {
    pub(super) state: Spinlock<State, ManagerLock>,
    sync: Arc<NtEvent>,
}

impl NtDeviceManager {
    /// An empty manager; its sync object starts unsignalled. # C: O(1)
    pub fn new() -> Arc<Self> {
        let manager = Arc::new(Self {
            state: Spinlock::new(State { live: true, devices: Vec::new(), queue: VecDeque::new(), current: None,
                inflight: Vec::new(), objects: KernelObjects::default() }),
            sync: NtEvent::new_shared(true, false),
        });
        super::death::register(&manager);
        manager
    }

    /// `create_device_manager`: a fresh manager's handle object. # C: O(1)
    pub fn create_object() -> Arc<NtObject> { NtObject::new_device_manager(namespace::next_object_id(), Self::new()) }

    /// Event a wait on the manager handle observes: IRPs are queued. # C: O(1)
    pub fn sync(&self) -> Arc<NtEvent> { Arc::clone(&self.sync) }

    pub(super) fn enqueue(&self, st: &mut State, irp: Arc<NtIrp>) {
        if irp.file().is_some() { st.inflight.push(Arc::clone(&irp)); }
        st.queue.push_back(irp);
        if st.queue.len() == 1 { self.sync.set(); }
    }

    pub(super) fn reset_if_idle(&self, st: &State) { if st.queue.is_empty() { self.sync.reset(); } }

    /// Finish `irp` with `status`, taking it out of the unfinished set.
    pub(super) fn finish(st: &mut State, irp: &Arc<NtIrp>, status: u32, data: &[u8], information: u64, out: &mut Deferred) {
        let file = irp.file();
        if let Some(done) = irp.finish(status, data, information) { out.completions.push(done); }
        st.inflight.retain(|other| !Arc::ptr_eq(other, irp));
        if let Some(file) = file { out.objects.push(file); }
    }

    fn queue_cancel(self: &Arc<Self>, st: &mut State, user_ptr: u64) {
        let irp = NtIrp::new(IrpCall::Cancel { irp: user_ptr }, Arc::downgrade(self), None, None, None, Vec::new(), 0, None);
        self.enqueue(st, irp);
    }

    /// Queue `irp`'s CANCEL when the host knows its pointer. # C: O(1)
    pub(super) fn cancel_known(self: &Arc<Self>, st: &mut State, irp: &Arc<NtIrp>) {
        let user_ptr = irp.user_ptr();
        if user_ptr != 0 && irp.file().is_some() { self.queue_cancel(st, user_ptr); }
    }

    /// Create device `name` (absolute, links resolved; `None` = unnamed) for
    /// the host's object at `user_ptr`, owned by this manager. The name is
    /// matched with case, as a request naming no attributes is. A device whose
    /// pointer cannot be mapped is still created, named and owned, and the
    /// request reports `STATUS_NO_MEMORY`. # C: O(N_namespace)
    pub fn create_device(self: &Arc<Self>, name: Option<&str>, user_ptr: u64) -> Result<(), u32> {
        let device = NtObject::new_driver_device(namespace::next_object_id(), Arc::downgrade(self));
        if let Some(name) = name {
            let path: String = namespace::resolve_parent_symbolic_links_as(name, false).map_err(|_| STATUS_OBJECT_NAME_INVALID)?;
            match namespace::publish_as(&path, Arc::clone(&device), false).1 {
                NamedObjectState::Created => namespace::make_permanent(&device),
                NamedObjectState::Existing | NamedObjectState::TypeMismatch => return Err(STATUS_OBJECT_NAME_COLLISION),
                NamedObjectState::ParentMissing => return Err(STATUS_OBJECT_PATH_NOT_FOUND),
                NamedObjectState::ParentNotDirectory => return Err(STATUS_OBJECT_TYPE_MISMATCH),
            }
        }
        let mut st = self.state.lock();
        if !st.live { drop(st); namespace::unlink(&device); return Err(STATUS_NO_MEMORY); }
        st.devices.push(Arc::clone(&device));
        let mapped = st.objects.set(KernelTarget::Object(Arc::downgrade(&device)), user_ptr) && st.objects.grab(user_ptr);
        drop(st);
        if mapped { Ok(()) } else { Err(STATUS_NO_MEMORY) }
    }

    /// Delete the device mapped at `user_ptr`: unlink its name, fail its
    /// files' IRPs. Deleting twice succeeds. # C: O(N_inflight + N_namespace)
    pub fn delete_device(&self, user_ptr: u64) -> Result<(), u32> {
        let mut out = Deferred::default();
        let mut st = self.state.lock();
        let device = match st.objects.target(user_ptr) {
            Some(KernelRef::Object(device)) if device.driver_device().is_some() => device,
            other => { drop(st); drop(other); return Err(STATUS_INVALID_HANDLE); }
        };
        self.delete_locked(&mut st, &device, &mut out);
        drop(st);
        out.objects.push(device);
        out.run();
        Ok(())
    }

    fn delete_locked(&self, st: &mut State, device: &Arc<NtObject>, out: &mut Deferred) {
        let Some(driver) = device.driver_device() else { return; };
        if !driver.mark_deleted() { return; }
        let doomed: Vec<Arc<NtIrp>> = st.inflight.iter().filter(|irp| irp.file().is_some_and(|file|
            file.device_file().is_some_and(|open| Arc::ptr_eq(open.device(), device)))).cloned().collect();
        for irp in &doomed {
            st.queue.retain(|queued| !Arc::ptr_eq(queued, irp));
            Self::finish(st, irp, STATUS_FILE_DELETED, &[], 0, out);
        }
        out.irps.extend(doomed);
        self.reset_if_idle(st);
        if let Some(index) = st.devices.iter().position(|owned| Arc::ptr_eq(owned, device)) { out.objects.push(st.devices.remove(index)); }
        namespace::unlink(device);
    }

    /// Last handle to the manager closed: drop owned references, delete
    /// every device, fail every unfinished IRP. # C: O(N_devices × N_inflight)
    pub fn destroy(&self) {
        let mut out = Deferred::default();
        let mut st = self.state.lock();
        if !core::mem::replace(&mut st.live, false) { return; }
        out.refs = st.objects.drain();
        for device in st.devices.clone() { self.delete_locked(&mut st, &device, &mut out); }
        for irp in core::mem::take(&mut st.inflight) { Self::finish(&mut st, &irp, STATUS_FILE_DELETED, &[], 0, &mut out); out.irps.push(irp); }
        out.irps.extend(st.queue.drain(..));
        out.irps.extend(st.current.take().map(|(irp, _)| irp));
        self.sync.reset();
        drop(st);
        out.run();
    }

    /// Open `device`: a new device file and its queued CREATE (`31gi§5`,
    /// not awaited). A device with no live manager opens with no IRP.
    /// # C: O(1)
    /// `access` is the caller's desired access as it asked, which the CREATE
    /// carries to the driver unmapped. # C: O(1)
    pub fn open(device: &Arc<NtObject>, access: u32, sharing: u32, options: u32, requester: Option<Requester>) -> Arc<NtObject> {
        let file = NtObject::new_device_file(namespace::next_object_id(), Arc::clone(device), options);
        if let Some(manager) = device.driver_device().and_then(|driver| driver.manager()) {
            let irp = NtIrp::new(IrpCall::Create { access, sharing, options }, Arc::downgrade(&manager), Some(Arc::clone(&file)),
                requester, None, Vec::new(), 0, None);
            let mut st = manager.state.lock();
            if st.live { manager.enqueue(&mut st, irp); }
        }
        file
    }

    /// Queue one awaited I/O IRP on device file `file`. Refused with
    /// `STATUS_FILE_DELETED` when its device has no live manager.
    /// # C: O(1)
    #[allow(clippy::too_many_arguments)]
    pub fn submit(file: &Arc<NtObject>, call: IrpCall, input: Vec<u8>, out_size: u32, requester: Option<Requester>,
                  owner: IoOwner, completion: IrpCompletion) -> Result<Arc<NtIrp>, u32> {
        let open = file.device_file().ok_or(STATUS_INVALID_HANDLE)?;
        let manager = open.manager().ok_or(STATUS_FILE_DELETED)?;
        let irp = NtIrp::new(call, Arc::downgrade(&manager), Some(Arc::clone(file)), requester, Some(owner), input, out_size, Some(completion));
        let mut st = manager.state.lock();
        if !st.live { return Err(STATUS_FILE_DELETED); }
        manager.enqueue(&mut st, Arc::clone(&irp));
        Ok(irp)
    }

    /// Last handle to device file `file` closed: queue its CLOSE once.
    /// # C: O(1)
    pub fn file_closed(file: &Arc<NtObject>, requester: Option<Requester>) {
        let Some(open) = file.device_file() else { return; };
        if !open.mark_closed() { return; }
        let Some(manager) = open.manager() else { return; };
        let irp = NtIrp::new(IrpCall::Close, Arc::downgrade(&manager), Some(Arc::clone(file)), requester, None, Vec::new(), 0, None);
        let mut st = manager.state.lock();
        if st.live { manager.enqueue(&mut st, irp); }
    }

    /// Cancel the unfinished IRPs on `file` that `scope` names; true when
    /// any matched. # C: O(N_inflight)
    pub fn cancel(file: &Arc<NtObject>, scope: IoCancel) -> Vec<Arc<NtIrp>> {
        let Some(manager) = file.device_file().and_then(|open| open.manager()) else { return Vec::new(); };
        let mut st = manager.state.lock();
        let matched: Vec<Arc<NtIrp>> = st.inflight.iter().filter(|irp| irp.file().is_some_and(|owner| Arc::ptr_eq(&owner, file))
            && irp.owner().is_some_and(|owner| scope.matches(owner))).cloned().collect();
        for irp in &matched { if irp.mark_canceled() { manager.cancel_known(&mut st, irp); } }
        drop(st);
        matched
    }

    /// Cancel one IRP whose caller stopped waiting. # C: O(1)
    pub fn cancel_irp(irp: &Arc<NtIrp>) {
        let Some(manager) = irp.manager() else { return; };
        let mut st = manager.state.lock();
        if irp.mark_canceled() { manager.cancel_known(&mut st, irp); }
    }

    /// `get_kernel_object_ptr`: newest pointer of `object`, 0 when unmapped. # C: O(N_map)
    pub fn kernel_ptr(&self, object: &NtObject) -> u64 { self.state.lock().objects.ptr_of(key_of(object)) }

    /// Pointer mapped to thread `key`, 0 when unmapped. # C: O(N_map)
    pub fn kernel_ptr_of(&self, key: KernelKey) -> u64 { self.state.lock().objects.ptr_of(key) }

    /// `set_kernel_object_ptr`. # C: O(log N_map)
    pub fn set_kernel_ptr(&self, object: &Arc<NtObject>, user_ptr: u64) -> Result<(), u32> {
        let target = KernelTarget::of(object).ok_or(STATUS_INVALID_HANDLE)?;
        if self.state.lock().objects.set(target, user_ptr) { Ok(()) } else { Err(STATUS_INVALID_HANDLE) }
    }

    /// `grab_kernel_object`. # C: O(log N_map)
    pub fn grab(&self, user_ptr: u64) -> Result<(), u32> {
        if self.state.lock().objects.grab(user_ptr) { Ok(()) } else { Err(STATUS_INVALID_HANDLE) }
    }

    /// `release_kernel_object`; the reference drops after the lock. # C: O(log N_map)
    pub fn release(&self, user_ptr: u64) -> Result<(), u32> {
        let released = self.state.lock().objects.release(user_ptr);
        released.map(drop).ok_or(STATUS_INVALID_HANDLE)
    }

    /// Target of `user_ptr` for `get_kernel_object_handle`. # C: O(log N_map)
    pub fn kernel_target(&self, user_ptr: u64) -> Result<KernelRef, u32> {
        self.state.lock().objects.target(user_ptr).ok_or(STATUS_INVALID_HANDLE)
    }
}
