//! Driver-host coverage (`31gi§9`): pump order and reply shapes, caller
//! completion, cancel, delete and destroy teardown, the kernel-object map.

extern crate std;
use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use std::sync::Mutex;
use super::*;
use crate::Task;
use super::uapi::*;
use crate::nt_object::{lookup_object, IoCancel, IoOwner, NtHandle, NtHandleTable, NtObject, NtObjectType, MOUNT_MANAGER_DEVICE};

const DEVICE_PTR: u64 = 0x1000;
const FILE_PTR: u64 = 0x2000;
const SYNC_OPTIONS: u32 = 0x20;

fn u32_at(params: &[u8], at: usize) -> u32 { u32::from_le_bytes(params[at..at + 4].try_into().unwrap()) }
fn u64_at(params: &[u8], at: usize) -> u64 { u64::from_le_bytes(params[at..at + 8].try_into().unwrap()) }

struct Rig { manager: Arc<NtDeviceManager>, table: NtHandleTable, clients: NtHandleTable, host: Arc<Task>, client: Requester }

fn task(tid: u32) -> Arc<Task> { Arc::new(Task::new(tid, "nt-driver-test", crate::SchedClass::Normal { weight: 1024 })) }

fn rig() -> Rig {
    // A published host thread has its NT client id (`registry::insert`).
    let host = task(10);
    crate::nt_cid::assign_thread(&host);
    Rig { manager: NtDeviceManager::new(), table: NtHandleTable::new(), clients: NtHandleTable::new(), host, client: Requester::new(task(20)) }
}

fn idle<'a>() -> HostAnswer<'a> { HostAnswer { prev: None, status: 0, user_ptr: 0, pending: false, iosb_status: 0, result: 0, data: &[] } }

impl Rig {
    fn pump(&self, answer: HostAnswer<'_>) -> NextRequest {
        self.manager.next_request(answer, PumpHost { table: &self.table, thread: &self.host, reply_max: 4096 })
    }
    fn device(&self, name: &str) -> Arc<NtObject> {
        self.manager.create_device(Some(name), DEVICE_PTR).unwrap();
        lookup_object(name, NtObjectType::Device).unwrap()
    }
    /// Open `device` with one client handle and run its CREATE through the
    /// host, which maps the file.
    fn opened(&self, device: &Arc<NtObject>, options: u32) -> Arc<NtObject> {
        let file = NtDeviceManager::open(device, 1, 0, options, Some(self.client.clone()));
        self.clients.insert(Arc::clone(&file), 0).unwrap();
        let NextRequest::Request { .. } = self.pump(idle()) else { panic!("no create") };
        self.manager.set_kernel_ptr(&file, FILE_PTR).unwrap();
        file
    }
}

type Log = Arc<Mutex<Vec<IrpResult>>>;

fn submit(rig: &Rig, file: &Arc<NtObject>, call: IrpCall, input: Vec<u8>, out_size: u32, tid: u32, io_status: u64) -> (Arc<NtIrp>, Log) {
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&log);
    let irp = NtDeviceManager::submit(file, call, input, out_size, Some(rig.client.clone()), IoOwner { pid: 1, tid, io_status, port_bound: false, blocking: false },
        Box::new(move |result| sink.lock().unwrap().push(result))).unwrap();
    (irp, log)
}

fn request(next: NextRequest) -> ([u8; IRP_PARAMS_BYTES], u32, u32, u64, Vec<u8>) {
    match next {
        NextRequest::Request { params, next, client_tid, client_thread, input, .. } => (params, next, client_tid, client_thread, input),
        other => panic!("not a request: {other:?}"),
    }
}

#[test]
fn sync_object_tracks_the_queue_and_create_carries_host_file_handle_and_device_pointer() {
    let rig = rig();
    assert!(!rig.manager.sync().is_signaled());
    assert_eq!(rig.pump(idle()), NextRequest::Pending);
    let device = rig.device("\\Device\\F1668Create");
    let file = NtDeviceManager::open(&device, 0x12_0089, 3, SYNC_OPTIONS, Some(rig.client.clone()));
    assert!(rig.manager.sync().is_signaled());
    let (params, next, tid, _, input) = request(rig.pump(idle()));
    assert!(!rig.manager.sync().is_signaled());
    assert_eq!((u32_at(&params, 0), u32_at(&params, 4), u32_at(&params, 8), u32_at(&params, 12)), (IRP_CALL_CREATE, 0x12_0089, 3, SYNC_OPTIONS));
    assert_eq!(u64_at(&params, 16), DEVICE_PTR);
    let handle = NtHandle::from_raw(u32_at(&params, 24));
    assert!(Arc::ptr_eq(&rig.table.get(handle, 0).unwrap(), &file), "host handle names the new device file");
    assert!(rig.table.get(NtHandle::from_raw(next), 0).unwrap().irp().is_some(), "next is an IRP handle");
    assert_eq!((tid, input.len()), (crate::nt_cid::thread_id(rig.client.thread()), 0), "the requester's NT client id");
    assert_ne!(tid, 20, "not the Linux tid");
    // The answer retires the create and closes the host's file handle.
    assert_eq!(rig.pump(idle()), NextRequest::Pending);
    assert!(rig.table.get(handle, 0).is_none());
}

#[test]
fn irps_are_handed_out_in_queue_order_with_the_file_pointer() {
    let rig = rig();
    let device = rig.device("\\Device\\F1668Order");
    let file = rig.opened(&device, SYNC_OPTIONS);
    let _read = submit(&rig, &file, IrpCall::Read { key: 0, pos: 9 }, Vec::new(), 64, 1, 0x10);
    let _write = submit(&rig, &file, IrpCall::Write { key: 0, pos: 4 }, vec![1, 2, 3], 0, 1, 0x20);
    let (params, ..) = request(rig.pump(idle()));
    assert_eq!((u32_at(&params, 0), u32_at(&params, 8), u64_at(&params, 16), u64_at(&params, 24)), (IRP_CALL_READ, 64, FILE_PTR, 9));
    let (params, _, _, _, input) = request(rig.pump(HostAnswer { pending: true, status: STATUS_PENDING, ..idle() }));
    assert_eq!((u32_at(&params, 0), u64_at(&params, 8), u64_at(&params, 16)), (IRP_CALL_WRITE, FILE_PTR, 4));
    assert_eq!(input, vec![1, 2, 3]);
}

#[test]
fn a_pending_answer_then_late_result_completes_once_with_output_cut_to_size() {
    let rig = rig();
    let device = rig.device("\\Device\\F1668Late");
    let file = rig.opened(&device, 0);
    let (irp, log) = submit(&rig, &file, IrpCall::Ioctl { code: 0x22_0000 }, vec![7; 4], 2, 1, 0x10);
    let (params, next, ..) = request(rig.pump(idle()));
    assert_eq!((u32_at(&params, 4), u32_at(&params, 8)), (0x22_0000, 2));
    assert!(!irp.is_pending());
    assert_eq!(rig.pump(HostAnswer { pending: true, status: STATUS_PENDING, user_ptr: 0xabc, ..idle() }), NextRequest::Pending);
    assert!(irp.is_pending() && !irp.is_finished());
    let host_irp = Arc::clone(rig.table.get(NtHandle::from_raw(next), 0).unwrap().irp().unwrap());
    NtDeviceManager::set_irp_result(&host_irp, STATUS_SUCCESS, &[9, 8, 7, 6], 4);
    NtDeviceManager::set_irp_result(&host_irp, STATUS_CANCELLED, &[], 0);
    assert_eq!(*log.lock().unwrap(), vec![IrpResult { status: STATUS_SUCCESS, information: 4, data: vec![9, 8] }]);
    assert_eq!(irp.result().unwrap().status, STATUS_SUCCESS);
    // Marked pending, the overlapped request returns pending although it has
    // finished; a synchronous one returns its final status.
    assert!(irp.reports_pending(false) && !irp.reports_pending(true));
}

#[test]
fn prev_finishes_the_irp_at_the_answer_and_non_io_irps_retire() {
    let rig = rig();
    let device = rig.device("\\Device\\F1668Prev");
    let file = rig.opened(&device, 0);
    let (irp, log) = submit(&rig, &file, IrpCall::Read { key: 0, pos: 0 }, Vec::new(), 8, 1, 0x10);
    let (_, next, ..) = request(rig.pump(idle()));
    let prev = Some(NtHandle::from_raw(next));
    rig.pump(HostAnswer { prev, status: STATUS_SUCCESS, iosb_status: STATUS_SUCCESS, result: 3, data: &[1, 2, 3], user_ptr: 0x77, pending: false });
    assert_eq!(irp.result(), Some(IrpResult { status: STATUS_SUCCESS, information: 3, data: vec![1, 2, 3] }));
    assert_eq!(log.lock().unwrap().len(), 1);
    assert!(rig.manager.state.lock().inflight.is_empty(), "create, read retired");
    assert!(!rig.table.contains(NtHandle::from_raw(next)), "the answer closes the current IRP's handle");
}

/// `prev` is closed only while an IRP is current: a pump with nothing
/// current leaves the named handle, whatever it is, open.
#[test]
fn prev_without_a_current_irp_closes_nothing() {
    let rig = rig();
    let held = rig.table.insert(NtObject::new_event(0, true, false), 0).unwrap();
    assert_eq!(rig.pump(HostAnswer { prev: Some(held), ..idle() }), NextRequest::Pending);
    assert!(rig.table.contains(held), "no IRP was current: prev stays open");
}

#[test]
fn input_larger_than_reply_space_overflows_and_stays_queued() {
    let rig = rig();
    let device = rig.device("\\Device\\F1668Overflow");
    let file = rig.opened(&device, 0);
    let _write = submit(&rig, &file, IrpCall::Write { key: 0, pos: 0 }, vec![0; 100], 0, 1, 0x10);
    let small = rig.manager.next_request(idle(), PumpHost { table: &rig.table, thread: &rig.host, reply_max: 10 });
    assert_eq!(small, NextRequest::Overflow { in_size: 100 });
    assert!(rig.manager.sync().is_signaled());
    let (params, _, _, _, input) = request(rig.pump(idle()));
    assert_eq!((u32_at(&params, 0), input.len()), (IRP_CALL_WRITE, 100));
}

#[test]
fn cancel_before_dispatch_queues_cancel_after_the_answer_and_matches_scope() {
    let rig = rig();
    let device = rig.device("\\Device\\F1668Cancel");
    let file = rig.opened(&device, 0);
    let _irp = submit(&rig, &file, IrpCall::Read { key: 0, pos: 0 }, Vec::new(), 8, 3, 0x10);
    assert!(NtDeviceManager::cancel(&file, IoCancel::Thread { pid: 1, tid: 4 }).is_empty(), "other thread");
    assert!(!NtDeviceManager::cancel(&file, IoCancel::Thread { pid: 1, tid: 3 }).is_empty());
    request(rig.pump(idle()));
    let (params, next, ..) = request(rig.pump(HostAnswer { pending: true, status: STATUS_PENDING, user_ptr: 0x5150, ..idle() }));
    assert_eq!((u32_at(&params, 0), u64_at(&params, 8), next), (IRP_CALL_CANCEL, 0x5150, 0));
}

#[test]
fn cancel_after_the_answer_queues_cancel_at_once() {
    let rig = rig();
    let device = rig.device("\\Device\\F1668CancelLate");
    let file = rig.opened(&device, 0);
    let _irp = submit(&rig, &file, IrpCall::Read { key: 0, pos: 0 }, Vec::new(), 8, 3, 0x10);
    request(rig.pump(idle()));
    assert_eq!(rig.pump(HostAnswer { pending: true, status: STATUS_PENDING, user_ptr: 0x6160, ..idle() }), NextRequest::Pending);
    assert!(!NtDeviceManager::cancel(&file, IoCancel::Process { pid: 1, io_status: Some(0x10) }).is_empty());
    assert!(rig.manager.sync().is_signaled());
    let (params, ..) = request(rig.pump(idle()));
    assert_eq!((u32_at(&params, 0), u64_at(&params, 8)), (IRP_CALL_CANCEL, 0x6160));
}

#[test]
fn delete_unlinks_the_name_fails_pending_irps_and_refuses_new_ones() {
    let rig = rig();
    let device = rig.device("\\Device\\F1668Delete");
    let file = rig.opened(&device, 0);
    let (irp, log) = submit(&rig, &file, IrpCall::Flush, Vec::new(), 0, 1, 0x10);
    assert_eq!(rig.manager.delete_device(0x9999), Err(STATUS_INVALID_HANDLE));
    assert_eq!(rig.manager.delete_device(FILE_PTR), Err(STATUS_INVALID_HANDLE), "a file is not a device");
    assert_eq!(rig.manager.delete_device(DEVICE_PTR), Ok(()));
    assert!(lookup_object("\\Device\\F1668Delete", NtObjectType::Device).is_none());
    assert_eq!(irp.result().unwrap().status, STATUS_FILE_DELETED);
    assert_eq!(log.lock().unwrap().len(), 1);
    assert_eq!(rig.manager.delete_device(DEVICE_PTR), Ok(()), "idempotent");
    let refused = NtDeviceManager::submit(&file, IrpCall::Flush, Vec::new(), 0, None, IoOwner { pid: 1, tid: 1, io_status: 0, port_bound: false, blocking: false }, Box::new(|_| {}));
    assert_eq!(refused.err(), Some(STATUS_FILE_DELETED));
}

#[test]
fn closing_the_manager_handle_destroys_it_and_fails_unfinished_irps() {
    let rig = rig();
    let device = rig.device("\\Device\\F1668Destroy");
    let file = rig.opened(&device, 0);
    let (irp, _log) = submit(&rig, &file, IrpCall::Read { key: 0, pos: 0 }, Vec::new(), 8, 1, 0x10);
    let owned = NtObject::new_event(8, true, false);
    rig.manager.set_kernel_ptr(&owned, 0x70).unwrap();
    rig.manager.grab(0x70).unwrap();
    let weak = Arc::downgrade(&owned);
    drop(owned);
    let handle = rig.table.insert(NtObject::new_device_manager(1, Arc::clone(&rig.manager)), 0).unwrap();
    assert!(rig.table.close(handle));
    assert_eq!(irp.result().unwrap().status, STATUS_FILE_DELETED);
    assert!(lookup_object("\\Device\\F1668Destroy", NtObjectType::Device).is_none());
    assert!(device.driver_device().unwrap().manager().is_none(), "device deleted");
    assert!(file.device_file().unwrap().manager().is_none());
    assert!(weak.upgrade().is_none(), "owned map reference dropped");
    assert_eq!(rig.pump(idle()), NextRequest::Error(STATUS_INVALID_HANDLE));
}

#[test]
fn last_handle_close_of_a_device_file_queues_one_close() {
    let rig = rig();
    let device = rig.device("\\Device\\F1668Close");
    let file = NtDeviceManager::open(&device, 1, 0, 0, Some(rig.client.clone()));
    let first = rig.clients.insert(Arc::clone(&file), 0).unwrap();
    let second = rig.clients.insert(Arc::clone(&file), 0).unwrap();
    request(rig.pump(idle()));
    rig.manager.set_kernel_ptr(&file, FILE_PTR).unwrap();
    assert_eq!(rig.pump(idle()), NextRequest::Pending, "create answered; the host closed its handle");
    assert!(rig.clients.close(first));
    assert_eq!(rig.pump(idle()), NextRequest::Pending, "not the last handle");
    assert!(rig.clients.close(second));
    let (params, _, tid, ..) = request(rig.pump(idle()));
    assert_eq!((u32_at(&params, 0), u64_at(&params, 8), tid), (IRP_CALL_CLOSE, FILE_PTR, crate::nt_cid::thread_id(&rig.host)));
    let again = rig.clients.insert(Arc::clone(&file), 0).unwrap();
    assert!(rig.clients.close(again));
    assert_eq!(rig.pump(idle()), NextRequest::Pending, "close is queued once");
}

#[test]
fn kernel_object_map_error_ladder() {
    let rig = rig();
    let event = NtObject::new_event(3, true, false);
    let mutant = NtObject::new_mutant(4, None);
    assert_eq!(rig.manager.kernel_ptr(&event), 0);
    assert_eq!(rig.manager.set_kernel_ptr(&mutant, 0x10), Err(STATUS_INVALID_HANDLE), "unmappable type");
    assert_eq!(rig.manager.set_kernel_ptr(&event, 0x10), Ok(()));
    assert_eq!(rig.manager.set_kernel_ptr(&event, 0x10), Err(STATUS_INVALID_HANDLE), "pointer taken");
    assert_eq!(rig.manager.set_kernel_ptr(&event, 0x20), Ok(()));
    assert_eq!(rig.manager.kernel_ptr(&event), 0x20, "newest pointer");
    assert_eq!(rig.manager.release(0x10), Err(STATUS_INVALID_HANDLE), "not owned");
    assert_eq!(rig.manager.grab(0x10), Ok(()));
    assert_eq!(rig.manager.grab(0x10), Err(STATUS_INVALID_HANDLE), "already owned");
    assert_eq!(rig.manager.grab(0x30), Err(STATUS_INVALID_HANDLE), "unmapped");
    assert!(matches!(rig.manager.kernel_target(0x20), Ok(KernelRef::Object(object)) if Arc::ptr_eq(&object, &event)));
    assert_eq!(rig.manager.release(0x10), Ok(()));
}

#[test]
fn a_dead_unowned_target_owes_one_free_and_an_owned_one_never_dies() {
    let rig = rig();
    let owned = NtObject::new_event(5, true, false);
    let loose = NtObject::new_event(6, true, false);
    rig.manager.set_kernel_ptr(&owned, 0x40).unwrap();
    rig.manager.grab(0x40).unwrap();
    rig.manager.set_kernel_ptr(&loose, 0x50).unwrap();
    drop(owned);
    drop(loose);
    reap_dead_kernel_objects();
    let (params, next, ..) = request(rig.pump(idle()));
    assert_eq!((u32_at(&params, 0), u64_at(&params, 8), next), (IRP_CALL_FREE, 0x50, 0));
    assert_eq!(rig.pump(idle()), NextRequest::Pending, "the owned entry keeps its target");
    assert!(rig.manager.kernel_target(0x40).is_ok());
}

#[test]
fn a_mapped_object_death_wakes_an_idle_host_with_its_free() {
    let rig = rig();
    let unmapped = NtObject::new_event(11, true, false);
    let event = NtObject::new_event(12, true, false);
    let thread = task(31);
    rig.manager.set_kernel_ptr(&event, 0x80).unwrap();
    rig.manager.set_kernel_ptr(&crate::nt_object::thread_object(&thread), 0x90).unwrap();
    assert!(!rig.manager.sync().is_signaled(), "idle host");
    let before = mapped_deaths();
    drop(event);
    assert!(mapped_deaths() > before, "a mapped object's final release schedules the reclaim");
    drop(thread);
    assert!(mapped_deaths() > before + 1, "a mapped thread's final release schedules the reclaim");
    drop(unmapped);
    reap_dead_kernel_objects();
    assert!(rig.manager.sync().is_signaled(), "the reclaim wakes the host");
    let (params, next, ..) = request(rig.pump(idle()));
    assert_eq!((u32_at(&params, 0), u64_at(&params, 8), next), (IRP_CALL_FREE, 0x80, 0));
    let (params, ..) = request(rig.pump(idle()));
    assert_eq!((u32_at(&params, 0), u64_at(&params, 8)), (IRP_CALL_FREE, 0x90));
    assert_eq!(rig.pump(idle()), NextRequest::Pending);
}

#[test]
fn an_ending_thread_cancels_its_driver_irps_but_not_port_only_ones() {
    let rig = rig();
    let device = rig.device("\\Device\\B3925ThreadExit");
    let file = rig.opened(&device, 0);
    let (_irp, _) = submit(&rig, &file, IrpCall::Read { key: 0, pos: 0 }, Vec::new(), 8, 3, 0x10);
    request(rig.pump(idle()));
    assert_eq!(rig.pump(HostAnswer { pending: true, status: STATUS_PENDING, user_ptr: 0x7170, ..idle() }), NextRequest::Pending);
    let port_only = NtDeviceManager::submit(&file, IrpCall::Read { key: 0, pos: 0 }, Vec::new(), 8, None,
        IoOwner { pid: 1, tid: 3, io_status: 0x20, port_bound: true, blocking: false }, Box::new(|_| {})).unwrap();
    assert!(file.cancel_io(IoCancel::ThreadExit { pid: 1, tid: 3 }));
    assert!(!port_only.is_canceled(), "a port-only IRP outlives its thread");
    let (params, ..) = request(rig.pump(idle()));
    assert_eq!(u32_at(&params, 0), IRP_CALL_READ, "the port-only read is handed out");
    let (params, ..) = request(rig.pump(HostAnswer { pending: true, status: STATUS_PENDING, user_ptr: 0x8180, ..idle() }));
    assert_eq!((u32_at(&params, 0), u64_at(&params, 8)), (IRP_CALL_CANCEL, 0x7170));
}

#[test]
fn device_names_collide_with_the_kernel_mount_manager_and_need_a_parent() {
    let rig = rig();
    assert_eq!(rig.manager.create_device(Some(MOUNT_MANAGER_DEVICE), 0x60), Err(STATUS_OBJECT_NAME_COLLISION));
    assert_eq!(rig.manager.create_device(Some("\\F1668Missing\\Dev"), 0x60), Err(STATUS_OBJECT_PATH_NOT_FOUND));
    assert_eq!(rig.manager.create_device(None, 0x60), Ok(()), "unnamed device");
    // A pointer already mapped refuses the mapping, not the device: it stays
    // created and named, as the object server leaves it.
    assert_eq!(rig.manager.create_device(Some("\\Device\\F1668Dup"), 0x60), Err(STATUS_NO_MEMORY), "pointer taken");
    assert!(lookup_object("\\Device\\F1668Dup", NtObjectType::Device).is_some(), "the device keeps its name");
    // Names are matched with case: another spelling is another device.
    assert_eq!(rig.manager.create_device(Some("\\Device\\f1668dup"), 0x70), Ok(()));
}

/// `IoGetDeviceProperty(DevicePropertyPhysicalDeviceObjectName)` reads the
/// name of the handle `get_kernel_object_handle` gives for the PDO pointer;
/// `IoSetDeviceInterfaceState` links the interface name to it. The PDO's
/// published name is that name, and the link reaches the PDO.
#[test]
fn pdo_handle_names_the_device_the_interface_link_reaches() {
    let rig = rig();
    let pdo = rig.device("\\Device\\b3909_pdo_00000000");
    let Ok(KernelRef::Object(mapped)) = rig.manager.kernel_target(DEVICE_PTR) else { panic!("pdo not mapped") };
    assert!(Arc::ptr_eq(&mapped, &pdo));
    let name = crate::nt_object::object_name(&mapped).unwrap();
    assert_eq!(name, "\\Device\\b3909_pdo_00000000");
    let link_path = "\\??\\HID#VID_045E&PID_028E&IG_00#b3909#{4d1e55b2-f16f-11cf-88cb-001111000030}";
    let (link, _) = crate::nt_object::publish(link_path, rig.table.new_symbolic_link(name));
    crate::nt_object::make_permanent(&link);
    let resolved = crate::nt_object::resolve_symbolic_links(&link_path.to_ascii_lowercase()).unwrap();
    assert!(Arc::ptr_eq(&crate::nt_object::lookup_named(&resolved).unwrap(), &pdo));
}

#[path = "requester.rs"]
mod requester;
