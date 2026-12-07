//! Control-code dispatch for socket handles, and the codes answered from
//! the socket's Windows-side state alone: event and message select, event
//! readout, nonblocking mode, the stored buffer sizes and timeouts, address
//! reuse, socket identity and the pending-error readout.

use alloc::{sync::Arc, vec, vec::Vec};
use sched::nt_object::socket::status::{ntstatus, wsa_error};
use sched::nt_object::socket::uapi::*;
use sched::nt_object::socket::{Conn, SockMessage};
use sched::nt_object::{NtObject, NtSocket};
use super::abi::*;
use super::issue::Call;
use super::native;

const EVENT_MODIFY_STATE: u32 = 0x0002;
/// Largest control transfer copied in, as for every device control.
const MAX_CONTROL_BYTES: usize = 16 * 1024 * 1024;

/// `NtDeviceIoControlFile` on a socket handle. # Sleeps: may
pub(crate) fn dispatch(cur: &sched::Task, object: Arc<NtObject>, socket: Arc<NtSocket>,
                       request: &crate::nt_file_sig::DeviceControl, apc: u64) -> u64 {
    let (in_len, out_len) = (request.input_length as usize, request.output_length as usize);
    if in_len > MAX_CONTROL_BYTES || out_len > MAX_CONTROL_BYTES { return u64::from(STATUS_INVALID_PARAMETER); }
    let mut input = vec![0u8; in_len];
    if in_len != 0 && uaccess::copy_from_user(&mut input, request.input).is_err() { return u64::from(STATUS_ACCESS_VIOLATION); }
    let report = crate::nt_io_report::IoReport { event: request.event, apc, apc_context: request.apc_context, io_status: request.io_status, buffer: 0 };
    let call = Call { cur, object, socket, code: request.code, input, in_ptr: request.input, output: request.output, out_len, report };
    if call.code != IOCTL_AFD_WINE_CREATE && call.code != IOCTL_AFD_POLL && call.socket.native().is_none() {
        return u64::from(STATUS_INVALID_HANDLE);
    }
    route(&call)
}

fn route(call: &Call) -> u64 {
    match call.code {
        IOCTL_AFD_WINE_CREATE => super::conn::create(call),
        IOCTL_AFD_BIND => super::conn::bind(call),
        IOCTL_AFD_LISTEN => super::conn::listen(call),
        IOCTL_AFD_WINE_CONNECT => super::conn::connect(call),
        IOCTL_AFD_WINE_ACCEPT => super::conn::accept(call),
        IOCTL_AFD_WINE_ACCEPT_INTO => super::conn::accept_into(call),
        IOCTL_AFD_WINE_SHUTDOWN => super::conn::shutdown(call),
        IOCTL_AFD_GETSOCKNAME => super::conn::sockname(call),
        IOCTL_AFD_WINE_GETPEERNAME => super::conn::peername(call),
        IOCTL_AFD_WINE_DEFER => super::conn::defer(call),
        IOCTL_AFD_RECV | IOCTL_AFD_WINE_RECVMSG => super::data::recv_control(call),
        IOCTL_AFD_WINE_SENDMSG => super::data::send_control(call),
        IOCTL_AFD_WINE_TRANSMIT => super::data::transmit(call),
        IOCTL_AFD_POLL => super::poll::poll(call),
        IOCTL_AFD_EVENT_SELECT => event_select(call),
        IOCTL_AFD_GET_EVENTS => get_events(call),
        IOCTL_AFD_WINE_MESSAGE_SELECT => message_select(call),
        IOCTL_AFD_WINE_FIONBIO => fionbio(call),
        IOCTL_AFD_WINE_COMPLETE_ASYNC => complete_async(call),
        IOCTL_AFD_WINE_GET_INFO => get_info(call),
        IOCTL_AFD_WINE_ADDRESS_LIST_CHANGE => address_list_change(call),
        code => match super::sockopt::route(call, code) {
            Some(status) => status,
            None => u64::from(if code >> 16 == AFD_PRIVATE_DEVICE { STATUS_NOT_SUPPORTED } else { STATUS_INVALID_DEVICE_REQUEST }),
        },
    }
}

/// Reselect after a state change: the pump re-reads what the socket waits for.
pub(super) fn reselect(socket: &Arc<NtSocket>) { super::pump::kick(socket); }

/// Post one message-select notification. # C: O(N_windows)
pub(super) fn post_message(message: SockMessage) {
    if !crate::nt_window::user_input::post_message_from_kernel(message.window, message.message, message.wparam, message.lparam as i64) {
        klog::write_raw(b"[AFD] message-select post refused: no window owner or queue\n");
    }
}

fn event_select(call: &Call) -> u64 {
    // The request is pending from the start: even a refusal is reported.
    let pending = reports_error_as_completion(call.code);
    let Some((handle, mask)) = super::abi::event_select(&call.input) else { return call.reply(STATUS_INVALID_PARAMETER, 0, &[], pending) };
    let event = if handle != 0 || mask != 0 {
        let table = call.cur.thread_group.nt_handles();
        let found = u32::try_from(handle).ok()
            .and_then(|raw| table.get(sched::nt_object::NtHandle::from_raw(raw), EVENT_MODIFY_STATE))
            .and_then(|object| object.event());
        match found { Some(event) => Some(event), None => return call.reply(STATUS_INVALID_PARAMETER, 0, &[], pending) }
    } else { None };
    let signal = call.socket.with(|inner| {
        let st = &mut inner.st;
        st.event = event.clone();
        st.mask = mask;
        st.window = 0; st.message = 0; st.wparam = 0;
        st.nonblocking = true;
        st.pending & mask != 0
    });
    reselect(&call.socket);
    if signal { if let Some(event) = &event { event.set(); } }
    call.reply(STATUS_SUCCESS, 0, &[], pending)
}

fn get_events(call: &Call) -> u64 {
    if call.out_len < GET_EVENTS_BYTES { return u64::from(STATUS_INVALID_PARAMETER); }
    // The input buffer pointer itself names the event to reset.
    let reset = if call.in_ptr == 0 { None } else {
        let table = call.cur.thread_group.nt_handles();
        let found = u32::try_from(call.in_ptr).ok()
            .and_then(|raw| table.get(sched::nt_object::NtHandle::from_raw(raw), EVENT_MODIFY_STATE))
            .and_then(|object| object.event());
        match found { Some(event) => Some(event), None => return u64::from(STATUS_INVALID_HANDLE) }
    };
    let (flags, status) = call.socket.with(|inner| inner.st.take_events());
    reselect(&call.socket);
    if let Some(event) = reset { event.reset(); }
    call.reply(STATUS_SUCCESS, 0, &encode_events(flags, &status), false)
}

fn message_select(call: &Call) -> u64 {
    let Some((handle, window, message, mask)) = super::abi::message_select(&call.input) else { return u64::from(STATUS_BUFFER_TOO_SMALL) };
    // Events selected for no window post nothing; reported once per boot.
    static NO_WINDOW_SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if window == 0 && mask != 0 && !NO_WINDOW_SEEN.swap(true, core::sync::atomic::Ordering::Relaxed) {
        klog::write_raw(b"[AFD] message select names events but no window\n");
    }
    call.socket.with(|inner| {
        let st = &mut inner.st;
        st.event = None;
        if window != 0 { st.pending = 0; st.reported = 0; }
        st.mask = mask;
        st.window = u64::from(window);
        st.message = message;
        st.wparam = u64::from(handle);
        st.nonblocking = true;
    });
    reselect(&call.socket);
    call.reply(STATUS_SUCCESS, 0, &[], false)
}

fn int_input(call: &Call) -> Option<u32> {
    call.input.get(..4).map(|raw| u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn fionbio(call: &Call) -> u64 {
    let Some(on) = int_input(call) else { return u64::from(STATUS_BUFFER_TOO_SMALL) };
    let refused = call.socket.with(|inner| {
        if on != 0 { inner.st.nonblocking = true; return false; }
        if inner.st.mask != 0 { return true; }
        inner.st.nonblocking = false;
        false
    });
    if refused { return u64::from(STATUS_INVALID_PARAMETER); }
    call.reply(STATUS_SUCCESS, 0, &[], false)
}

/// Report a status the caller already decided through the request's
/// completion path (status block, APC or port, event), an error included:
/// an overlapped caller collects it from the completion. # C: O(1)
fn complete_async(call: &Call) -> u64 {
    if call.input.len() != 4 { return u64::from(STATUS_BUFFER_TOO_SMALL); }
    let status = int_input(call).unwrap_or(STATUS_SUCCESS);
    call.reply(status, 0, &[], reports_error_as_completion(call.code))
}

fn get_info(call: &Call) -> u64 {
    if call.out_len < 12 { return u64::from(STATUS_BUFFER_TOO_SMALL); }
    let (family, ty, proto) = call.socket.with(|inner| (inner.st.family, inner.st.ty, inner.st.proto));
    let mut out = Vec::with_capacity(12);
    for value in [u32::from(family), u32::from(ty), u32::from(proto)] { out.extend_from_slice(&value.to_le_bytes()); }
    call.reply(STATUS_SUCCESS, out.len() as u64, &out, false)
}

/// `SIO_ADDRESS_LIST_CHANGE`: completes when the host's interface
/// addresses change; a nonblocking socket refuses to wait unless forced. # Sleeps: may
fn address_list_change(call: &Call) -> u64 {
    let Some(force) = int_input(call) else { return u64::from(STATUS_BUFFER_TOO_SMALL) };
    if call.socket.with(|inner| inner.st.nonblocking) && force == 0 { return u64::from(STATUS_DEVICE_NOT_READY); }
    call.hold(sched::nt_object::socket::Queue::IfChange, 0, 0, |reporter| alloc::boxed::Box::new(IfChange { reporter: Some(reporter) }))
}

/// A held interface-change request: retired only by cancellation or close;
/// no host interface-change notification reaches the socket server yet.
struct IfChange { reporter: Option<super::issue::Reporter> }

impl sched::nt_object::socket::SockAsync for IfChange {
    fn attempt(&mut self, _: &Arc<NtSocket>) -> sched::nt_object::socket::Attempt { sched::nt_object::socket::Attempt::Pending }
    fn finish(mut self: alloc::boxed::Box<Self>, status: u32, info: u64) {
        if let Some(reporter) = self.reporter.take() { reporter.done(status, info, &[]); }
    }
}

/// `SO_ERROR` as the socket reports it: the host's pending error, else the
/// first remembered event error, as a Winsock error. # C: O(1)
pub(super) fn so_error(call: &Call) -> u32 {
    let so_error = call.socket.native().map_or(0, |file| native::take_error(&file));
    let error = call.socket.with(|inner| {
        let error = inner.st.absorb_error(so_error, None);
        if error != 0 { error } else { inner.st.first_error() }
    });
    wsa_error(error)
}

/// Seconds the socket has been connected, all-ones when it is not. # C: O(1)
pub(super) fn connect_seconds(socket: &NtSocket) -> u32 {
    socket.with(|inner| if inner.st.conn == Conn::Connected {
        ((timekeeper::monotonic_ns().saturating_sub(inner.st.connect_time_ns)) / 1_000_000_000) as u32
    } else { u32::MAX })
}

/// Status of host error `errno`. # C: O(1)
pub(super) fn status_of(errno: i32) -> u32 { ntstatus(errno) }

/// `NtCancelIoFile` (`ex` false: the calling thread's requests) or
/// `NtCancelIoFileEx` (the process's, one status block or all) on a socket
/// handle: held operations and the polls issued through it end
/// `STATUS_CANCELLED`; true when any matched. # C: O(ops + N_polls)
pub(crate) fn cancel(cur: &sched::Task, socket: &Arc<NtSocket>, ex: bool, io: Option<u64>) -> bool {
    use sched::nt_object::{IoCancel, STATUS_CANCELLED};
    let pid = cur.thread_group.leader_pid().tid;
    let scope = if ex { IoCancel::Process { pid, io_status: io } } else { IoCancel::Thread { pid, tid: cur.tid } };
    let held = socket.cancel(scope, STATUS_CANCELLED);
    sched::nt_object::socket::poll::cancel(socket, scope, STATUS_CANCELLED) | held
}
