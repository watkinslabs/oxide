//! Live procedure call: snapshot the window, run `WH_CALLWNDPROC`, enter the
//! client's window-procedure callback, copy the reply back, run
//! `WH_CALLWNDPROCRET`. No GUI lock is held across a callback.
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use ipc::win32_hook::HookThread;
use ipc::win32_window::WinProcSlot;
use crate::nt_user_callback::{sync, NT_USER_CALL_WIN_PROC, NT_USER_CALL_WINDOWS_HOOK};
use super::hook::{self, HookCall};
use super::cbt::{self, CbtParam};
use ipc::win32_hook::{WH_CBT, WH_MSGFILTER, WH_SYSMSGFILTER};
use super::memory::{LParam, Memory, View};
use super::pack::{self, Extra, Packed};
use super::params::{self, Params, Proc};
use super::size::message_size;
use super::uapi::*;
use super::CallKind;

/// The client's own memory, through the usercopy primitives.
pub(crate) struct User;

impl Memory for User {
    fn read(&mut self, address: u64, out: &mut [u8]) -> bool { uaccess::copy_from_user(out, address).is_ok() }
    fn write(&mut self, address: u64, bytes: &[u8]) -> bool { uaccess::copy_to_user(address, bytes).is_ok() }
}

/// One admitted nesting level; released on every return path.
struct Depth<'a>(&'a AtomicU32);

impl<'a> Depth<'a> {
    fn enter(counter: &'a AtomicU32, admit: fn(u32) -> bool) -> Option<Self> {
        let depth = counter.load(Ordering::Relaxed);
        if !admit(depth) { return None; }
        counter.store(depth + 1, Ordering::Relaxed);
        Some(Self(counter))
    }
}

impl Drop for Depth<'_> {
    fn drop(&mut self) { self.0.fetch_sub(1, Ordering::Relaxed); }
}

const PAGE_READWRITE: u32 = 0x04;
const COPY_CHUNK: usize = 4096;

/// A client allocation holding one large `WM_COPYDATA` payload.
struct ExtraCopy { mm: Arc<vmm::AddressSpace>, allocation: elf_load::nt_memory::NtAllocation }

impl Drop for ExtraCopy {
    fn drop(&mut self) { let _ = elf_load::nt_memory::free(&self.mm, self.allocation); }
}

/// A fresh read-write client allocation of `len` bytes. # C: O(1); # Sleeps: mm
fn client_allocation(len: usize) -> Option<ExtraCopy> {
    let task = sched::live::current()?;
    // SAFETY: the running task is the sole mm mutator during its syscall;
    // the clone pins the address space for the allocation's lifetime.
    let mm = (unsafe { task.mm_ref() })?.clone();
    let (base, size) = elf_load::nt_memory::normalize_allocation_range(None, len as u64, true).ok()?;
    let protection = elf_load::nt_memory::windows_protection(PAGE_READWRITE).ok()?;
    let allocation = elf_load::nt_memory::allocate(&mm, base, size, protection, true).ok()?;
    Some(ExtraCopy { mm, allocation })
}

/// Copy one large payload to a fresh client allocation. # C: O(len); # Sleeps: usercopy
fn copy_extra(mem: &mut impl Memory, extra: Extra) -> Option<ExtraCopy> {
    let copy = client_allocation(extra.len)?;
    // Bounce buffer on the heap: this frame sits below nested callback levels.
    let mut chunk = Vec::new();
    chunk.try_reserve_exact(COPY_CHUNK).ok()?;
    chunk.resize(COPY_CHUNK, 0);
    let mut done = 0;
    while done < extra.len {
        let len = COPY_CHUNK.min(extra.len - done);
        let (from, to) = (extra.source.checked_add(done as u64)?, copy.allocation.base.as_u64().checked_add(done as u64)?);
        if !mem.read(from, &mut chunk[..len]) || uaccess::copy_to_user(to, &chunk[..len]).is_err() { return None; }
        done += len;
    }
    Some(copy)
}

/// Pack, placing a large `WM_COPYDATA` payload in a client allocation that
/// lives until the returned copy drops. # C: O(size)
fn pack_message(mem: &mut impl Memory, size: usize, message: u32, wparam: u64, lparam: u64, ansi: bool) -> Option<(Packed, Option<ExtraCopy>)> {
    let mut packed = pack::pack(mem, size, message, wparam, lparam, ansi)?;
    let Some(extra) = packed.extra else { return Some((packed, None)); };
    let copy = copy_extra(mem, extra);
    pack::place_extra(&mut packed, copy.as_ref().map(|copy| copy.allocation.base.as_u64()));
    Some((packed, copy))
}

fn caller(task: &sched::Task) -> HookThread {
    HookThread { thread: task.tid as u64, process: task.thread_group.leader_pid().tid as u64 }
}

/// Run one hook through the client's hook callback and answer its result
/// with at most `reply_size` bytes of the reply that follow it.
/// # C: O(payload + reply) plus the callback; # Sleeps: yes
fn hook_callback(call: &HookCall<'_>, record: &[u8], message: &[u8], reply_size: usize) -> (u64, Vec<u8>) {
    let Some(task) = sched::live::current().filter(|task| task.is_nt_personality()) else { return (0, Vec::new()); };
    let Some(_depth) = Depth::enter(task.nt_thread_info.hook_depth(), hook::admit_hook) else { return (0, Vec::new()); };
    let Some(payload) = hook::payload(call, record, message) else { return (0, Vec::new()); };
    // The running hook is what CallNextHookEx from inside it continues past.
    let tid = task.tid as u64;
    let Some(handle) = u32::try_from(call.handle).ok().filter(|handle| crate::nt_window::hook_enter(tid, *handle)) else { return (0, Vec::new()); };
    let reply = sync::call(sync::Entry::Dispatcher { id: NT_USER_CALL_WINDOWS_HOOK }, &payload);
    let _ = handle;
    crate::nt_window::hook_leave(tid);
    let Ok(reply) = reply else { return (0, Vec::new()); };
    let Some(mut bytes) = sync::read_reply(&reply, LRESULT_BYTES.saturating_add(reply_size)) else { return (0, Vec::new()); };
    let (result, rest) = { let (result, rest) = params::split_reply(reply.status, &bytes); (result, rest.len()) };
    let start = bytes.len() - rest;
    bytes.drain(..start);
    (result, bytes)
}

/// Run one hook through the client's hook callback and answer its result.
/// `record` and `message` travel after the module name (`hook::payload`).
/// # C: O(payload) plus the callback; # Sleeps: yes
/// # Ctx: NT syscall work fn, no GUI lock held
pub(crate) fn call_hook(call: &HookCall<'_>, record: &[u8], message: &[u8]) -> u64 { hook_callback(call, record, message, 0).0 }

/// Offer one operation to the calling thread's `WH_CBT` chain: the first hook
/// runs (`CallNextHookEx` continues the walk) and answers whether it vetoed.
/// A `Record` lParam is copied back when the reply returns it whole.
/// # C: O(N_hooks + payload) plus the callback; # Sleeps: yes
/// # Ctx: NT syscall work fn, no GUI lock held
pub(crate) fn call_cbt(code: i32, wparam: u64, param: CbtParam<'_>) -> bool {
    let Some(task) = sched::live::current().filter(|task| task.is_nt_personality()) else { return false; };
    let Some((first, lease)) = crate::nt_window::hook_start_chain(WH_CBT, caller(&task)) else { return false; };
    let mut call = HookCall { proc: first.proc_address, handle: first.handle as u64, id: WH_CBT, code, wparam, lparam: 0,
        prev_unicode: true, next_unicode: first.unicode, module: &first.module };
    let result = match param {
        CbtParam::Value(lparam) => { call.lparam = lparam; call_hook(&call, &[], &[]) }
        CbtParam::Record(record) => record_callback(&call, record),
        CbtParam::Create(create_struct) => {
            let (mut mem, lparam) = View::new(User, LParam::Kernel(create_struct));
            let packed = message_size(&mut mem, WM_CREATE, 0, lparam, true, false, |_| 0)
                .and_then(|sizes| pack::pack(&mut mem, sizes.packed, WM_CREATE, 0, lparam, false));
            packed.map_or(0, |packed| call_hook(&call, &[], &packed.bytes))
        }
    };
    crate::nt_window::hook_finish_chain(lease);
    cbt::vetoed(result)
}

/// Run one hook whose lParam is `record`, copying the record back when the
/// reply returns it whole. # C: O(payload) plus the callback; # Sleeps: yes
fn record_callback(call: &HookCall<'_>, record: &mut [u8]) -> u64 {
    // One byte past the record shows a longer reply as one.
    let (result, reply) = hook_callback(call, record, &[], record.len() + 1);
    if cbt::record_returned(LRESULT_BYTES + reply.len(), record.len()) { record.copy_from_slice(&reply); }
    result
}

/// `NtUserCallMsgFilter`: the `WH_SYSMSGFILTER` chain, then the
/// `WH_MSGFILTER` chain, each offered the `MSG` record with `code`; a nonzero
/// answer consumes the message. The record is copied back from each reply.
/// # C: O(N_hooks + payload) plus the callbacks; # Sleeps: yes
/// # Ctx: NT syscall work fn, no GUI lock held
pub(crate) fn call_msg_filter(code: i32, record: &mut [u8]) -> bool {
    let Some(task) = sched::live::current().filter(|task| task.is_nt_personality()) else { return false; };
    [WH_SYSMSGFILTER, WH_MSGFILTER].into_iter().any(|id| {
        let Some((first, lease)) = crate::nt_window::hook_start_chain(id, caller(&task)) else { return false; };
        let call = HookCall { proc: first.proc_address, handle: first.handle as u64, id, code, wparam: 0, lparam: 0,
            prev_unicode: true, next_unicode: first.unicode, module: &first.module };
        let result = record_callback(&call, record);
        crate::nt_window::hook_finish_chain(lease);
        result != 0
    })
}

/// One procedure hook (`WH_CALLWNDPROC`/`RET`): the first hook of the
/// chain, with the record and, when the message packs, its packed copy.
/// # C: O(N_hooks + payload) plus the callback; # Sleeps: yes
fn call_message_hooks(id: i32, same_thread: bool, record: &[u8], mem: &mut impl Memory,
    message: (u32, u64, u64), packed_size: usize, ansi: bool) {
    let (msg, wparam, lparam) = message;
    call_packed_hooks(id, same_thread, record, |_| pack_message(mem, packed_size, msg, wparam, lparam, ansi));
}

/// One procedure hook with the packed message `pack` builds once the chain
/// has a first hook. # C: O(N_hooks + payload) plus the callback; # Sleeps: yes
fn call_packed_hooks(id: i32, same_thread: bool, record: &[u8], pack: impl FnOnce(()) -> Option<(Packed, Option<ExtraCopy>)>) {
    let Some(task) = sched::live::current() else { return; };
    let Some((first, lease)) = crate::nt_window::hook_start_chain(id, caller(&task)) else { return; };
    if let Some((packed, _copy)) = pack(()) {
        let call = HookCall { proc: first.proc_address, handle: first.handle as u64, id, code: HC_ACTION,
            wparam: same_thread as u64, lparam: 0, prev_unicode: true, next_unicode: first.unicode, module: &first.module };
        let _ = call_hook(&call, record, &packed.bytes);
    }
    crate::nt_window::hook_finish_chain(lease);
}

/// How the client resolves `func`: a raw address, a 16-bit thunk, or a table
/// entry with its two flavours. # C: O(processes)
const WM_TIMER: u32 = 0x0113;

fn proc_kind(func: u64) -> Option<Proc> {
    let current = sched::live::current().filter(|task| task.is_nt_personality())?;
    let entries = super::super::GUI.lock();
    let entry = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&current.thread_group)))?;
    let state = entry.windows.lock();
    let found = match state.winproc_slot(func) {
        WinProcSlot::NotAHandle => Proc::Address,
        WinProcSlot::Proc16 => Proc::Proc16,
        WinProcSlot::Index(_) => Proc::Entry { ansi: state.dialog_proc(func, true), unicode: state.dialog_proc(func, false) },
    };
    Some(found)
}

/// DispatchMessage of one retrieved message: the procedure entered with the
/// message as posted, without procedure hooks or packing. `None` when the
/// window is not the calling thread's. # C: O(processes + windows) plus the procedure; # Sleeps: yes
pub(crate) fn dispatch_message(hwnd: u64, msg: u32, wparam: u64, lparam: u64) -> Option<u64> {
    let params = window_params(hwnd, msg, wparam, lparam, false, CharMapping::DispatchMessage)?;
    let payload = params::payload(&params, &[])?;
    Some(dispatch(&payload, 0).0)
}

/// A WM_TIMER whose lParam names a timer procedure: that procedure is called
/// with the tick count in place of the lParam. # C: O(processes) plus the procedure; # Sleeps: yes
pub(crate) fn call_timer_proc(hwnd: u64, func: u64, wparam: u64, tick: u64) -> u64 {
    let Some(proc) = proc_kind(func) else { return 0; };
    let mut params = Params { func, hwnd, msg: WM_TIMER, wparam, lparam: tick, mapping: CharMapping::DispatchMessage as u32, ..Params::default() };
    params::resolve_procs(&mut params, proc, true);
    params.dpi_context = window_dpi_context(hwnd);
    params::payload(&params, &[]).map_or(0, |payload| dispatch(&payload, 0).0)
}

/// The call header for a window of the calling thread, or `None` when the
/// window is unknown or another thread's. # C: O(processes + windows)
fn window_params(hwnd: u64, msg: u32, wparam: u64, lparam: u64, ansi: bool, mapping: CharMapping) -> Option<Params> {
    let current = sched::live::current().filter(|task| task.is_nt_personality())?;
    let window = super::super::valid_window(hwnd)?;
    let record = {
        let entries = super::super::GUI.lock();
        let entry = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&current.thread_group)))?;
        let value = entry.windows.lock().get(window)?;
        value
    };
    let proc = proc_kind(record.wndproc)?;
    if record.owner_tid != current.tid as u64 { return None; }
    let mut params = Params { func: record.wndproc, hwnd: window.raw() as u64, msg, wparam, lparam, ansi,
        ansi_dst: !record.unicode, mapping: mapping as u32, ..Params::default() };
    // A dialog keeps its window's own encoding; any other window takes the
    // flavour matching the caller's.
    params::resolve_procs(&mut params, proc, record.dlg_info == 0);
    params.dpi_context = record.dpi_context;
    Some(params)
}

/// The awareness context of a window of the calling process, zero for none.
/// # C: O(processes + windows)
fn window_dpi_context(hwnd: u64) -> u32 {
    let Some(current) = sched::live::current().filter(|task| task.is_nt_personality()) else { return 0; };
    let Some(window) = super::super::valid_window(hwnd) else { return 0; };
    let entries = super::super::GUI.lock();
    entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&current.thread_group)))
        .and_then(|entry| entry.windows.lock().window_dpi_context(window)).unwrap_or(0)
}

/// `NtUserGetDispatchParams` and a same-thread `NtUserSendMessage`: the header
/// the client dispatches itself, for a window of the calling thread.
/// # C: O(processes + windows)
pub(crate) fn window_call_header(hwnd: u64, msg: u32, wparam: u64, lparam: u64, ansi: bool, mapping: CharMapping) -> Option<[u8; WIN_PROC_BYTES]> {
    window_params(hwnd, msg, wparam, lparam, ansi, mapping).map(|params| params::encode(&params))
}

/// `NtUserCallWindowProc`: the header for a procedure word the caller holds,
/// resolved through the process procedure table. # C: O(processes + windows)
pub(crate) fn call_window_proc_header(func: u64, hwnd: u64, msg: u32, wparam: u64, lparam: u64, ansi: bool) -> Option<[u8; WIN_PROC_BYTES]> {
    let proc = proc_kind(func)?;
    let full = super::super::valid_window(hwnd).map_or(hwnd, |window| window.raw() as u64);
    params::call_window_proc_header(func, full, msg, wparam, lparam, ansi, proc, window_dpi_context(full)).map(|params| params::encode(&params))
}

/// Enter the procedure callback and answer the result with the client's
/// copy of the packed record, at most `reply_size` bytes of it.
/// # C: O(payload + reply) plus the callback; # Sleeps: yes
fn dispatch(payload: &[u8], reply_size: usize) -> (u64, Vec<u8>) {
    let Some(task) = sched::live::current() else { return (0, Vec::new()); };
    let Some(_depth) = Depth::enter(task.nt_thread_info.winproc_depth(), params::admit_winproc) else { return (0, Vec::new()); };
    let Ok(reply) = sync::call(sync::Entry::Dispatcher { id: NT_USER_CALL_WIN_PROC }, payload) else { return (0, Vec::new()); };
    let Some(mut bytes) = sync::read_reply(&reply, LRESULT_BYTES.saturating_add(reply_size)) else { return (0, Vec::new()); };
    let (result, rest) = { let (result, rest) = params::split_reply(reply.status, &bytes); (result, rest.len()) };
    let start = bytes.len() - rest;
    bytes.drain(..start);
    (result, bytes)
}

/// Call `hwnd`'s procedure with one message, as the window manager does for
/// a sent or dispatched message. Answers the procedure's result, or 0 when
/// the window is not the calling thread's or the call cannot be made.
/// # C: O(message record) plus the procedure; # Sleeps: yes
/// # Ctx: NT syscall work fn, IRQs on, no GUI lock held
pub(crate) fn call_window_proc(hwnd: u64, msg: u32, wparam: u64, lparam: LParam<'_>, how: CallKind) -> u64 {
    // Window-manager internal messages have no procedure: each is handed to
    // the owner of the work it names, on this, the window's own thread.
    // A kernel-run procedure with under a page of stack left is refused: the
    // send answers 0 (`31fd§8`).
    if msg & INTERNAL_MESSAGE != 0 {
        if !crate::nt_kstack::admits_server_proc(sched::kstack::remaining_here()) { return 0; }
        return super::super::internal_message::handle(hwnd, msg, wparam, lparam);
    }
    if window_params(hwnd, msg, wparam, 0, false, how.mapping).is_none() { return 0; }
    with_source_unavailable(|| call_with_source_unavailable(hwnd, msg, wparam, lparam, how)).unwrap_or(0)
}

/// Run `call` with the thread's current input message source unavailable,
/// restoring it afterwards. `None` when the source cannot be reached.
/// # Sleeps: usercopy plus `call`
fn with_source_unavailable<R>(call: impl FnOnce() -> R) -> Option<R> {
    let task = sched::live::current().filter(|task| task.is_nt_personality())?;
    let source = task.nt_teb().checked_add(TEB_CLIENT_INFO).filter(|_| task.nt_teb() != 0)?;
    let mut previous = [0u8; MSG_SOURCE_BYTES];
    uaccess::copy_from_user(&mut previous, source).ok()?;
    let _ = uaccess::copy_to_user(source, &[0u8; MSG_SOURCE_BYTES]);
    let result = call();
    let _ = uaccess::copy_to_user(source, &previous);
    Some(result)
}

/// Call `hwnd`'s procedure with a send another process packed
/// (`cross::marshal`): the record `packed` goes to the callback as it is, in
/// the sender's encoding (`ansi`), with `extra` placed in this process, and the answer is the result with the callback's copy
/// of the record, at most the reply size. `(0, empty)` when the window is
/// not the calling thread's or the call cannot be made.
/// # C: O(record) plus the procedure; # Sleeps: yes
/// # Ctx: NT syscall work fn on the window's thread, no GUI lock held
pub(crate) fn call_packed(hwnd: u64, msg: u32, wparam: u64, packed: &[u8], reply_size: usize, extra: Option<&[u8]>, ansi: bool) -> (u64, Vec<u8>) {
    let Some(mut params) = window_params(hwnd, msg, wparam, 0, ansi, CharMapping::RecvMessage) else { return (0, Vec::new()); };
    params.ansi = ansi;
    with_source_unavailable(|| {
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(packed.len()).is_err() { return (0, Vec::new()); }
        bytes.extend_from_slice(packed);
        let mut record = Packed { bytes, extra: None };
        // A large payload lands in this process's memory for the call.
        let copy = extra.and_then(|data| {
            let copy = client_allocation(data.len())?;
            uaccess::copy_to_user(copy.allocation.base.as_u64(), data).ok()?;
            Some(copy)
        });
        if extra.is_some() { pack::place_extra(&mut record, copy.as_ref().map(|copy| copy.allocation.base.as_u64())); }
        let full = params.hwnd;
        call_packed_hooks(WH_CALLWNDPROC, false, &hook::cwp(full, msg, wparam, 0), |_| Some((record.clone(), None)));
        let Some(payload) = params::payload(&params, &record.bytes) else { return (0, Vec::new()); };
        let (result, reply) = dispatch(&payload, reply_size);
        drop(copy);
        call_packed_hooks(WH_CALLWNDPROCRET, false, &hook::cwpret(result, full, msg, wparam, 0), |_| Some((record, None)));
        (result, reply)
    }).unwrap_or((0, Vec::new()))
}

fn call_with_source_unavailable(hwnd: u64, msg: u32, wparam: u64, lparam: LParam<'_>, how: CallKind) -> u64 {
    let ansi = params::pack_ansi(&how);
    let other_process = how.message == MessageType::OtherProcess;
    let (mut mem, lparam) = View::new(User, lparam);
    let measure = |len_msg: u32| {
        let kind = CallKind { message: if ansi { MessageType::Ascii } else { MessageType::Unicode },
            same_thread: true, mapping: CharMapping::SendMessageTimeout, ansi_dst: ansi };
        call_window_proc(hwnd, len_msg, wparam, LParam::Value(0), kind)
    };
    let Some(sizes) = message_size(&mut mem, msg, wparam, lparam, other_process, ansi, measure) else { return 0; };
    let full = super::super::valid_window(hwnd).map_or(hwnd, |window| window.raw() as u64);
    call_message_hooks(WH_CALLWNDPROC, how.same_thread, &hook::cwp(full, msg, wparam, lparam), &mut mem,
        (msg, wparam, lparam), sizes.packed, ansi);
    let Some(mut params) = window_params(full, msg, wparam, lparam, how.ansi_dst, how.mapping) else { return 0; };
    if other_process { params.ansi = false; }
    let Some((packed, copy)) = pack_message(&mut mem, sizes.packed, msg, wparam, lparam, ansi) else { return 0; };
    let Some(payload) = params::payload(&params, &packed.bytes) else { return 0; };
    let (result, mut reply) = dispatch(&payload, sizes.reply);
    drop(copy);
    let _ = super::result::copy_result(&mut mem, &mut reply, result, msg, wparam, lparam, ansi);
    call_message_hooks(WH_CALLWNDPROCRET, how.same_thread, &hook::cwpret(result, full, msg, wparam, lparam), &mut mem,
        (msg, wparam, lparam), sizes.packed, ansi);
    result
}
