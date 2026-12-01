//! Scheduler and client execution seams; the registry and the walk are production.
use std::sync::{Mutex, MutexGuard};
use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, Ordering};
pub struct GuiLockClass;
pub struct Spinlock<T, L>(Mutex<T>, PhantomData<L>);
impl<T, L> Spinlock<T, L> {
    pub const fn new(value: T) -> Self { Self(Mutex::new(value), PhantomData) }
    pub fn lock(&self) -> MutexGuard<'_, T> { self.0.lock().unwrap_or_else(|e| e.into_inner()) }
}
static SERIAL: Mutex<()> = Mutex::new(());
pub static FAIL_CALLBACK: AtomicBool = AtomicBool::new(false);
pub static POSTED: Mutex<Vec<(ipc::win32_hook::Hook,crate::families::HookNotification)>> = Mutex::new(Vec::new());
/// Records of every client callback, in call order.
pub static CALLS: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
thread_local! {
    /// What the hook procedure does while its callback runs: given the hook
    /// handle being called.
    pub static BODY: std::cell::RefCell<Option<Box<dyn FnMut(u32)>>> = std::cell::RefCell::new(None);
}
pub struct Guard(MutexGuard<'static, ()>);
impl Drop for Guard { fn drop(&mut self) { BODY.with(|b| *b.borrow_mut() = None); for tid in 1..10 { crate::families::hook_api::hook_forget_thread(tid); } } }
pub fn reset() -> Guard {
    let guard = Guard(SERIAL.lock().unwrap_or_else(|e| e.into_inner()));
    for tid in 1..10 { crate::families::hook_api::hook_forget_thread(tid); }
    FAIL_CALLBACK.store(false, Ordering::Relaxed);
    BODY.with(|b| *b.borrow_mut() = None);
    CALLS.lock().unwrap().clear(); POSTED.lock().unwrap().clear(); guard
}
/// Run `body` inside every following client callback.
pub fn during_callbacks(body: impl FnMut(u32) + 'static) { BODY.with(|b| *b.borrow_mut() = Some(Box::new(body))); }
pub struct Task { pub tid: u32, pub thread_group: Group }
pub struct Group;
pub struct Pid { pub tid: u32 }
impl Group { pub fn leader_pid(&self) -> Pid { Pid { tid: 1 } } }
impl Task { pub fn is_nt_personality(&self) -> bool { true } }
static TASK: Task = Task { tid: 1, thread_group: Group };
pub mod sched {
    pub mod live { pub fn current() -> Option<&'static super::super::Task> { Some(&super::super::TASK) } }
    pub mod registry { pub fn lookup(_: u32) -> Option<&'static super::super::Task> { Some(&super::super::TASK) } }
}
pub mod timekeeper { pub fn monotonic_ns() -> u64 { 123_000_000 } }
pub mod nt_user_callback { 
    /// The client callback-table ids the code under test issues.
    pub(crate) const NT_USER_CALL_WIN_EVENT_HOOK:u32=3;
    pub mod sync {
    use std::sync::atomic::Ordering;
    pub enum Entry { Dispatcher { id: u32 } }
    pub struct Reply;
    /// The client callback: record it, run the procedure body, answer.
    pub fn call(entry: Entry, bytes: &[u8]) -> Result<Reply, u64> {
        let Entry::Dispatcher { id } = entry;
        assert_eq!(id, 3, "WinEvent hooks enter the client's WinEvent callback");
        super::super::CALLS.lock().unwrap().push(bytes.to_vec());
        if super::super::FAIL_CALLBACK.load(Ordering::Relaxed) { return Err(0xc000000d); }
        let handle = u64::from_le_bytes(bytes[24..32].try_into().unwrap()) as u32;
        let body = super::super::BODY.with(|b| b.borrow_mut().take());
        if let Some(mut body) = body {
            body(handle);
            super::super::BODY.with(|b| { let mut b = b.borrow_mut(); if b.is_none() { *b = Some(body); } });
        }
        Ok(Reply)
    }
} }
pub mod send {
    pub fn post_event(hook:ipc::win32_hook::Hook,event:crate::families::HookNotification)->bool { super::POSTED.lock().unwrap().push((hook,event)); true }
}
