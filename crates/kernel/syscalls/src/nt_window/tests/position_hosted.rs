use std::sync::{Arc,Weak,Mutex,MutexGuard};
use ipc::win32_window::WindowManager;
pub(crate) struct Lock<T>(pub(crate) Mutex<T>);
impl<T> Lock<T>{pub fn lock(&self)->MutexGuard<'_,T>{self.0.lock().unwrap()}}
pub(crate) struct Wait;
impl Wait {pub fn wake_all(&self){}}
pub(crate) struct Entry {
    pub group:Weak<crate::thread_group::ThreadGroup>,pub state:WindowManager,
    pub positions:Vec<position::InFlight>,pub sent:send::Queue,
    pub foreground:bool,pub wait:Arc<Wait>,
}
pub(crate) type GuiEntry=Entry;
pub(crate) use crate::environment::winproc;
pub(crate) mod def_window_proc {pub fn window_pos_changed_for_current(hwnd:u64,flags:u32){crate::environment::default_window_pos_changed(hwnd,flags)}}
pub(crate) static GUI:Lock<Vec<Entry>>=Lock(Mutex::new(Vec::new()));
#[path="../position.rs"] pub(crate) mod position;
pub(crate) use position::{position_context_for_current,position_apply_for_current};
pub(crate) mod bridge {
    pub fn publish_geometry_current(_:u64)->Result<(),()>{crate::environment::publish()}
    pub fn publish_visibility_current(_:u64)->Result<(),()>{crate::environment::publish()}
    pub fn publish_position_current(_:u64,_:Option<u64>,_:bool)->Result<(),()>{crate::environment::publish()}
}
pub(crate) fn window_rect_for_current(hwnd:u32)->Option<(ipc::win32_window::WindowRect,bool)>{
    let entries=GUI.lock();let state=&entries[0].state;let id=ipc::win32_window::WindowId::from_raw(hwnd)?;Some((state.rect(id)?,state.get(id)?.is_visible()))
}
#[path="../internal_message.rs"] pub(crate) mod internal_message;
#[path="../activation.rs"] mod activation_owner;
/// The activation owner's foreground rule, settled after a commit.
pub(crate) mod activation {
    pub fn sync_current(){
        let mut entries=super::GUI.lock();let holds=entries[0].state.active_window().is_some();
        super::activation_owner::foreground(entries.iter_mut().map(|entry|&mut entry.foreground),0,holds);
    }
}
/// The send owner's real queue; the cross-thread send itself is recorded, and
/// `pump_current` runs the calling thread's queued display work through the
/// internal-message selection to its position owner.
#[path="../send/work.rs"] mod send_work;
pub(crate) mod send {
    use std::cell::RefCell;
    pub(crate) use super::send_work::{Queue,RECORD_BYTES};
    // Each cross-thread send made: `(hwnd, message, record, waited)`.
    thread_local!{pub static SENT:RefCell<Vec<(u64,u32,[u8;RECORD_BYTES],bool)>>=const{RefCell::new(Vec::new())};}
    pub fn send_record_current(hwnd:u64,message:u32,_:u64,record:[u8;RECORD_BYTES])->Result<u64,()>{SENT.with(|s|s.borrow_mut().push((hwnd,message,record,true)));Ok(1)}
    pub fn notify_record_current(hwnd:u64,message:u32,_:u64,record:[u8;RECORD_BYTES])->bool{SENT.with(|s|s.borrow_mut().push((hwnd,message,record,false)));true}
    pub fn pump_current()->Option<u64>{
        use super::internal_message::{classify,windowpos_args,Internal};
        let tid=crate::live::current()?.tid as u64;
        let work={let mut entries=super::GUI.lock();entries[0].sent.start(tid,None)?};
        let m=work.message;assert_eq!(classify(m.message,m.wparam,m.lparam),Internal::DisplayConfigure);
        let result=super::position::apply_display_for_current(windowpos_args(m.record.as_ref()?));
        let _=super::GUI.lock()[0].sent.finish(tid,work.token,Some(result));Some(result)
    }
}
#[path="position_boundary/cases.rs"] mod cases;
