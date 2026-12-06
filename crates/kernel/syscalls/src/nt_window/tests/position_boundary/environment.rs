use std::sync::{Arc,Mutex};
use std::cell::RefCell;
use std::rc::Rc;
pub mod thread_group {pub struct ThreadGroup;}
#[derive(Clone)]pub struct Task{pub tid:usize,pub thread_group:Arc<thread_group::ThreadGroup>}
impl Task {pub fn is_nt_personality(&self)->bool{true}}
pub mod live {
    #[derive(Default)]pub struct WaitList;
    impl WaitList{pub(crate) fn wake_all(&self){}}
    pub(crate) fn current()->Option<super::Task>{super::ENV.with(|e|e.borrow().task.clone())}
}
/// One window-procedure call: the message and the kernel record as handed.
#[derive(Clone,Debug)]pub struct Call{pub hwnd:u64,pub message:u32,pub wparam:u64,pub bytes:Vec<u8>}
/// The application's procedure: call index, the call, the record it may rewrite; answers the LRESULT.
pub type Proc=Rc<dyn Fn(usize,&Call,&mut [u8])->u64>;
#[derive(Default)]pub struct Env {
    pub task:Option<Task>,pub calls:Vec<Call>,pub procedure:Option<Proc>,pub fail_publish:bool,
    pub fail_preserve:bool,pub publications:usize,pub defaults:Vec<(u64,u32)>,
    pub dimensions:Vec<(u32,i32,i32)>,
    pub preservation:Vec<(u32,ipc::win32_window::WindowRect,ipc::win32_window::WindowRect,Option<[ipc::win32_window::WindowRect;2]>)>,
}
thread_local!{pub static ENV:RefCell<Env>=RefCell::new(Env::default());}
pub static SERIAL:Mutex<()>=Mutex::new(());
pub fn publish()->Result<(),()>{ENV.with(|e|{let mut e=e.borrow_mut();e.publications+=1;if e.fail_publish{Err(())}else{Ok(())}})}
/// The synchronous window-procedure call: no GUI lock is held across it, and
/// the procedure runs to completion before the transaction continues.
pub mod winproc {
    pub const KERNEL_LPARAM:u64=0xffff_c000_0000_0000;
    pub enum LParam<'a>{Value(u64),Kernel(&'a mut [u8])}
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]pub struct CallKind;
    impl CallKind{pub const SENT:Self=Self;}
    pub fn call_window_proc(hwnd:u64,message:u32,wparam:u64,lparam:LParam<'_>,_:CallKind)->u64{
        assert!(crate::nt_window::GUI.0.try_lock().is_ok(),"procedure entered under the GUI lock");
        let mut empty=[0u8;0];
        let record:&mut [u8]=match lparam{LParam::Kernel(record)=>record,LParam::Value(_)=>&mut empty};
        let call=super::Call{hwnd,message,wparam,bytes:record.to_vec()};
        let (index,procedure)=super::ENV.with(|e|{let mut e=e.borrow_mut();e.calls.push(call.clone());(e.calls.len()-1,e.procedure.clone())});
        procedure.map_or(0,|procedure|procedure(index,&call,record))
    }
}
/// The default WM_WINDOWPOSCHANGED of a window with no procedure.
pub fn default_window_pos_changed(hwnd:u64,flags:u32){
    assert!(crate::nt_window::GUI.0.try_lock().is_ok());
    ENV.with(|e|e.borrow_mut().defaults.push((hwnd,flags)));
}
#[path="gdi.rs"]pub mod nt_gdi;
