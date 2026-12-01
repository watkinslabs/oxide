// Production send boundary harness body.
extern crate ipc as actual_ipc;
use std::sync::{Arc,Weak,Mutex,MutexGuard};
use std::cell::Cell;
pub mod thread_group {pub struct ThreadGroup;}
pub struct Task {pub tid:u64,pub thread_group:Arc<thread_group::ThreadGroup>}
impl Task {pub fn is_nt_personality(&self)->bool{true}}
thread_local!{static CURRENT:Cell<Option<&'static Task>>=const{Cell::new(None)};}
thread_local!{static INSTALL_FAIL:Cell<bool>=const{Cell::new(false)};static GUI_DEPTH:Cell<usize>=const{Cell::new(0)};}
thread_local!{static DEADLINE:Cell<Option<std::time::Instant>>=const{Cell::new(None)};}
type Body=Box<dyn FnMut(u32)->u64>;
// The procedure this thread runs, and the WinEvent callback body.
thread_local!{static PROC:std::cell::RefCell<Option<Body>>=const{std::cell::RefCell::new(None)};
    static EVENT_BODY:std::cell::RefCell<Option<Box<dyn FnMut()>>>=const{std::cell::RefCell::new(None)};}
fn procedure(body:impl FnMut(u32)->u64+'static){PROC.with(|p|*p.borrow_mut()=Some(Box::new(body)));}
fn on_event(body:impl FnMut()+'static){EVENT_BODY.with(|p|*p.borrow_mut()=Some(Box::new(body)));}
pub mod live {
    use super::*;
    pub struct WaitList;
    impl WaitList {pub fn wake_all(&self){GUI_DEPTH.with(|depth|assert_eq!(depth.get(),0));WAKES.fetch_add(1,std::sync::atomic::Ordering::SeqCst);}}
    pub fn current()->Option<&'static Task>{CURRENT.with(Cell::get)}
    pub unsafe fn wait_event_uninterruptible(_: &WaitList,ready:impl Fn()->bool){
        assert!(std::time::Instant::now()<DEADLINE.with(|d|d.get().unwrap()),"hosted GUI wait made no progress");
        let end=std::time::Instant::now()+std::time::Duration::from_secs(5);
        while !ready(){assert!(std::time::Instant::now()<end,"hosted sender failed to wake");std::thread::yield_now();}
    }
}
pub mod win32_window {
    pub use crate::actual_ipc::win32_window::queue_status;
    #[derive(Clone,Copy,PartialEq,Eq)]pub struct WindowId(u32);
    impl WindowId {pub fn from_raw(raw:u32)->Option<Self>{(raw!=0).then_some(Self(raw))}}
    #[derive(Clone,Copy)]pub struct Record {pub owner_tid:u64,pub wndproc:u64}
    pub struct Manager(pub Vec<(WindowId,Record)>,pub Vec<u64>);
    impl Manager {pub fn has_thread_queue(&self,tid:u64)->bool{self.1.contains(&tid)} pub fn get(&self,id:WindowId)->Option<Record>{self.0.iter().find(|r|r.0==id).map(|r|r.1)}}
    // In-send-message thread-state class (1884d8a50); mirrors ipc::win32_window::in_send.
    pub const ISMEX_NOSEND:u32=0x0000_0000;
    pub const ISMEX_SEND:u32=0x0000_0001;
    pub const ISMEX_REPLIED:u32=0x0000_0008;
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]
    pub struct ReceivedSend {pub inter_thread:bool,pub replied:bool}
    pub const fn receive_flags(received:Option<ReceivedSend>)->u32{
        let Some(received)=received else {return ISMEX_NOSEND;};
        if !received.inter_thread {return ISMEX_NOSEND;}
        ISMEX_SEND|if received.replied {ISMEX_REPLIED} else {0}
    }
}
#[path="../../../../../ipc/src/win32_hook.rs"]pub mod win32_hook;
#[path="../../families/hook_event.rs"]mod hook_event;
use hook_event::Notification as HookNotification;
mod nt_user_callback {
    /// The client callback-table ids the code under test issues.
    pub(crate) const NT_USER_CALL_WIN_EVENT_HOOK:u32=3;
    pub mod sync {
    pub enum Entry{Dispatcher{id:u32}}
    pub struct Reply;
    /// The client WinEvent callback: record it on the calling thread, run its body.
    pub fn call(entry:Entry,bytes:&[u8])->Result<Reply,u64>{
        let Entry::Dispatcher{id}=entry;assert_eq!(id,3);crate::GUI_DEPTH.with(|depth|assert_eq!(depth.get(),0));
        if crate::INSTALL_FAIL.with(|fail|fail.get()){return Err(0xc000000d);}
        let tid=crate::live::current().unwrap().tid;
        crate::EVENT_CALLS.lock().unwrap().push((tid,bytes.to_vec()));
        let body=crate::EVENT_BODY.with(|b|b.borrow_mut().take());if let Some(mut body)=body{body();}
        Ok(Reply)
    }
}}
fn hook_deliver_queued(hook:&win32_hook::Hook,event:HookNotification)->u64{hook_event::call(hook,event)}
static WAKES:std::sync::atomic::AtomicUsize=std::sync::atomic::AtomicUsize::new(0);
static EVENT_CALLS:Mutex<Vec<(u64,Vec<u8>)>>=Mutex::new(Vec::new());
static CALLS:Mutex<Vec<(u64,u64,u64,u64,u64)>>=Mutex::new(Vec::new());
static KINDS:Mutex<Vec<winproc::CallKind>>=Mutex::new(Vec::new());
mod winproc {
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]pub enum MessageType{Unicode}
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]pub enum CharMapping{SendMessage,RecvMessage}
    #[allow(dead_code)]pub enum LParam<'a>{Value(u64),Kernel(&'a mut [u8])}
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]pub struct CallKind{pub message:MessageType,pub same_thread:bool,pub mapping:CharMapping,pub ansi_dst:bool}
    /// The window procedure runs on the calling thread with no GUI lock held.
    pub fn call_window_proc(hwnd:u64,msg:u32,wparam:u64,lparam:LParam<'_>,how:CallKind)->u64{
        crate::GUI_DEPTH.with(|depth|assert_eq!(depth.get(),0));
        let LParam::Value(lparam)=lparam else{panic!("sends carry a value lParam")};
        let tid=crate::live::current().unwrap().tid;
        crate::CALLS.lock().unwrap().push((tid,hwnd,msg as u64,wparam,lparam));crate::KINDS.lock().unwrap().push(how);
        let body=crate::PROC.with(|p|p.borrow_mut().take());
        let Some(mut body)=body else{return 0;};
        let result=body(msg);
        crate::PROC.with(|p|{let mut p=p.borrow_mut();if p.is_none(){*p=Some(body);}});result
    }
}
struct Lock<T>(Mutex<T>);
struct Guard<'a,T>(MutexGuard<'a,T>);
impl<T> std::ops::Deref for Guard<'_,T>{type Target=T;fn deref(&self)->&T{&self.0}}
impl<T> std::ops::DerefMut for Guard<'_,T>{fn deref_mut(&mut self)->&mut T{&mut self.0}}
impl<T> Drop for Guard<'_,T>{fn drop(&mut self){GUI_DEPTH.with(|d|d.set(d.get()-1));}}
impl<T> Lock<T>{fn lock(&self)->Guard<'_,T>{let guard=self.0.lock().unwrap();GUI_DEPTH.with(|d|d.set(d.get()+1));Guard(guard)}}
mod nt_window {
    use super::*;
    pub struct GuiEntry{pub group:Weak<thread_group::ThreadGroup>,pub state:win32_window::Manager,pub sent:send::Queue,pub wait:Arc<live::WaitList>}
    pub static GUI:Lock<Vec<GuiEntry>>=Lock(Mutex::new(Vec::new()));
}
use nt_window::GUI;
#[path="../../send.rs"]mod send;
mod paint_callbacks {
    pub fn reap_retired_current(){super::GUI_DEPTH.with(|d|assert_eq!(d.get(),0));}
}
mod show_window {
    /// The cross-thread show message the owning thread runs itself.
    pub const WM_WINE_SHOWWINDOW:u32=0x8000_0002;
    /// Internal work run: (thread, hwnd, wparam).
    pub static RUNS:std::sync::Mutex<Vec<(u64,u64,u64)>>=std::sync::Mutex::new(Vec::new());
    pub fn run_internal(hwnd:u64,message:u32,wparam:u64)->Option<u64>{
        if message!=WM_WINE_SHOWWINDOW{return None;}
        crate::GUI_DEPTH.with(|d|assert_eq!(d.get(),0,"GUI held across a show"));
        RUNS.lock().unwrap().push((crate::live::current().unwrap().tid,hwnd,wparam));Some(1)
    }
}
mod position {
    use std::{cell::Cell,sync::atomic::{AtomicUsize,Ordering}};
    thread_local!{static READY:Cell<bool>=const{Cell::new(false)};}
    /// Queued position work run, on any thread.
    pub static RUNS:AtomicUsize=AtomicUsize::new(0);
    /// Instrumented position queue: work queued for the calling thread runs to
    /// completion here, with no GUI lock held, and answers its BOOL (`31fd`).
    pub fn pump_position_current()->Option<u64>{
        if !READY.with(|r|r.replace(false)){return None;}
        crate::GUI_DEPTH.with(|d|assert_eq!(d.get(),0,"GUI held across position work"));
        RUNS.fetch_add(1,Ordering::SeqCst);Some(1)
    }
    pub fn has_remote_for_current()->bool{READY.with(|r|r.get())}
    pub fn ready(){READY.with(|r|r.set(true));}
}
static SERIAL:Mutex<()>=Mutex::new(());
fn setup()->Arc<thread_group::ThreadGroup>{
    let group=Arc::new(thread_group::ThreadGroup);
    *GUI.lock()=vec![nt_window::GuiEntry{group:Arc::downgrade(&group),sent:send::Queue::new(),wait:Arc::new(live::WaitList),
        state:win32_window::Manager(vec![(win32_window::WindowId::from_raw(7).unwrap(),win32_window::Record{owner_tid:2,wndproc:0x1234}),
            (win32_window::WindowId::from_raw(8).unwrap(),win32_window::Record{owner_tid:1,wndproc:0x1234})],vec![1,2])}];
    CALLS.lock().unwrap().clear();KINDS.lock().unwrap().clear();EVENT_CALLS.lock().unwrap().clear();WAKES.store(0,std::sync::atomic::Ordering::SeqCst);group
}
fn current(group:&Arc<thread_group::ThreadGroup>,tid:u64){
    CURRENT.with(|c|c.set(Some(Box::leak(Box::new(Task{tid,thread_group:group.clone()})))));
    PROC.with(|p|*p.borrow_mut()=None);EVENT_BODY.with(|p|*p.borrow_mut()=None);
    INSTALL_FAIL.with(|f|f.set(false));
    DEADLINE.with(|d|d.set(Some(std::time::Instant::now()+std::time::Duration::from_secs(5))));
}
fn until(ready:impl Fn()->bool){
    let end=std::time::Instant::now()+std::time::Duration::from_secs(5);
    while !ready(){assert!(std::time::Instant::now()<end,"hosted receiver never became ready");std::thread::yield_now();}
}
const RECEIVED:winproc::CallKind=winproc::CallKind{message:winproc::MessageType::Unicode,same_thread:false,mapping:winproc::CharMapping::RecvMessage,ansi_dst:false};
const SENT_HERE:winproc::CallKind=winproc::CallKind{message:winproc::MessageType::Unicode,same_thread:true,mapping:winproc::CharMapping::SendMessage,ansi_dst:false};
#[test]
fn actual_cross_thread_execution_returns_full_result_on_the_owner_thread(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);procedure(|_|0x103);
    let sender_group=group.clone();let sender=std::thread::spawn(move||{current(&sender_group,1);send::send_for_current(7,0x30,u64::MAX,0x4321)});
    until(send::has_current);assert!(send::pump_current());assert!(!send::pump_current());
    assert_eq!(sender.join().unwrap(),0x103,"an LRESULT equal to STATUS_PENDING is a value");
    assert_eq!(*CALLS.lock().unwrap(),vec![(2,7,0x30,u64::MAX,0x4321)]);assert_eq!(*KINDS.lock().unwrap(),vec![RECEIVED]);
}
#[test]
fn actual_same_thread_send_calls_the_procedure_directly(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    let context=send::context_current(7).unwrap();assert_eq!((context.tid,context.wndproc),(2,0x1234));
    procedure(|_|{assert_eq!(GUI.lock()[0].sent.received_send(2),None,"a same-thread send is no queued receive");assert!(!send::has_current());u64::MAX});
    assert_eq!(send::send_for_current(7,0x30,5,6),u64::MAX);
    assert_eq!(*CALLS.lock().unwrap(),vec![(2,7,0x30,5,6)]);assert_eq!(*KINDS.lock().unwrap(),vec![SENT_HERE]);
    assert_eq!(WAKES.load(std::sync::atomic::Ordering::SeqCst),0,"nothing was queued");
}
#[test]
fn actual_revocation_wakes_sender_without_calling_the_procedure(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    let sender_group=group.clone();let sender=std::thread::spawn(move||{current(&sender_group,1);send::send_for_current(7,0x30,0,0)});
    until(send::has_current);GUI.lock()[0].state.0.clear();send::cancel_thread(&group,2);
    assert_eq!(sender.join().unwrap(),0);assert!(CALLS.lock().unwrap().is_empty());assert!(!send::has_current());
}
#[test]
fn actual_destroy_during_procedure_keeps_reply_until_the_procedure_returns(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    let receiver_group=group.clone();
    procedure(move|_|{
        GUI.lock()[0].state.0.clear();send::cancel_window(&receiver_group,7);
        assert_eq!(GUI.lock()[0].sent.received_send(2),Some(win32_window::ReceivedSend{inter_thread:true,replied:false}),"tombstone survives destroy");99
    });
    let sender_group=group.clone();let sender=std::thread::spawn(move||{current(&sender_group,1);send::send_current(7,0x30,0,0)});
    until(send::has_current);assert!(send::pump_current());
    assert_eq!(sender.join().unwrap(),Err(()),"destroyed window's reply is cancelled, not 99");
    assert_eq!(GUI.lock()[0].sent.received_send(2),None);
}
#[test]
fn actual_send_cycle_services_incoming_send_inside_the_wait(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    procedure(|_|{assert_eq!(send::send_for_current(8,0x31,0,0),55);56});
    let sender_group=group.clone();let sender=std::thread::spawn(move||{
        current(&sender_group,1);procedure(|_|55);send::send_for_current(7,0x30,0,0)
    });
    until(send::has_current);assert!(send::pump_current());assert_eq!(sender.join().unwrap(),56);
    assert_eq!(*CALLS.lock().unwrap(),vec![(2,7,0x30,0,0),(1,8,0x31,0,0)]);
    assert_eq!(*KINDS.lock().unwrap(),vec![RECEIVED,RECEIVED]);
}
#[test]
fn shared_wait_returns_position_boolean_without_reinterpreting_it(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    let reply=Arc::new(send::Reply::new());reply.complete(1);assert_eq!(send::wait_reply(reply),1);
}
#[test]
fn a_cross_thread_show_is_queued_without_waiting_and_runs_on_the_owner_not_the_procedure(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,1);show_window::RUNS.lock().unwrap().clear();
    assert!(send::notify_current(7,show_window::WM_WINE_SHOWWINDOW,5,0),"queued; the sender does not wait");
    assert!(show_window::RUNS.lock().unwrap().is_empty());
    current(&group,2);
    assert!(send::pump_current());
    assert_eq!(*show_window::RUNS.lock().unwrap(),vec![(2,7,5)]);
    assert!(CALLS.lock().unwrap().is_empty(),"internal work never reaches the window procedure");
    assert!(!send::notify_current(0,show_window::WM_WINE_SHOWWINDOW,5,0));
}
#[path="outcome_hosted.rs"]mod outcome_hosted;

#[path="events_hosted.rs"]mod events_hosted;
