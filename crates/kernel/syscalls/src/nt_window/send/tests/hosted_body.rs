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
    /// One wait list; `woken` counts its own wake-ups.
    #[derive(Default)]pub struct WaitList{pub woken:std::sync::atomic::AtomicUsize}
    impl WaitList {pub fn wake_all(&self){GUI_DEPTH.with(|depth|assert_eq!(depth.get(),0));WAKES.fetch_add(1,std::sync::atomic::Ordering::SeqCst);
        self.woken.fetch_add(1,std::sync::atomic::Ordering::SeqCst);}}
    pub fn current()->Option<&'static Task>{CURRENT.with(Cell::get)}
    pub unsafe fn wait_event_uninterruptible_until(list:&WaitList,deadline_ns:u64,now:fn()->u64,ready:impl Fn()->bool){
        // The hosted wait returns at its deadline as the kernel's does.
        assert!(std::time::Instant::now()<DEADLINE.with(|d|d.get().unwrap()),"hosted GUI wait made no progress");
        let end=std::time::Instant::now()+std::time::Duration::from_secs(5);
        while !ready(){if deadline_ns!=0&&now()>=deadline_ns{return;}assert!(std::time::Instant::now()<end,"hosted sender failed to wake");std::thread::yield_now();}
        let _=list;
    }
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
    #[derive(Clone,Copy)]pub struct Record {pub owner_tid:u64,pub wndproc:u64,pub process:u64}
    pub struct Manager(pub Vec<(WindowId,Record)>,pub Vec<u64>);
    impl Manager {pub fn has_thread_queue(&self,tid:u64)->bool{self.1.contains(&tid)} pub fn get(&self,id:WindowId)->Option<Record>{self.0.iter().find(|r|r.0==id).map(|r|r.1)}
        pub fn queue_process(&self,tid:u64)->Option<u64>{self.has_thread_queue(tid).then_some(VIEW_PROCESS)}
        /// Threads listed in `HUNG` count as hung.
        pub fn thread_hung(&self,tid:u64,_now:u64)->bool{crate::HUNG.lock().unwrap().contains(&tid)}}
    /// The process a view made by `View::new` runs as, alone on its desktop.
    pub const VIEW_PROCESS:u64=1;
    /// The desktop window state one process reaches, locked per request.
    pub struct View{state:std::sync::Arc<std::sync::Mutex<Manager>>,process:u64}
    impl View {pub fn new(manager:Manager)->Self{Self{state:std::sync::Arc::new(std::sync::Mutex::new(manager)),process:VIEW_PROCESS}}
        /// Another process, `process`, on `self`'s desktop.
        pub fn join(&self,process:u64)->Self{Self{state:std::sync::Arc::clone(&self.state),process}}
        pub fn lock(&self)->std::sync::MutexGuard<'_,Manager>{self.state.try_lock().expect("desktop window state locked twice")}
        pub fn desktop(&self)->&Self{self} pub fn process(&self)->u64{self.process}}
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
/// The hosted monotonic clock, in nanoseconds since the harness started.
pub fn monotonic_ns()->u64{static START:std::sync::OnceLock<std::time::Instant>=std::sync::OnceLock::new();START.get_or_init(std::time::Instant::now).elapsed().as_nanos() as u64+1}
static HUNG:Mutex<Vec<u64>>=Mutex::new(Vec::new());
static WAKES:std::sync::atomic::AtomicUsize=std::sync::atomic::AtomicUsize::new(0);
static EVENT_CALLS:Mutex<Vec<(u64,Vec<u8>)>>=Mutex::new(Vec::new());
static CALLS:Mutex<Vec<(u64,u64,u64,u64,u64)>>=Mutex::new(Vec::new());
static KINDS:Mutex<Vec<winproc::CallKind>>=Mutex::new(Vec::new());
/// Records the receiving procedure was handed in place of an lParam value.
static RECORDS:Mutex<Vec<Vec<u8>>>=Mutex::new(Vec::new());
/// The lParam a procedure handed a kernel record sees.
const KERNEL_RECORD:u64=0xffff_c000_0000_0000;
#[path="winproc_hosted.rs"]mod winproc;
struct Lock<T>(Mutex<T>);
struct Guard<'a,T>(MutexGuard<'a,T>);
impl<T> std::ops::Deref for Guard<'_,T>{type Target=T;fn deref(&self)->&T{&self.0}}
impl<T> std::ops::DerefMut for Guard<'_,T>{fn deref_mut(&mut self)->&mut T{&mut self.0}}
impl<T> Drop for Guard<'_,T>{fn drop(&mut self){GUI_DEPTH.with(|d|d.set(d.get()-1));}}
impl<T> Lock<T>{fn lock(&self)->Guard<'_,T>{let guard=self.0.lock().unwrap();GUI_DEPTH.with(|d|d.set(d.get()+1));Guard(guard)}}
mod nt_window {
    use super::*;
    pub mod client_ids {
        pub(crate) fn client_tid(tid:u64)->u64{tid}
    }
    pub struct GuiEntry{pub group:Weak<thread_group::ThreadGroup>,pub windows:win32_window::View,pub sent:send::Queue,pub wait:Arc<live::WaitList>}
    pub static GUI:Lock<Vec<GuiEntry>>=Lock(Mutex::new(Vec::new()));
}
use nt_window::GUI;
#[path="../../send.rs"]mod send;
mod paint_callbacks {
    pub fn reap_retired_current(){super::GUI_DEPTH.with(|d|assert_eq!(d.get(),0));}
}
static SERIAL:Mutex<()>=Mutex::new(());
fn setup()->Arc<thread_group::ThreadGroup>{
    let group=Arc::new(thread_group::ThreadGroup);
    *GUI.lock()=vec![nt_window::GuiEntry{group:Arc::downgrade(&group),sent:send::Queue::new(),wait:Arc::new(live::WaitList::default()),
        windows:win32_window::View::new(win32_window::Manager(vec![(win32_window::WindowId::from_raw(7).unwrap(),win32_window::Record{owner_tid:2,wndproc:0x1234,process:win32_window::VIEW_PROCESS}),
            (win32_window::WindowId::from_raw(8).unwrap(),win32_window::Record{owner_tid:1,wndproc:0x1234,process:win32_window::VIEW_PROCESS})],vec![1,2]))}];
    CALLS.lock().unwrap().clear();KINDS.lock().unwrap().clear();winproc::PACKED.lock().unwrap().clear();HUNG.lock().unwrap().clear();RECORDS.lock().unwrap().clear();EVENT_CALLS.lock().unwrap().clear();WAKES.store(0,std::sync::atomic::Ordering::SeqCst);group
}
fn current(group:&Arc<thread_group::ThreadGroup>,tid:u64){
    CURRENT.with(|c|c.set(Some(Box::leak(Box::new(Task{tid,thread_group:group.clone()})))));
    PROC.with(|p|*p.borrow_mut()=None);EVENT_BODY.with(|p|*p.borrow_mut()=None);
    winproc::REGIONS.with(|r|r.borrow_mut().clear());winproc::PACKED_REPLY.with(|r|r.borrow_mut().clear());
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
    until(send::has_current);GUI.lock()[0].windows.lock().0.clear();send::cancel_thread(&group,2);
    assert_eq!(sender.join().unwrap(),0);assert!(CALLS.lock().unwrap().is_empty());assert!(!send::has_current());
}
#[test]
fn actual_destroy_during_procedure_keeps_reply_until_the_procedure_returns(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    let receiver_group=group.clone();
    procedure(move|_|{
        GUI.lock()[0].windows.lock().0.clear();send::cancel_window(&receiver_group,7);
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
fn a_completed_reply_is_answered_by_the_wait_as_is(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    let reply=Arc::new(send::Reply::new());reply.complete(1);assert_eq!(send::wait_reply(reply),1);
}
#[test]
fn a_cross_thread_internal_message_is_queued_without_waiting_and_runs_on_the_owner_through_the_call_owner(){
    // The pump keeps no internal-message table of its own: the message reaches
    // the one procedure-call path, whose internal dispatch hands it to its owner.
    const WM_WINE_SHOWWINDOW:u32=0x8000_0002;
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,1);
    assert!(send::notify_current(7,WM_WINE_SHOWWINDOW,5,0),"queued; the sender does not wait");
    assert!(CALLS.lock().unwrap().is_empty());
    current(&group,2);
    assert!(send::pump_current());
    assert_eq!(*CALLS.lock().unwrap(),vec![(2,7,WM_WINE_SHOWWINDOW as u64,5,0)]);
    assert_eq!(*KINDS.lock().unwrap(),vec![RECEIVED]);
    assert!(!send::notify_current(0,WM_WINE_SHOWWINDOW,5,0));
}
#[path="outcome_hosted.rs"]mod outcome_hosted;
#[path="foreign_hosted.rs"]mod foreign_hosted;

#[path="events_hosted.rs"]mod events_hosted;
