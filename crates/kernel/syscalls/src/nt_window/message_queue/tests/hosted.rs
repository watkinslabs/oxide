use std::sync::{Arc,Weak,Mutex};
use std::sync::atomic::{AtomicU64,AtomicUsize,AtomicBool,Ordering};
use ipc::win32_window::{WindowManager,queue_status::*};
#[allow(dead_code)] // Send callback fields are exercised by nt_window_send_boundary.
#[path="../../send/work.rs"]mod sent;
#[path="boundary.rs"]mod boundary;
#[path="../../../nt_wine_window/queue_raw/wait.rs"]mod wait_policy;
mod nt_wine_window {pub(crate) mod queue_raw {pub(crate) use crate::wait_policy as wait;}}
struct Group;
struct Apc;
impl Apc {fn request_delivery(&self){}}
struct Task {tid:u64,thread_group:Arc<Group>,nt_apc_queue:Apc}
impl Task {fn is_nt_personality(&self)->bool{true}}
struct GuiEntry {group:Weak<Group>,windows:ipc::win32_window::WindowView,sent:sent::Queue,wait:Arc<live::WaitList>}
struct Lock<T>(Mutex<T>);
impl<T> Lock<T>{fn lock(&self)->std::sync::MutexGuard<'_,T>{self.0.lock().unwrap()}}
static GUI:Lock<Vec<GuiEntry>>=Lock(Mutex::new(Vec::new()));
static CURRENT:Mutex<Option<Arc<Task>>>=Mutex::new(None);
static SERIAL:Mutex<()>=Mutex::new(());
static NOW:AtomicU64=AtomicU64::new(0);
static PARKS:AtomicUsize=AtomicUsize::new(0);
static INJECT:AtomicBool=AtomicBool::new(false);
static EXPECT_WAKE:AtomicBool=AtomicBool::new(false);
static OBJECT_READY:AtomicBool=AtomicBool::new(false);
static ERROR:AtomicU64=AtomicU64::new(0);
static LAST_OP:Mutex<Option<nt_object::SelectOp>>=Mutex::new(None);
static LAST_ALERTABLE:AtomicBool=AtomicBool::new(false);
fn monotonic_ns()->u64{NOW.load(Ordering::SeqCst)}
mod live {
    use super::*;
    pub(crate) struct WaitList;
    pub(crate) fn current()->Option<Arc<Task>>{CURRENT.lock().unwrap().clone()}
    pub(crate) unsafe fn wait_event_interruptible_until(_: &WaitList,deadline:u64,_clock:fn()->u64,mut ready:impl FnMut()->bool)->task::WaitOutcome{
        assert_eq!(PARKS.fetch_add(1,Ordering::SeqCst),0,"message wait woke repeatedly without accepted work");
        IDLE_AT_PARK.store(IDLE.load(Ordering::SeqCst),Ordering::SeqCst);
        assert!(!ready(),"unexpected work before injection");
        if INJECT.swap(false,Ordering::SeqCst){enqueue(&mut GUI.lock()[0].sent,2,7);}
        let wake=ready();assert_eq!(wake,EXPECT_WAKE.load(Ordering::SeqCst),"park predicate ignored requested classes");
        if wake{task::WaitOutcome::Ready}else{assert_ne!(deadline,0);NOW.store(deadline,Ordering::SeqCst);task::WaitOutcome::TimedOut}
    }
}
mod task {#[derive(PartialEq,Eq)]pub(crate) enum WaitOutcome{Ready,TimedOut}}
mod nt_object {
    #[derive(Debug,Clone,Copy,PartialEq,Eq)] pub(crate) enum SelectOp{Any,All}
    #[derive(Debug,Clone,Copy,PartialEq,Eq)] pub(crate) struct Satisfied{pub(crate) index:usize,pub(crate) abandoned:bool}
    #[derive(Debug,Clone,Copy,PartialEq,Eq)] pub(crate) enum SelectOutcome{Satisfied(Satisfied),Alerted,UserApc,TimedOut,Interrupted}
    pub(crate) trait WaitSlot{fn ready(&mut self,now:u64)->bool;fn deadline(&mut self)->Option<u64>;}
    pub(crate) struct Select{count:usize}
    impl Select{
        pub(crate) fn new(objects:Vec<crate::nt_wait::Object>,op:SelectOp,_:u64)->Self{*crate::LAST_OP.lock().unwrap()=Some(op);Select{count:objects.len()}}
        /// The production select's order: objects, then the slot, then the
        /// deadline; parks through the hosted wait seam.
        pub(crate) unsafe fn wait_with(&mut self,list:&std::sync::Arc<crate::live::WaitList>,deadline:u64,clock:fn()->u64,apc:Option<&crate::Apc>,slot:&mut dyn WaitSlot)->SelectOutcome{
            crate::LAST_ALERTABLE.store(apc.is_some(),crate::Ordering::SeqCst);
            let object=||crate::OBJECT_READY.load(crate::Ordering::SeqCst)&&self.count>0;
            loop{
                let now=clock();
                if object(){return SelectOutcome::Satisfied(Satisfied{index:0,abandoned:false});}
                if slot.ready(now){return SelectOutcome::Satisfied(Satisfied{index:self.count,abandoned:false});}
                if deadline!=0&&now>=deadline{return SelectOutcome::TimedOut;}
                let park=match (deadline,slot.deadline()){(0,Some(b))=>b,(a,Some(b))=>a.min(b),(a,None)=>a};
                let _=unsafe{crate::live::wait_event_interruptible_until(list,park,clock,||object()||slot.ready(clock()))};
            }
        }
    }
}
mod nt_wait {
    pub(crate) struct Object;
    pub(crate) fn resolve_wait_objects(_handles:u64,count:u32)->Result<Vec<Object>,()>{Ok((0..count).map(|_|Object).collect())}
    pub(crate) fn message_deadline(_:&crate::Task,_:u32,computed:Option<u64>)->Option<u64>{computed}
    pub(crate) fn message_interrupted(_:&crate::Task,_:u32,_:Option<u64>)->u64{u64::MAX}
}
mod thread_group {pub(crate) type ThreadGroup=crate::Group;}
static IDLE:AtomicUsize=AtomicUsize::new(0);
static IDLE_AT_PARK:AtomicUsize=AtomicUsize::new(usize::MAX);
mod drag {pub(crate) fn mark_idle_for_current(){crate::IDLE.fetch_add(1,crate::Ordering::SeqCst);}}
mod nt_rtl {pub(crate) fn set_last_win32_error(error:u64){crate::ERROR.store(error,crate::Ordering::SeqCst);}}
mod owner {
    pub(crate) fn current_tid()->Option<u64>{crate::live::current().map(|task|task.tid)}
    pub(crate) fn with_entry<R>(f:impl FnOnce(&mut crate::GuiEntry)->R)->Option<R>{crate::GUI.lock().first_mut().map(f)}
}
fn enqueue(queue:&mut sent::Queue,tid:u64,hwnd:u64)->u64{
    queue.admit(1,tid,sent::Message{hwnd,message:0x400,wparam:0,lparam:0,record:None}).unwrap().0
}
fn setup(){
    let group=Arc::new(Group);*CURRENT.lock().unwrap()=Some(Arc::new(Task{tid:2,thread_group:group.clone(),nt_apc_queue:Apc}));
    *GUI.lock()=vec![GuiEntry{group:Arc::downgrade(&group),windows:ipc::win32_window::WindowView::private(WindowManager::new()),sent:sent::Queue::new(),wait:Arc::new(live::WaitList)}];
    // The monotonic clock never reads 0, the select's no-deadline value.
    NOW.store(1_000,Ordering::SeqCst);PARKS.store(0,Ordering::SeqCst);INJECT.store(false,Ordering::SeqCst);
    EXPECT_WAKE.store(false,Ordering::SeqCst);OBJECT_READY.store(false,Ordering::SeqCst);ERROR.store(0,Ordering::SeqCst);
    IDLE.store(0,Ordering::SeqCst);IDLE_AT_PARK.store(usize::MAX,Ordering::SeqCst);
}
#[test]
fn public_status_merges_posted_and_sent_and_clears_only_changed(){
    let _serial=SERIAL.lock().unwrap();setup();
    {let mut entries=GUI.lock();entries[0].windows.lock().post_quit(2,0);entries[0].windows.lock().post_to_thread(2,ipc::win32_window::WinMessage{hwnd:None,message:0x400,wparam:0,lparam:0}).unwrap();enqueue(&mut entries[0].sent,2,7);}
    let mask=QS_POSTMESSAGE|QS_SENDMESSAGE;
    assert_eq!(boundary::status::queue_status_for_current(mask),Some(0x00480048));
    assert_eq!(boundary::status::queue_status_for_current(mask),Some(0x00480000));
    enqueue(&mut GUI.lock()[0].sent,2,8);
    assert_eq!(boundary::status::queue_status_for_current(QS_SENDMESSAGE),Some(0x00400040));
}
#[test]
fn invalid_and_excluded_status_masks_do_not_consume_sent_changes(){
    let _serial=SERIAL.lock().unwrap();setup();enqueue(&mut GUI.lock()[0].sent,2,7);
    assert_eq!(boundary::status::queue_status_for_current(0x2000|QS_SENDMESSAGE),None);
    assert_eq!(boundary::status::queue_status_for_current(QS_KEY),Some(0));
    assert_eq!(boundary::status::queue_status_for_current(QS_SENDMESSAGE),Some(0x00400040));
}
#[test]
fn initially_queued_send_respects_mask_and_occupies_slot_after_objects(){
    let _serial=SERIAL.lock().unwrap();setup();enqueue(&mut GUI.lock()[0].sent,2,7);
    assert_eq!((boundary::wait_live::msg_wait(1,0,0,QS_KEY,0) as u32),wait_policy::WAIT_TIMEOUT);
    assert_eq!((boundary::wait_live::msg_wait(1,0,0,QS_SENDMESSAGE,0) as u32),1);
    assert_eq!(PARKS.load(Ordering::SeqCst),0);
    OBJECT_READY.store(true,Ordering::SeqCst);
    assert_eq!((boundary::wait_live::msg_wait(1,0,0,QS_SENDMESSAGE,0) as u32),0);
}
#[test]
fn send_arriving_during_park_does_not_wake_excluded_class(){
    let _serial=SERIAL.lock().unwrap();setup();INJECT.store(true,Ordering::SeqCst);
    assert_eq!((boundary::wait_live::msg_wait(0,0,1,QS_KEY,0) as u32),wait_policy::WAIT_TIMEOUT);
    assert_eq!(PARKS.load(Ordering::SeqCst),1);
    assert_eq!(boundary::status::queue_status_for_current(QS_SENDMESSAGE),Some(0x00400040));
}
#[test]
fn send_arriving_during_park_wakes_requested_class(){
    let _serial=SERIAL.lock().unwrap();setup();INJECT.store(true,Ordering::SeqCst);EXPECT_WAKE.store(true,Ordering::SeqCst);
    assert_eq!((boundary::wait_live::msg_wait(1,0,1,QS_SENDMESSAGE,0) as u32),1);
    assert_eq!(PARKS.load(Ordering::SeqCst),1);
}

#[test]
fn public_status_reports_quit_arrival_and_reposting_after_acknowledgement(){
    let _serial=SERIAL.lock().unwrap();setup();GUI.lock()[0].windows.lock().post_quit(2,1);
    assert_eq!(boundary::status::queue_status_for_current(QS_POSTED),Some(0x01080108));
    assert_eq!(boundary::status::queue_status_for_current(QS_POSTED),Some(0x01080000));
    GUI.lock()[0].windows.lock().post_quit(2,2);
    assert_eq!(boundary::status::queue_status_for_current(QS_POSTED),Some(0x01080108));
}
#[test]
fn message_wait_latches_input_idle_before_it_parks(){
    let _serial=SERIAL.lock().unwrap();setup();
    assert_eq!((boundary::wait_live::msg_wait(0,0,1,QS_ALLINPUT,0) as u32),wait_policy::WAIT_TIMEOUT);
    assert_eq!(PARKS.load(Ordering::SeqCst),1);
    assert_eq!(IDLE_AT_PARK.load(Ordering::SeqCst),1,"creator's input-idle wait must end before this thread parks");
}
#[test]
fn reply_wait_does_not_latch_input_idle(){
    let _serial=SERIAL.lock().unwrap();setup();
    assert_eq!((boundary::wait_live::msg_wait(0,0,1,QS_SENDMESSAGE|QS_SMRESULT,0) as u32),wait_policy::WAIT_TIMEOUT);
    assert_eq!(IDLE.load(Ordering::SeqCst),0);
}
#[test]
fn refused_wait_count_does_not_latch_input_idle(){
    let _serial=SERIAL.lock().unwrap();setup();
    assert_eq!((boundary::wait_live::msg_wait(wait_policy::MAXIMUM_WAIT_OBJECTS,0,1,QS_ALLINPUT,0) as u32),wait_policy::WAIT_FAILED);
    assert_eq!(IDLE.load(Ordering::SeqCst),0);
}
#[test]
fn message_wait_flags_reach_the_select(){
    let _serial=SERIAL.lock().unwrap();setup();
    assert_eq!((boundary::wait_live::msg_wait(1,0,0,QS_KEY,0) as u32),wait_policy::WAIT_TIMEOUT);
    assert_eq!((*LAST_OP.lock().unwrap(),LAST_ALERTABLE.load(Ordering::SeqCst)),(Some(nt_object::SelectOp::Any),false));
    assert_eq!((boundary::wait_live::msg_wait(1,0,0,QS_KEY,wait_policy::MWMO_WAITALL|wait_policy::MWMO_ALERTABLE) as u32),wait_policy::WAIT_TIMEOUT);
    assert_eq!((*LAST_OP.lock().unwrap(),LAST_ALERTABLE.load(Ordering::SeqCst)),(Some(nt_object::SelectOp::All),true));
}
#[test]
fn a_looked_at_post_ends_only_an_input_available_wait(){
    let _serial=SERIAL.lock().unwrap();setup();
    GUI.lock()[0].windows.lock().post_quit(2,0);
    assert_eq!(boundary::status::queue_status_for_current(QS_ALLPOSTMESSAGE),Some(0x01000100));
    assert_eq!((boundary::wait_live::msg_wait(0,0,1,QS_ALLPOSTMESSAGE,0) as u32),wait_policy::WAIT_TIMEOUT);
    assert_eq!((boundary::wait_live::msg_wait(0,0,1,QS_ALLPOSTMESSAGE,wait_policy::MWMO_INPUTAVAILABLE) as u32),wait_policy::queue_result(0));
}
