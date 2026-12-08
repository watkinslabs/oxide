//! Sent work signals the target thread's queue, and a settled reply wakes
//! the waiting sender's queue, never another thread's.
use super::*;
use ipc::win32_window::queue_status::{QS_ALLINPUT,QS_SENDMESSAGE,QS_SMRESULT};
use ipc::win32_window::WindowManager;
const SENDER:u64=1;
const TARGET:u64=2;
const BYSTANDER:u64=3;
fn message()->Message{Message{hwnd:7,message:0x30,wparam:0,lparam:0,record:None}}
/// Window state with `TARGET` and `BYSTANDER` parked for sent work; answers their lists.
fn parked()->(WindowManager,Arc<sched::live::WaitList>,Arc<sched::live::WaitList>){
    let mut state=WindowManager::new();
    let target=state.queue_wait(TARGET,QS_SENDMESSAGE,QS_SENDMESSAGE);
    let bystander=state.queue_wait(BYSTANDER,QS_ALLINPUT,QS_ALLINPUT);
    (state,target,bystander)
}
fn woke_only(state:&mut WindowManager,list:&Arc<sched::live::WaitList>){
    let lists=state.take_signalled();
    assert_eq!(lists.len(),1,"sent work woke {} queues",lists.len());
    assert!(Arc::ptr_eq(&lists[0],list),"sent work woke another thread's queue");
}
#[test]
fn waited_sent_work_signals_the_target_queue_only(){
    let (mut state,target,_)=parked();let mut q=Queue::new();
    q.admit_waited(SENDER,TARGET,message(),Arc::new(sched::live::WaitList::new())).unwrap();
    assert!(q.has_signalled());q.signal_into(&mut state);assert!(!q.has_signalled());
    woke_only(&mut state,&target);
}
#[test]
fn unwaited_sent_work_signals_the_target_queue_only(){
    let (mut state,target,_)=parked();let mut q=Queue::new();
    assert!(q.admit_unwaited(TARGET,7,0x30,0,0));q.signal_into(&mut state);woke_only(&mut state,&target);
    assert!(q.admit_display(TARGET,7,0x31,[0;RECORD_BYTES]));q.signal_into(&mut state);woke_only(&mut state,&target);
}
#[test]
fn foreign_sent_work_signals_the_target_queue_only(){
    let (mut state,target,_)=parked();let mut q=Queue::new();
    q.admit_foreign(SENDER,TARGET,message(),None,Arc::new(sched::live::WaitList::new())).unwrap();
    assert!(q.start(TARGET,None).unwrap().foreign,"a send from another process ran as this process's");
    q.signal_into(&mut state);woke_only(&mut state,&target);
}
#[test]
fn a_settled_or_cancelled_reply_names_the_sender_queue(){
    let mut state=WindowManager::new();let sender=state.queue_wait(SENDER,QS_SMRESULT,QS_SMRESULT);
    let mut q=Queue::new();let (token,_)=q.admit_waited(SENDER,TARGET,message(),Arc::clone(&sender)).unwrap();
    assert!(!q.start(TARGET,None).unwrap().foreign);
    let reply=q.finish(TARGET,token,Some(5)).unwrap();assert!(reply.waker().is_some_and(|list|Arc::ptr_eq(&list,&sender)));
    q.admit_waited(SENDER,TARGET,message(),Arc::clone(&sender)).unwrap();
    let wakers=q.cancel_thread(TARGET);assert_eq!(wakers.len(),1);assert!(Arc::ptr_eq(&wakers[0],&sender),"a cancelled reply left its sender parked");
}
