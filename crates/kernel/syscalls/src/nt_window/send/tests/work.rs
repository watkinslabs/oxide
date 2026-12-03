use super::*;
fn message(hwnd:u64)->Message{Message{hwnd,message:0x30,wparam:u64::MAX,lparam:0x1234,record:None}}
#[test]
fn every_lresult_bit_pattern_is_a_completed_value(){
    for value in [0,1,2,0x103,u64::MAX,1<<63]{let r=Reply::new();assert_eq!(r.result(),None);r.complete(value);assert_eq!(r.result(),Some(value));r.cancel();r.complete(!value);assert_eq!(r.result(),Some(value));}
}
#[test]
fn cancelled_reply_cannot_be_revived(){let r=Reply::new();r.cancel();r.complete(123);assert_eq!(r.result(),Some(0));}
#[test]
fn recipient_only_fifo_and_full_width_message(){
    let mut q=Queue::new();let (a,_)=q.admit(1,2,message(7)).unwrap();let (b,_)=q.admit(1,3,message(8)).unwrap();
    let (c,_)=q.admit(1,2,message(9)).unwrap();assert!(q.start(1,None).is_none());
    let w=q.start(2,None).unwrap();assert_eq!(w.token,a);assert_eq!(w.message.wparam,u64::MAX);
    assert_eq!(w.message.message,0x30);assert_eq!(w.message.lparam,0x1234);
    assert_eq!(q.start(2,None).unwrap().token,c);assert_eq!(q.start(3,None).unwrap().token,b);
    assert!(!q.has_for_tid(2));
}
#[test]
fn only_the_running_recipient_finishes_its_work(){
    let mut q=Queue::new();let (token,reply)=q.admit(1,2,message(7)).unwrap();
    assert!(q.finish(2,token,Some(5)).is_none(),"queued work has not run");
    q.start(2,None).unwrap();assert!(q.finish(3,token,Some(5)).is_none());assert!(q.finish(2,token+1,Some(5)).is_none());
    assert_eq!(reply.result(),None);assert!(q.finish(2,token,None).is_some());assert_eq!(reply.outcome(),Some(Err(())),"no result is a cancellation");
}
#[test]
fn typed_completion_distinguishes_failure_from_all_success_values(){
    for value in [0,0x103,u64::MAX]{let r=Reply::new();r.complete(value);assert_eq!(r.outcome(),Some(Ok(value)));}
    let r=Reply::new();assert_eq!(r.outcome(),None);r.cancel();assert_eq!(r.outcome(),Some(Err(())));
}
#[test]
fn queued_plus_active_share_bound_and_completion_reclaims_capacity(){
    let mut q=Queue::new();for _ in 0..LIMIT{q.admit(1,2,message(7)).unwrap();}
    let w=q.start(2,None).unwrap();assert!(q.admit(1,2,message(7)).is_none());
    assert!(q.finish(1,w.token,Some(42)).is_none());assert_eq!(w.reply.result(),None);
    assert!(q.finish(2,w.token,Some(42)).is_some());assert_eq!(w.reply.result(),Some(42));assert!(q.admit(1,2,message(7)).is_some());
}
#[test]
fn destroy_cancels_queued_and_retains_active_tombstone(){
    let mut q=Queue::new();let (_,a)=q.admit(1,2,message(7)).unwrap();let (_,b)=q.admit(1,2,message(7)).unwrap();
    let active=q.start(2,None).unwrap();q.cancel_window(7);
    assert_eq!(a.result(),None);assert_eq!(b.result(),Some(0));assert!(!q.has_for_tid(2));assert_eq!(q.work.len(),1);
    assert!(q.finish(2,active.token,Some(99)).is_some_and(|reply|Arc::ptr_eq(&reply,&a)));assert_eq!(a.result(),Some(0));assert!(q.work.is_empty());
}
#[test]
fn recipient_exit_removes_active_and_wakes_replies(){
    let mut q=Queue::new();let (_,reply)=q.admit(1,2,message(7)).unwrap();q.start(2,None);q.cancel_thread(2);
    assert_eq!(reply.result(),Some(0));assert!(q.work.is_empty());
}
#[test]
fn sender_exit_cancels_only_its_work_and_keeps_surviving_callback(){
    let mut q=Queue::new();let (_,a)=q.admit(1,2,message(7)).unwrap();let (_,b)=q.admit(3,2,message(7)).unwrap();
    let active=q.start(2,None).unwrap();q.cancel_thread(1);assert_eq!(a.result(),None);assert_eq!(b.result(),None);assert_eq!(q.work.len(),2);
    assert!(q.has_foreign_active(1,7));q.finish(2,active.token,Some(99));assert_eq!(a.outcome(),Some(Err(())));assert!(!q.has_foreign_active(1,7));
}
#[test]
fn nested_receive_finishes_inner_work_with_its_own_reply(){
    let mut q=Queue::new();let (outer,first)=q.admit(2,1,message(7)).unwrap();let (inner,second)=q.admit(3,1,message(8)).unwrap();
    assert_eq!(q.start(1,None).unwrap().token,outer);assert_eq!(q.start(1,None).unwrap().token,inner);
    assert!(q.finish(1,inner,Some(u64::MAX)).is_some_and(|reply|Arc::ptr_eq(&reply,&second)));
    assert_eq!((first.result(),second.result()),(None,Some(u64::MAX)));
    q.finish(1,outer,Some(6)).unwrap();assert_eq!(first.result(),Some(6));assert!(q.work.is_empty());
}
#[test]
fn a_thread_with_no_started_work_is_receiving_no_send(){
    let mut q=Queue::new();assert_eq!(q.received_send(2),None);
    let _=q.admit(1,2,message(7)).unwrap();
    // Admitted but not started: the recipient is not inside the procedure yet.
    assert_eq!(q.received_send(2),None);
}
#[test]
fn a_started_inter_thread_send_is_reported_until_it_is_answered(){
    let mut q=Queue::new();let (token,reply)=q.admit(1,2,message(7)).unwrap();
    q.start(2,None).unwrap();
    assert_eq!(q.received_send(2),Some(ipc::win32_window::ReceivedSend{inter_thread:true,replied:false}));
    reply.complete(5);
    assert_eq!(q.received_send(2),Some(ipc::win32_window::ReceivedSend{inter_thread:true,replied:true}));
    q.finish(2,token,Some(5)).unwrap();
    assert_eq!(q.received_send(2),None);
}
#[test]
fn a_send_a_thread_made_to_itself_is_not_an_inter_thread_send(){
    let mut q=Queue::new();let _=q.admit(2,2,message(7)).unwrap();
    q.start(2,None).unwrap();
    assert_eq!(q.received_send(2),Some(ipc::win32_window::ReceivedSend{inter_thread:false,replied:false}));
    assert_eq!(ipc::win32_window::receive_flags(q.received_send(2)),ipc::win32_window::ISMEX_NOSEND);
}
#[test]
fn a_cancelled_send_is_not_a_replied_one(){
    let mut q=Queue::new();let (_,reply)=q.admit(1,2,message(7)).unwrap();
    q.start(2,None).unwrap();reply.cancel();
    assert_eq!(q.received_send(2),Some(ipc::win32_window::ReceivedSend{inter_thread:true,replied:false}));
}
#[test]
fn display_work_owns_its_record_is_not_a_received_send_and_dies_with_its_window(){
    let mut q=Queue::new();let mut record=[0u8;RECORD_BYTES];record[0]=7;record[39]=0xee;
    assert!(q.admit_display(2,7,0x8000_1000,record));assert!(q.admit_display(2,8,0x8000_1000,record));
    assert!(q.has_for_tid(2));
    let w=q.start(2,None).unwrap();assert_eq!(w.message.record,Some(record));assert_eq!(w.message.hwnd,7);
    assert_eq!(q.received_send(2),None,"no thread sent it");
    q.cancel_window(8);let _=q.finish(2,w.token,Some(1));assert!(!q.has_for_tid(2),"the destroyed window's display work is dropped");
}
#[test]
fn a_display_burst_leaves_one_queued_configure_with_the_latest_record(){
    // A live resize reports every pointer step. Each became its own queued
    // position transaction, applied one stale size at a time, and a burst
    // past the inbox bound refused the latest size outright.
    const CONFIGURE:u32=0x8000_1000;
    let mut q=Queue::new();let rec=|n:u8|{let mut r=[0u8;RECORD_BYTES];r[0]=7;r[8]=n;r};
    for n in 0..=200u8{assert!(q.admit_display(2,7,CONFIGURE,rec(n)),"step {n} refused");}
    assert!(q.admit_display(2,8,CONFIGURE,rec(1)),"another window keeps its own");
    assert_eq!(q.queued(2).len(),2,"one pending configure per window");
    let w=q.start(2,None).unwrap();assert_eq!(w.message.record,Some(rec(200)),"only the latest state is applied");
    // Once the thread runs it, a newer report is new work after it.
    assert!(q.admit_display(2,7,CONFIGURE,rec(201)));
    assert_eq!(q.queued(2).len(),2);assert_eq!(w.message.hwnd,7);
    let _=q.finish(2,w.token,Some(1));
    assert_eq!(q.start(2,None).unwrap().message.hwnd,8,"queue order is kept");
    assert_eq!(q.start(2,None).unwrap().message.record,Some(rec(201)));
}
#[test]
fn a_burst_during_a_running_configure_leaves_exactly_one_more_at_the_latest_size(){
    // The window thread is inside the configure it started; the desktop keeps
    // reporting sizes. When it returns, one transaction remains: the newest.
    const CONFIGURE:u32=0x8000_1000;
    let mut q=Queue::new();let rec=|n:u8|{let mut r=[0u8;RECORD_BYTES];r[0]=7;r[8]=n;r};
    assert!(q.admit_display(2,7,CONFIGURE,rec(0)));let running=q.start(2,None).unwrap();
    for n in 1..=40u8{assert!(q.admit_display(2,7,CONFIGURE,rec(n)));}
    assert_eq!(q.queued(2).len(),1);
    let _=q.finish(2,running.token,Some(1));
    assert_eq!(q.start(2,None).unwrap().message.record,Some(rec(40)));assert!(q.start(2,None).is_none());
}
