//! Waited sends to another process's window (KI-1762).
use super::*;
/// A second process on the first one's desktop: thread 3 owns window 9.
fn other_process()->Arc<thread_group::ThreadGroup>{
    let other=Arc::new(thread_group::ThreadGroup);
    let mut entries=GUI.lock();
    let windows=entries[0].windows.join(2);
    windows.lock().0.push((win32_window::WindowId::from_raw(9).unwrap(),win32_window::Record{owner_tid:3,wndproc:0x5678,process:2}));
    windows.lock().1.push(3);
    entries.push(nt_window::GuiEntry{group:Arc::downgrade(&other),sent:send::Queue::new(),wait:Arc::new(live::WaitList::default()),windows});
    other
}
const WM_GETTEXT:u32=0x000d;
const BUFFER:u64=0x40_0000;
fn wide(text:&str)->Vec<u8>{text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()}
#[test]
fn a_waited_send_reaches_another_process_and_copies_its_reply_back(){
    let _serial=SERIAL.lock().unwrap();let group=setup();let other=other_process();
    current(&other,3);procedure(|_|9);
    let text=wide("hello pad");let reply=text.clone();winproc::PACKED_REPLY.with(|r|*r.borrow_mut()=reply);
    let sender_group=group.clone();
    let sender=std::thread::spawn(move||{
        current(&sender_group,1);
        winproc::REGIONS.with(|r|r.borrow_mut().push((BUFFER,vec![0xff;64])));
        let result=send::send_message_current(9,WM_GETTEXT,32,BUFFER,false);
        (result,winproc::REGIONS.with(|r|r.borrow()[0].1.clone()))
    });
    until(send::has_current);assert!(send::pump_current(),"the receiving process's thread runs the send");
    let (result,buffer)=sender.join().unwrap();
    assert_eq!(result,Ok(9));
    assert_eq!(&buffer[..text.len()],&text[..],"the receiver's text lands in the sender's buffer");
    assert_eq!(buffer[text.len()],0xff);
    let packed=winproc::PACKED.lock().unwrap();
    assert_eq!(packed.len(),1);assert_eq!((packed[0].0,packed[0].1,packed[0].2),(3,9,WM_GETTEXT));
    assert!(packed[0].3.iter().all(|byte|*byte==0),"nothing of the sender's buffer travels");
    assert!(GUI.lock()[0].wait.woken.load(std::sync::atomic::Ordering::SeqCst)>=1,"the reply wakes the sender's own list");
    assert!(CALLS.lock().unwrap().is_empty(),"no procedure ran in the sending process");
}
#[test]
fn a_value_send_to_another_process_runs_unpacked_on_the_owner(){
    let _serial=SERIAL.lock().unwrap();let group=setup();let other=other_process();
    current(&other,3);procedure(|message|message as u64+1);
    let sender_group=group.clone();
    let sender=std::thread::spawn(move||{current(&sender_group,1);send::send_message_current(9,0xc100,5,0x1234,false)});
    until(send::has_current);assert!(send::pump_current());
    assert_eq!(sender.join().unwrap(),Ok(0xc101));
    assert_eq!(*CALLS.lock().unwrap(),vec![(3,9,0xc100,5,0x1234)]);
    assert_eq!(KINDS.lock().unwrap()[0].message,winproc::MessageType::OtherProcess);
}
#[test]
fn the_receiving_threads_exit_wakes_and_fails_the_other_process_sender(){
    let _serial=SERIAL.lock().unwrap();let group=setup();let other=other_process();
    current(&other,3);
    let sender_group=group.clone();
    let sender=std::thread::spawn(move||{current(&sender_group,1);send::send_message_current(9,0xc100,0,0,false)});
    until(send::has_current);
    let before=GUI.lock()[0].wait.woken.load(std::sync::atomic::Ordering::SeqCst);
    GUI.lock()[1].windows.lock().0.retain(|(id,_)|*id!=win32_window::WindowId::from_raw(9).unwrap());
    send::cancel_thread(&other,3);
    assert_eq!(sender.join().unwrap(),Err(()));
    assert!(GUI.lock()[0].wait.woken.load(std::sync::atomic::Ordering::SeqCst)>before,"the sender's own list is woken by the cancellation");
}
#[test]
fn a_handle_message_to_another_process_is_refused_unqueued(){
    let _serial=SERIAL.lock().unwrap();let group=setup();let _other=other_process();
    current(&group,1);
    const WM_SETFONT:u32=0x0030;
    assert_eq!(send::send_message_current(9,WM_SETFONT,0x55,1,false),Err(()));
    assert!(GUI.lock()[1].sent.queued(3).is_empty());
}
#[test]
fn a_timed_send_gives_up_at_its_deadline_and_is_withdrawn_unreceived(){
    let _serial=SERIAL.lock().unwrap();let group=setup();let other=other_process();
    current(&other,3);procedure(|_|77);
    let sender_group=group.clone();
    let sender=std::thread::spawn(move||{current(&sender_group,1);
        let wait=send::policy::Wait{deadline_ns:crate::monotonic_ns()+20_000_000,..Default::default()};
        send::send_timeout_current(9,0xc100,0,0,false,wait)});
    assert_eq!(sender.join().unwrap(),Err(send::Failed::Timeout),"nobody ran the send in time");
    // A send not yet received when its sender gives up is withdrawn: the
    // receiver retires it without running the procedure.
    send::pump_current();
    assert!(CALLS.lock().unwrap().is_empty());assert!(!send::has_current());
}
#[test]
fn an_abort_if_hung_send_to_a_hung_thread_fails_unqueued(){
    let _serial=SERIAL.lock().unwrap();let group=setup();let _other=other_process();
    current(&group,1);HUNG.lock().unwrap().push(3);
    let wait=send::policy::Wait{abort_if_hung:true,..Default::default()};
    assert_eq!(send::send_timeout_current(9,0xc100,0,0,false,wait),Err(send::Failed::Timeout));
    assert!(GUI.lock()[1].sent.queued(3).is_empty());
}
