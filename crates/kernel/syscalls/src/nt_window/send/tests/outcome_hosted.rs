//! Send outcomes: failure versus every LRESULT, cancellation, and waits a position callback interrupts.
use super::*;
#[test]
fn failure_and_zero_lresult_have_distinct_channels(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    for hwnd in [0,9,u64::MAX]{assert_eq!(send::send_current(hwnd,0x30,0,0),Err(()));assert_eq!(send::send_for_current(hwnd,0x30,0,0),0);}
    assert!(CALLS.lock().unwrap().is_empty());
    for value in [0,0x103,u64::MAX]{procedure(move|_|value);assert_eq!(send::send_current(7,0x30,0,0),Ok(value));}
    assert_eq!(CALLS.lock().unwrap().len(),3);
}
#[test]
fn same_thread_destroy_inside_the_procedure_still_returns_its_lresult(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    let receiver_group=group.clone();
    procedure(move|_|{GUI.lock()[0].state.0.retain(|(id,_)|*id!=win32_window::WindowId::from_raw(7).unwrap());send::cancel_window(&receiver_group,7);u64::MAX});
    assert_eq!(send::send_current(7,0x30,0,0),Ok(u64::MAX));
    assert_eq!(send::send_current(7,0x30,0,0),Err(()),"a destroyed window takes no further sends");
}
#[test]
fn cross_thread_result_returns_every_bit_pattern(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    for value in [0,0x103,u64::MAX]{
        procedure(move|_|value);
        let sender_group=group.clone();let sender=std::thread::spawn(move||{current(&sender_group,1);send::send_current(7,0x30,0,0)});
        until(send::has_current);assert!(send::pump_current());
        assert_eq!(sender.join().unwrap(),Ok(value));
    }
}
#[test]
fn destination_exit_ends_the_wait_with_failure(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    let sender_group=group.clone();let sender=std::thread::spawn(move||{current(&sender_group,1);send::send_current(7,0x30,0,0)});
    until(send::has_current);GUI.lock()[0].state.0.clear();send::cancel_thread(&group,2);
    assert_eq!(sender.join().unwrap(),Err(()));
}
#[test]
fn position_callback_suspends_send_and_resumed_wait_returns_all_result_bits(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    for value in [0,0x103,u64::MAX]{
        let (ready_tx,ready_rx)=std::sync::mpsc::channel();
        let sender_group=group.clone();let sender=std::thread::spawn(move||{
            current(&sender_group,1);position::ready();
            assert_eq!(send::send_for_current(7,0x30,0,0),STATUS_PENDING);
            let saved=position::take();ready_tx.send(()).unwrap();send::wait_reply(saved)
        });
        ready_rx.recv().unwrap();procedure(move|_|value);assert!(send::pump_current());
        assert_eq!(sender.join().unwrap(),value);
    }
}
#[test]
fn position_suspended_send_then_destination_exit_resumes_failure(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    let (ready_tx,ready_rx)=std::sync::mpsc::channel();let sender_group=group.clone();
    let sender=std::thread::spawn(move||{
        current(&sender_group,1);position::ready();
        assert_eq!(send::send_current(7,0x30,0,0),Err(()),"suspension is no LRESULT");
        let saved=position::take();ready_tx.send(()).unwrap();send::wait_reply(saved)
    });
    ready_rx.recv().unwrap();GUI.lock()[0].state.0.clear();send::cancel_thread(&group,2);
    assert_eq!(sender.join().unwrap(),0);assert!(CALLS.lock().unwrap().is_empty());
}
#[test]
fn sent_message_inside_position_wait_does_not_replace_its_boolean(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    let sender_group=group.clone();let sender=std::thread::spawn(move||{current(&sender_group,1);send::send_for_current(7,0x30,0,0)});
    until(send::has_current);let position_reply=Arc::new(send::Reply::new());
    let answered=position_reply.clone();procedure(move|_|{answered.complete(1);u64::MAX});
    assert_eq!(send::wait_reply(position_reply),1);assert_eq!(sender.join().unwrap(),u64::MAX);
}
#[test]
fn active_destroy_cannot_publish_reply_to_waiting_sender_before_receiver_returns(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    let (ready_tx,ready_rx)=std::sync::mpsc::channel();let (continue_tx,continue_rx)=std::sync::mpsc::channel();
    let sender_group=group.clone();let sender=std::thread::spawn(move||{
        current(&sender_group,1);position::ready();
        assert_eq!(send::send_for_current(7,0x14,0x10040,0),STATUS_PENDING);
        let saved=position::take();ready_tx.send(saved.clone()).unwrap();continue_rx.recv().unwrap();send::wait_reply(saved)
    });
    let reply=ready_rx.recv().unwrap();let seen=reply.clone();let receiver_group=group.clone();
    procedure(move|_|{
        GUI.lock()[0].state.0.clear();send::cancel_window(&receiver_group,7);
        assert_eq!(seen.outcome(),None,"active recipient still owns the message's HDC lease");u64::MAX
    });
    assert!(send::pump_current());assert_eq!(reply.outcome(),Some(Err(())));
    continue_tx.send(()).unwrap();assert_eq!(sender.join().unwrap(),0);
}
