//! Send outcomes: failure versus every LRESULT, cancellation, and position work run inside the wait.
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
fn position_work_runs_inside_the_send_wait_which_then_returns_all_result_bits(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    for value in [0,0x103,u64::MAX]{
        let before=position::RUNS.load(std::sync::atomic::Ordering::SeqCst);
        let sender_group=group.clone();let sender=std::thread::spawn(move||{
            current(&sender_group,1);position::ready();
            let result=send::send_for_current(7,0x30,0,0);
            assert!(!position::has_remote_for_current(),"the wait ran the queued position work");result
        });
        until(||position::RUNS.load(std::sync::atomic::Ordering::SeqCst)==before+1);
        until(send::has_current);procedure(move|_|value);assert!(send::pump_current());
        assert_eq!(sender.join().unwrap(),value,"position work does not replace the LRESULT");
        assert_eq!(position::RUNS.load(std::sync::atomic::Ordering::SeqCst),before+1);
    }
}
#[test]
fn position_work_inside_the_wait_then_destination_exit_fails_the_send(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    let before=position::RUNS.load(std::sync::atomic::Ordering::SeqCst);let sender_group=group.clone();
    let sender=std::thread::spawn(move||{current(&sender_group,1);position::ready();send::send_current(7,0x30,0,0)});
    until(||position::RUNS.load(std::sync::atomic::Ordering::SeqCst)==before+1);until(send::has_current);GUI.lock()[0].state.0.clear();send::cancel_thread(&group,2);
    assert_eq!(sender.join().unwrap(),Err(()),"a cancelled reply is no LRESULT");assert!(CALLS.lock().unwrap().is_empty());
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
    let sender_group=group.clone();let sender=std::thread::spawn(move||{
        current(&sender_group,1);position::ready();send::send_for_current(7,0x14,0x10040,0)
    });
    until(send::has_current);
    let seen:Arc<Mutex<Option<Arc<send::Reply>>>>=Arc::new(Mutex::new(None));
    let kept=seen.clone();let receiver_group=group.clone();
    procedure(move|_|{
        let reply=GUI.lock()[0].sent.active_reply(2).expect("the running send owns its reply");
        GUI.lock()[0].state.0.clear();send::cancel_window(&receiver_group,7);
        assert_eq!(reply.outcome(),None,"active recipient still owns the message's HDC lease");
        *kept.lock().unwrap()=Some(reply);u64::MAX
    });
    assert!(send::pump_current());
    assert_eq!(seen.lock().unwrap().as_ref().unwrap().outcome(),Some(Err(())));
    assert_eq!(sender.join().unwrap(),0);
}
