//! Send outcomes: failure versus every LRESULT, cancellation, and records a send owns.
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
    procedure(move|_|{GUI.lock()[0].windows.lock().0.retain(|(id,_)|*id!=win32_window::WindowId::from_raw(7).unwrap());send::cancel_window(&receiver_group,7);u64::MAX});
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
    until(send::has_current);GUI.lock()[0].windows.lock().0.clear();send::cancel_thread(&group,2);
    assert_eq!(sender.join().unwrap(),Err(()));
}
#[test]
fn a_record_send_hands_the_receiver_its_own_copy_and_answers_every_result_bit(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    for value in [0,0x103,u64::MAX]{
        let mut record=[0u8;send::RECORD_BYTES];record[0]=7;record[39]=value as u8;
        let sender_group=group.clone();let sender=std::thread::spawn(move||{
            current(&sender_group,1);let result=send::send_record_current(7,0x8000_0001,0,record);record.fill(0xaa);result
        });
        until(send::has_current);procedure(move|_|value);assert!(send::pump_current());
        assert_eq!(sender.join().unwrap(),Ok(value));
        assert_eq!(RECORDS.lock().unwrap().pop(),Some(record.to_vec()),"the receiver sees the record as sent");
        assert_eq!(CALLS.lock().unwrap().pop().map(|call|(call.0,call.2,call.4)),Some((2,0x8000_0001,KERNEL_RECORD)));
    }
}
#[test]
fn a_record_notify_waits_for_nothing_and_destination_exit_drops_it(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,1);
    assert!(send::notify_record_current(7,0x8000_0001,0,[1;send::RECORD_BYTES]));
    current(&group,2);GUI.lock()[0].windows.lock().0.clear();send::cancel_thread(&group,2);
    assert!(!send::pump_current());assert!(CALLS.lock().unwrap().is_empty());
}
#[test]
fn active_destroy_cannot_publish_reply_to_waiting_sender_before_receiver_returns(){
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    let sender_group=group.clone();let sender=std::thread::spawn(move||{
        current(&sender_group,1);send::send_for_current(7,0x14,0x10040,0)
    });
    until(send::has_current);
    let seen:Arc<Mutex<Option<Arc<send::Reply>>>>=Arc::new(Mutex::new(None));
    let kept=seen.clone();let receiver_group=group.clone();
    procedure(move|_|{
        let reply=GUI.lock()[0].sent.active_reply(2).expect("the running send owns its reply");
        GUI.lock()[0].windows.lock().0.clear();send::cancel_window(&receiver_group,7);
        assert_eq!(reply.outcome(),None,"active recipient still owns the message's HDC lease");
        *kept.lock().unwrap()=Some(reply);u64::MAX
    });
    assert!(send::pump_current());
    assert_eq!(seen.lock().unwrap().as_ref().unwrap().outcome(),Some(Err(())));
    assert_eq!(sender.join().unwrap(),0);
}
