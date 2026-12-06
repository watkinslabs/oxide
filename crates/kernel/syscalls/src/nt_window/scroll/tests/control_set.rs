//! Scrollbar control setters and queries reached through the control procedure.
use crate::nt_window::show_window::commit::CommitShow;
use super::*;
use nt_window::scroll::{control_proc,decode_scroll_info,encode_scroll_info};
use refresh_hosted::STATE;
use win32_window::{ScrollInfo,WindowId,ESB_DISABLE_BOTH,SIF_ALL,SIF_DISABLENOSCROLL,SIF_POS,SIF_RANGE,SIF_RETURNPREV};

fn control()->u64{
    let(_,hwnd)=setup();let id=WindowId::from_raw(hwnd as u32).unwrap();let mut entries=nt_window::GUI.lock();
    entries[0].windows.lock().initialize_scroll_control(id).unwrap();entries[0].windows.lock().show(7,id,true).unwrap();
    entries[0].windows.lock().set_scroll_control_info(id,ScrollInfo{cb_size:28,mask:SIF_ALL,min:0,max:100,page:10,pos:20,track_pos:0},false).unwrap();hwnd
}
fn call(hwnd:u64,message:u32,wparam:u64,lparam:u64)->Option<u64>{control_proc::for_current(hwnd,message,wparam,lparam)}
fn state(hwnd:u64)->win32_window::ScrollState{nt_window::GUI.lock()[0].windows.lock().scroll_control_state(WindowId::from_raw(hwnd as u32).unwrap()).unwrap()}
fn draws()->Vec<(u32,u32)>{STATE.with(|s|s.borrow().calls.iter().map(|b|(u32::from_le_bytes(b[56..60].try_into().unwrap()),u32::from_le_bytes(b[60..64].try_into().unwrap()))).collect())}
fn events()->Vec<(u32,u64,i32)>{EVENTS.with(|e|e.borrow().clone())}

#[test]
fn get_object_names_the_scrollbar_class_and_defers_everything_else(){
    let _serial=TEST_LOCK.lock().unwrap();let hwnd=control();
    assert_eq!(call(hwnd,0x3d,0,(-12i64) as u64),Some(0x1000a));
    assert_eq!(call(hwnd,0x3d,0,0xffff_fff4),Some(0x1000a),"the object id is the low 32 bits");
    assert_eq!(call(hwnd,0x3d,0,(-4i64) as u64),None);
}

#[test]
fn set_range_stores_endpoints_unnormalized_and_redraws_only_when_asked(){
    let _serial=TEST_LOCK.lock().unwrap();let hwnd=control();
    assert_eq!(call(hwnd,0xe2,50,10),Some(0));
    let now=state(hwnd);assert_eq!((now.min,now.max,now.pos),(50,10,20));
    assert!(draws().is_empty());
    assert_eq!(call(hwnd,0xe6,(-5i64) as u64,300),Some(0));
    let now=state(hwnd);assert_eq!((now.min,now.max),(-5,300));
    assert_eq!(draws(),vec![(1,1)]);
}

#[test]
fn set_pos_is_set_scroll_info_sent_to_the_control_with_an_owned_record(){
    let _serial=TEST_LOCK.lock().unwrap();let hwnd=control();
    SEND_RESULT.with(|r|r.set(20));
    assert_eq!(call(hwnd,0xe0,70,1),Some(20));
    RECORD_SENDS.with(|calls|{let calls=calls.borrow();assert_eq!(calls.len(),1);
        let (target,message,wparam,record)=calls[0];assert_eq!((target,message,wparam),(hwnd,0xe9,1));
        let info=decode_scroll_info(record[..28].try_into().unwrap());
        assert_eq!((info.cb_size,info.mask,info.pos),(28,SIF_POS|SIF_RETURNPREV,70));});
    assert_eq!(state(hwnd).pos,20,"the position changes only when the control answers the send");
}

#[test]
fn set_scroll_info_applies_redraws_and_announces_the_value_change(){
    let _serial=TEST_LOCK.lock().unwrap();let hwnd=control();
    let mut bytes=encode_scroll_info(ScrollInfo{cb_size:28,mask:SIF_POS,min:0,max:0,page:0,pos:500,track_pos:0});
    assert_eq!(call(hwnd,0xe9,1,bytes.as_mut_ptr() as u64),Some(91));
    assert_eq!(state(hwnd).pos,91);assert_eq!(draws(),vec![(1,1)]);
    assert_eq!(events(),vec![(0x800e,hwnd,-4)]);
    // The previous position on request; no redraw, no announcement.
    let mut bytes=encode_scroll_info(ScrollInfo{cb_size:28,mask:SIF_POS|SIF_RETURNPREV,min:0,max:0,page:0,pos:30,track_pos:0});
    assert_eq!(call(hwnd,0xe9,0,bytes.as_mut_ptr() as u64),Some(91));
    assert_eq!(state(hwnd).pos,30);assert_eq!(draws().len(),1);assert_eq!(events().len(),1);
    // A negative position is a sign-extended LRESULT.
    let mut bytes=encode_scroll_info(ScrollInfo{cb_size:28,mask:SIF_RANGE|SIF_POS,min:-50,max:-10,page:0,pos:-40,track_pos:0});
    assert_eq!(call(hwnd,0xe9,0,bytes.as_mut_ptr() as u64),Some((-40i64) as u64));
    let mut bad=encode_scroll_info(ScrollInfo{cb_size:20,mask:SIF_POS,min:0,max:0,page:0,pos:1,track_pos:0});
    assert_eq!(call(hwnd,0xe9,1,bad.as_mut_ptr() as u64),Some(0));
    assert_eq!(call(hwnd,0xe9,1,0),Some(0));
}

#[test]
fn a_redrawn_range_with_nothing_to_scroll_disables_the_control_window(){
    let _serial=TEST_LOCK.lock().unwrap();let hwnd=control();
    let id=WindowId::from_raw(hwnd as u32).unwrap();
    // Without a redraw only the arrows are repainted and the window stays enabled.
    let mut bytes=encode_scroll_info(ScrollInfo{cb_size:28,mask:SIF_RANGE|SIF_DISABLENOSCROLL,min:0,max:0,page:0,pos:0,track_pos:0});
    assert_eq!(call(hwnd,0xe9,0,bytes.as_mut_ptr() as u64),Some(0));
    assert_eq!(state(hwnd).flags,ESB_DISABLE_BOTH);assert_eq!(draws(),vec![(1,0)]);
    assert!(nt_window::GUI.lock()[0].windows.lock().is_enabled(id));
    let hwnd=control();let id=WindowId::from_raw(hwnd as u32).unwrap();
    assert_eq!(call(hwnd,0xe9,1,bytes.as_mut_ptr() as u64),Some(0));
    assert!(!nt_window::GUI.lock()[0].windows.lock().is_enabled(id));
}

#[test]
fn enable_arrows_is_enable_scroll_bar_on_the_control(){
    let _serial=TEST_LOCK.lock().unwrap();let hwnd=control();let id=WindowId::from_raw(hwnd as u32).unwrap();
    assert_eq!(call(hwnd,0xe4,ESB_DISABLE_BOTH as u64|0x10,0),Some(1));
    assert_eq!(state(hwnd).flags,ESB_DISABLE_BOTH);
    assert!(!nt_window::GUI.lock()[0].windows.lock().is_enabled(id));
}

#[test]
fn get_scroll_bar_info_fills_the_control_record_on_screen(){
    let _serial=TEST_LOCK.lock().unwrap();let hwnd=control();
    let mut bytes=[0u8;60];bytes[..4].copy_from_slice(&60u32.to_le_bytes());
    assert_eq!(call(hwnd,0xeb,0,bytes.as_mut_ptr() as u64),Some(1));
    let word=|i:usize|i32::from_le_bytes(bytes[i*4..i*4+4].try_into().unwrap());
    assert_eq!((word(1),word(2),word(3),word(4)),(0,0,640,480));
    assert_eq!(word(7),word(6)+word(5),"the thumb bottom is its top plus its extent");
    let mut short=[0u8;60];short[..4].copy_from_slice(&56u32.to_le_bytes());let before=short;
    assert_eq!(call(hwnd,0xeb,0,short.as_mut_ptr() as u64),Some(0));assert_eq!(short,before);
}
