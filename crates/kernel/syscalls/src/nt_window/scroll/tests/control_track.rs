//! The control procedure hands every pointer press and tracking message to
//! the one tracker owner; a size grip keeps its own press.
use super::*;
use nt_window::scroll::control_proc;
use win32_window::{WindowId,WM_LBUTTONDOWN};
fn control(style:u32)->u64{
    let(_,parent)=setup();let id=WindowId::from_raw(parent as u32).unwrap();let mut entries=nt_window::GUI.lock();let state=&mut entries[0].windows.lock();
    let child=state.create(7,Some(id),0).unwrap();state.set_window_styles(child,win32_window::styles::WS_CHILD|style,0).unwrap();
    state.set_rect(child,win32_window::WindowRect{left:0,top:0,right:17,bottom:200}).unwrap();
    state.initialize_scroll_control(child).unwrap();child.raw()as u64
}
#[test]
fn press_enters_tracking_and_tracking_messages_reach_the_tracker(){
    let _serial=TEST_LOCK.lock().unwrap();let hwnd=control(1);
    let point=8|(195<<16);
    for message in [WM_LBUTTONDOWN,win32_window::hardware::WM_LBUTTONDBLCLK]{
        assert_eq!(control_proc::for_current(hwnd,message,0,point),Some(0));
    }
    for message in win32_window::scroll_track::TRACK_MESSAGES{
        assert_eq!(control_proc::for_current(hwnd,message,0,point),Some(0),"message {message:#x} answered");
    }
    let mut expected=vec![(hwnd,0x201,point),(hwnd,0x201,point)];
    expected.extend(win32_window::scroll_track::TRACK_MESSAGES.iter().map(|&message|(hwnd,message,point)));
    TRACK_CALLS.with(|calls|assert_eq!(*calls.borrow(),expected));
    SEND_CALLS.with(|calls|assert!(calls.borrow().is_empty(),"no size command for a plain bar"));
}
#[test]
fn size_grip_press_stays_a_size_command(){
    let _serial=TEST_LOCK.lock().unwrap();let hwnd=control(0x10);
    assert_eq!(control_proc::for_current(hwnd,WM_LBUTTONDOWN,0,0),Some(0));
    TRACK_CALLS.with(|calls|assert!(calls.borrow().is_empty()));
}
