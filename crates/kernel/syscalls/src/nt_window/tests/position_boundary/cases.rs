use super::*;
use std::rc::Rc;
use crate::environment::{self as env,ENV,SERIAL,Call,winproc::KERNEL_LPARAM};
use position::position_apply_for_current as apply;
use crate::nt_wine_window::position::Request;
use ipc::win32_window::{WindowId,WindowRect};
const FRAME_FLAGS:u32=0x0437;
const SCROLL_FRAME_FLAGS:u32=0x0037;
/// SWP_NOZORDER|SWP_NOACTIVATE: moves and sizes, sending every message.
const MOVE_SIZE_FLAGS:u32=0x0014;
const NOCLIENTSIZE:u32=0x0800;
const NOCLIENTMOVE:u32=0x1000;
#[path="resize.rs"]mod resize;
#[path="compositor.rs"]mod compositor;
fn setup(wndproc:u64)->Request {
    let group=Arc::new(crate::thread_group::ThreadGroup);
    ENV.with(|e|*e.borrow_mut()=env::Env{task:Some(env::Task{tid:1,thread_group:group.clone()}),..Default::default()});
    let mut state=WindowManager::new();let id=state.create(1,None,wndproc).unwrap();
    env::nt_gdi::reset(&group);
    *GUI.lock()=vec![Entry{group:Arc::downgrade(&group),windows:ipc::win32_window::WindowView::private(state),positions:Vec::new(),sent:send::Queue::new(),foreground:false,wait:Arc::new(Wait)}];
    Request{hwnd:id.raw() as u64,rect:WindowRect{left:0,top:0,right:100,bottom:50},order:None,visible:None,flags:FRAME_FLAGS}
}
/// Install the application's procedure for the rest of the test.
fn respond(procedure:impl Fn(usize,&Call,&mut [u8])->u64+'static){ENV.with(|e|e.borrow_mut().procedure=Some(Rc::new(procedure)));}
fn messages()->Vec<u32>{ENV.with(|e|e.borrow().calls.iter().map(|c|c.message).collect())}
fn put_rect(bytes:&mut [u8],offset:usize,rect:WindowRect){
    for(i,n)in [rect.left,rect.top,rect.right,rect.bottom].into_iter().enumerate(){bytes[offset+i*4..offset+i*4+4].copy_from_slice(&n.to_le_bytes());}
}
fn idle()->bool{GUI.lock()[0].positions.is_empty()}
#[test]fn a_window_with_no_procedure_takes_the_default_changed_and_failures_call_nothing(){
    let _serial=SERIAL.lock().unwrap();let request=setup(0);
    assert_eq!(apply(request),1);assert!(messages().is_empty());
    ENV.with(|e|{let e=e.borrow();assert_eq!(e.defaults.len(),1);let (hwnd,flags)=e.defaults[0];
        assert_eq!(hwnd,request.hwnd);assert_eq!(flags&(NOCLIENTMOVE|NOCLIENTSIZE),NOCLIENTMOVE,"resized, not moved");});
    let mut invalid=request;invalid.hwnd=u64::MAX;assert_eq!(apply(invalid),0);
    assert_eq!(apply(invalid),0);assert_eq!(apply(request),1);
    ENV.with(|e|e.borrow_mut().task.as_mut().unwrap().tid=2);assert_eq!(apply(request),0);
    assert!(messages().is_empty());assert!(idle());
}
#[test]fn nccalc_commit_then_changed_sees_the_committed_and_published_geometry(){
    let _serial=SERIAL.lock().unwrap();let request=setup(5);let id=WindowId::from_raw(request.hwnd as u32).unwrap();
    respond(move|index,call,_|{
        if index==1 {
            assert_eq!(GUI.lock()[0].windows.lock().rect(id),Some(request.rect),"WM_WINDOWPOSCHANGED follows the commit");
            assert_eq!(ENV.with(|e|e.borrow().publications),1,"and the publication");
        }
        if call.message==0x83 {
            assert_eq!(call.wparam,1);
            assert_eq!(u64::from_le_bytes(call.bytes[48..56].try_into().unwrap()),KERNEL_LPARAM+56,"lppos names the record's WINDOWPOS");
            assert_eq!(u64::from_le_bytes(call.bytes[56..64].try_into().unwrap()),request.hwnd);
        }
        u64::MAX
    });
    assert_eq!(apply(request),1,"the BOOL does not depend on the procedures' answers");
    assert_eq!(messages(),[0x83,0x47]);assert!(idle());
}
#[test]fn a_window_destroyed_by_its_procedure_ends_the_transaction(){
    let _serial=SERIAL.lock().unwrap();let mut request=setup(5);request.flags=SCROLL_FRAME_FLAGS;
    let id=WindowId::from_raw(request.hwnd as u32).unwrap();
    respond(move|_,_,_|{GUI.lock()[0].windows.lock().destroy(id).unwrap();0});
    assert_eq!(apply(request),0);assert_eq!(messages(),[0x46]);assert!(idle());
}
#[test]fn another_threads_window_takes_its_position_as_wm_wine_setwindowpos_through_the_send_owner(){
    use crate::nt_window::internal_message::{windowpos_args,WM_WINE_SETWINDOWPOS};
    let _serial=SERIAL.lock().unwrap();let request=setup(5);send::SENT.with(|s|s.borrow_mut().clear());
    assert_eq!(position::route_for_current(&[request.hwnd,0,0,0,20,30,0]),None,"the owner runs its own position");
    ENV.with(|e|e.borrow_mut().task.as_mut().unwrap().tid=2);
    let (sync,async_)=([request.hwnd,0,1,-2i32 as u32 as u64,20,30,0x14],[request.hwnd,0,0,0,20,30,0x4000]);
    assert_eq!(position::route_for_current(&sync),Some(1));
    assert_eq!(position::route_for_current(&async_),Some(1));
    assert_eq!(position::route_for_current(&[0x7777,0,0,0,1,1,0]),Some(0),"an unknown window answers FALSE");
    send::SENT.with(|s|{let s=s.borrow();assert_eq!(s.len(),2);
        assert_eq!((s[0].0,s[0].1,windowpos_args(&s[0].2),s[0].3),(request.hwnd,WM_WINE_SETWINDOWPOS,sync,true));
        assert_eq!((s[1].1,windowpos_args(&s[1].2),s[1].3),(WM_WINE_SETWINDOWPOS,async_,false),"SWP_ASYNCWINDOWPOS waits for nothing");});
    assert!(messages().is_empty(),"the sender runs no procedure");
}
#[test]fn publication_failure_answers_false_before_changed(){
    let _serial=SERIAL.lock().unwrap();let request=setup(5);
    ENV.with(|e|e.borrow_mut().fail_publish=true);
    assert_eq!(apply(request),0);assert_eq!(apply(request),0);
    assert_eq!(messages(),[0x83,0x83]);assert!(idle());
}
#[test]fn a_nested_position_completes_inside_the_outer_procedure_call(){
    let _serial=SERIAL.lock().unwrap();let mut request=setup(5);request.flags=MOVE_SIZE_FLAGS;
    let mut nested=request;nested.rect.right=150;
    respond(move|index,_,_|{if index==0 {assert_eq!(apply(nested),1);}0});
    assert_eq!(apply(request),1);
    assert_eq!(messages(),[0x46,0x46,0x83,0x47,0x83,0x47]);
    assert_eq!(GUI.lock()[0].windows.lock().rect(WindowId::from_raw(request.hwnd as u32).unwrap()),Some(request.rect),"the outer position commits last");
    assert!(idle());
}
#[test]fn scroll_frame_flags_run_changing_nccalc_changed_and_adopt_the_answered_client(){
    let _serial=SERIAL.lock().unwrap();
    for result in [0,0x103,u64::MAX] {
        let mut request=setup(5);request.flags=SCROLL_FRAME_FLAGS;
        let id=WindowId::from_raw(request.hwnd as u32).unwrap();
        GUI.lock()[0].windows.lock().apply_position(1,ipc::win32_window::WindowPosition{window:id,rect:request.rect,client:None,order:None,visible:None,flags:0x10}).unwrap();
        respond(move|_,call,record|{if call.message==0x83 {put_rect(record,0,WindowRect{left:2,top:3,right:90,bottom:40});0}else{result}});
        assert_eq!(apply(request),1);
        assert_eq!(messages(),[0x46,0x83,0x47]);
        assert_eq!(GUI.lock()[0].windows.lock().get(id).unwrap().client_rect,Some(WindowRect{left:2,top:3,right:90,bottom:40}));
    }
}
#[test]fn an_activating_position_takes_the_foreground_after_the_commit_and_a_child_is_sent_childactivate(){
    const NOACTIVATE:u32=0x0010;
    const WS_CHILD:u32=0x4000_0000;
    let _serial=SERIAL.lock().unwrap();let mut request=setup(5);request.flags=FRAME_FLAGS&!NOACTIVATE;
    crate::nt_window::activation::FOREGROUND.with(|f|f.borrow_mut().clear());
    assert_eq!(apply(request),1);
    assert_eq!(messages(),[0x83,0x47]);
    assert_eq!(crate::nt_window::activation::FOREGROUND.with(|f|f.borrow().clone()),[(request.hwnd,1)],
        "set_foreground_window runs after WM_NCCALCSIZE and the commit, before WM_WINDOWPOSCHANGED");
    let parent=WindowId::from_raw(request.hwnd as u32).unwrap();
    let child={let mut g=GUI.lock();let child=g[0].windows.lock().create(1,Some(parent),5).unwrap();g[0].windows.lock().set_window_styles(child,WS_CHILD,0).unwrap();child};
    ENV.with(|e|e.borrow_mut().calls.clear());
    let mut request=request;request.hwnd=child.raw() as u64;request.flags=FRAME_FLAGS&!NOACTIVATE;
    assert_eq!(apply(request),1);
    assert_eq!(messages(),[0x83,0x22,0x47],"WM_CHILDACTIVATE is sent between the commit and WM_WINDOWPOSCHANGED");
    assert_eq!(crate::nt_window::activation::FOREGROUND.with(|f|f.borrow().len()),1,"a child never takes the foreground");
    request.flags=FRAME_FLAGS;ENV.with(|e|e.borrow_mut().calls.clear());
    assert_eq!(apply(request),1);assert_eq!(messages(),[0x83,0x47]);
}
