use super::*;
use std::rc::Rc;
use crate::environment::{self as env,ENV,SERIAL,Call,winproc::KERNEL_LPARAM};
use position::{Outcome,position_apply_for_current as apply,position_apply_resumable_for_current as apply_outcome};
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
    *GUI.lock()=vec![Entry{group:Arc::downgrade(&group),state,positions:Vec::new(),remote_positions:Vec::new(),foreground:false,wait:Arc::new(Wait)}];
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
    assert_eq!(apply_outcome(invalid,None),Outcome::Failed);assert_eq!(apply_outcome(request,None),Outcome::Complete(true));
    ENV.with(|e|e.borrow_mut().task.as_mut().unwrap().tid=2);assert_eq!(apply(request),0);
    assert!(messages().is_empty());assert!(idle());
}
#[test]fn nccalc_commit_then_changed_sees_the_committed_and_published_geometry(){
    let _serial=SERIAL.lock().unwrap();let request=setup(5);let id=WindowId::from_raw(request.hwnd as u32).unwrap();
    respond(move|index,call,_|{
        if index==1 {
            assert_eq!(GUI.lock()[0].state.rect(id),Some(request.rect),"WM_WINDOWPOSCHANGED follows the commit");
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
#[test]fn a_window_destroyed_by_its_procedure_ends_the_transaction_and_exit_drops_queued_work(){
    let _serial=SERIAL.lock().unwrap();let mut request=setup(5);request.flags=SCROLL_FRAME_FLAGS;
    let id=WindowId::from_raw(request.hwnd as u32).unwrap();
    respond(move|_,_,_|{GUI.lock()[0].state.destroy(id).unwrap();0});
    assert_eq!(apply(request),0);assert_eq!(messages(),[0x46]);assert!(idle());
    let request=setup(5);let group=crate::live::current().unwrap().thread_group;
    ENV.with(|e|e.borrow_mut().task.as_mut().unwrap().tid=2);
    assert_eq!(position::queue_position_for_current(&[request.hwnd,0,0,0,20,30,0x4000]),Some(1));
    ENV.with(|e|e.borrow_mut().task.as_mut().unwrap().tid=1);
    position::cancel_position_thread(&group,1);
    assert_eq!(position::pump_position_current(),None);assert!(messages().is_empty());
}
#[test]fn publication_failure_answers_false_before_changed(){
    let _serial=SERIAL.lock().unwrap();let request=setup(5);
    ENV.with(|e|e.borrow_mut().fail_publish=true);
    assert_eq!(apply(request),0);assert_eq!(apply_outcome(request,None),Outcome::Failed);
    assert_eq!(messages(),[0x83,0x83]);assert!(idle());
}
#[test]fn a_nested_position_completes_inside_the_outer_procedure_call(){
    let _serial=SERIAL.lock().unwrap();let mut request=setup(5);request.flags=MOVE_SIZE_FLAGS;
    let mut nested=request;nested.rect.right=150;
    respond(move|index,_,_|{if index==0 {assert_eq!(apply(nested),1);}0});
    assert_eq!(apply(request),1);
    assert_eq!(messages(),[0x46,0x46,0x83,0x47,0x83,0x47]);
    assert_eq!(GUI.lock()[0].state.rect(WindowId::from_raw(request.hwnd as u32).unwrap()),Some(request.rect),"the outer position commits last");
    assert!(idle());
}
#[test]fn scroll_frame_flags_run_changing_nccalc_changed_and_adopt_the_answered_client(){
    let _serial=SERIAL.lock().unwrap();
    for result in [0,0x103,u64::MAX] {
        let mut request=setup(5);request.flags=SCROLL_FRAME_FLAGS;
        let id=WindowId::from_raw(request.hwnd as u32).unwrap();
        GUI.lock()[0].state.apply_position(1,ipc::win32_window::WindowPosition{window:id,rect:request.rect,client:None,order:None,visible:None,flags:0x10}).unwrap();
        respond(move|_,call,record|{if call.message==0x83 {put_rect(record,0,WindowRect{left:2,top:3,right:90,bottom:40});0}else{result}});
        assert_eq!(apply_outcome(request,None),Outcome::Complete(true));
        assert_eq!(messages(),[0x46,0x83,0x47]);
        assert_eq!(GUI.lock()[0].state.get(id).unwrap().client_rect,Some(WindowRect{left:2,top:3,right:90,bottom:40}));
    }
}
