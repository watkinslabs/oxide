//! Real sent-work/reply owner for a cross-thread send; the recipient procedure is instrumented.
#[path="../send/work.rs"]mod work;
pub(crate) use work::Queue;
use std::{cell::RefCell,sync::Arc};
type Body=Box<dyn FnMut(u32,u64)->u64>;
thread_local!{static ACTIVE:RefCell<Option<(u64,u64,Arc<work::Reply>)>>=const{RefCell::new(None)};
    static PROC:RefCell<Option<Body>>=const{RefCell::new(None)};}
/// What the recipient's procedure does with each message before answering; `1` without one.
pub fn procedure(body:impl FnMut(u32,u64)->u64+'static){PROC.with(|p|*p.borrow_mut()=Some(Box::new(body)));}
pub fn reset(){PROC.with(|p|*p.borrow_mut()=None);ACTIVE.with(|a|*a.borrow_mut()=None);}
fn run(message:u32,wparam:u64)->u64{
    let body=PROC.with(|p|p.borrow_mut().take());let Some(mut body)=body else{return 1;};
    let result=body(message,wparam);PROC.with(|p|{let mut p=p.borrow_mut();if p.is_none(){*p=Some(body);}});result
}
/// A same-thread send calls the procedure directly; a cross-thread one runs it
/// as active work in the real queue, so destruction and exit act on its reply.
pub fn send_current(hwnd:u64,message:u32,wparam:u64,lparam:u64)->Result<u64,()>{
    assert!(super::GUI.0.try_lock().is_ok());
    let immediate=super::ENV.with(|e|{let mut e=e.borrow_mut();e.messages.push((hwnd,message,wparam));
        if e.fail_send{Some(Err(()))}else{e.immediate.map(Ok)}});
    if let Some(outcome)=immediate{return outcome;}
    let sender=super::live::current().unwrap().tid as u64;
    let target=super::GUI.lock()[0].windows.lock().get(ipc::win32_window::WindowId::from_raw(hwnd as u32).unwrap()).unwrap().owner_tid;
    if sender==target{return Ok(run(message,wparam));}
    let(token,reply)={let mut entries=super::GUI.lock();let entry=&mut entries[0];
        let(token,reply)=entry.sent.admit(sender,target,work::Message{hwnd,message,wparam,lparam,record:None}).unwrap();
        entry.sent.start(target,Some(token)).unwrap();(token,reply)};
    ACTIVE.with(|a|*a.borrow_mut()=Some((target,token,reply.clone())));
    let result=run(message,wparam);
    super::GUI.lock()[0].sent.finish(target,token,Some(result));
    super::paint_callbacks::reap_retired_current();
    ACTIVE.with(|a|*a.borrow_mut()=None);reply.outcome().unwrap()
}
pub fn cancel_sender(tid:u64){super::GUI.lock()[0].sent.cancel_thread(tid);super::paint_callbacks::reap_retired_current();}
pub fn cancel_window(hwnd:u64){super::GUI.lock()[0].sent.cancel_window(hwnd);}
/// The running cross-thread send has no reply yet.
pub fn reply_pending()->bool{ACTIVE.with(|a|a.borrow().as_ref().unwrap().2.outcome().is_none())}
