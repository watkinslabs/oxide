//! Sent-message delivery (`31fd`): a same-thread send calls the window procedure
//! directly; a cross-thread send queues work for the owner and waits, running
//! this thread's own incoming sends meanwhile. No GUI lock across a procedure
//! call, a usercopy or a wait.
use alloc::sync::Arc;
use super::{work::{Message,Work,RECORD_BYTES},Queue,Reply};
use super::super::GUI;
use super::super::winproc::{self,CallKind,CharMapping,LParam,MessageType};
use ipc::win32_window::WindowId;
/// A send the calling thread makes to its own window.
const SENT_HERE:CallKind=CallKind{message:MessageType::Unicode,same_thread:true,mapping:CharMapping::SendMessage,ansi_dst:false};
/// A send another thread queued for this one.
const RECEIVED:CallKind=CallKind{message:MessageType::Unicode,same_thread:false,mapping:CharMapping::RecvMessage,ansi_dst:false};
#[cfg(test)]
pub(crate) struct Context {pub tid:u64,pub wndproc:u64}
/// Same-process canonical lookup, shared with raw client-param publication. # C: O(processes + windows)
#[cfg(test)]
pub(crate) fn context_current(hwnd:u64)->Option<Context>{
    let cur=sched::live::current()?;if !cur.is_nt_personality(){return None;}
    let id=WindowId::from_raw(u32::try_from(hwnd).ok()?)?;
    let entries=GUI.lock();let e=entries.iter().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
    let r=e.windows.lock().get(id)?;Some(Context{tid:r.owner_tid,wndproc:r.wndproc})
}
/// The procedure's LRESULT; 0 when the send is refused or cancelled.
/// # C: O(sends + windows) plus the procedure; # Sleeps: yes
pub(crate) fn send_for_current(hwnd:u64,message:u32,wparam:u64,lparam:u64)->u64{
    send(hwnd,message,wparam,lparam,None).unwrap_or(0)
}
/// The procedure's LRESULT, or `Err` when the send was refused or its reply cancelled.
/// # C: O(sends + windows) plus the procedure; # Sleeps: yes
pub(crate) fn send_current(hwnd:u64,message:u32,wparam:u64,lparam:u64)->Result<u64,()>{
    send(hwnd,message,wparam,lparam,None)
}
/// A send whose lParam is a record the send owns, copied to the receiver
/// (a cross-thread WM_WINE_SETWINDOWPOS carries its `WINDOWPOS` so).
/// # C: O(sends + windows) plus the procedure; # Sleeps: yes
pub(crate) fn send_record_current(hwnd:u64,message:u32,wparam:u64,record:[u8;RECORD_BYTES])->Result<u64,()>{
    send(hwnd,message,wparam,0,Some(record))
}
fn send(hwnd:u64,message:u32,wparam:u64,lparam:u64,record:Option<[u8;RECORD_BYTES]>)->Result<u64,()>{
    let Some(cur)=sched::live::current().filter(|cur|cur.is_nt_personality())else{return Err(());};
    let Some(id)=u32::try_from(hwnd).ok().and_then(WindowId::from_raw)else{return Err(());};
    let queued={
        let mut entries=GUI.lock();let Some(e)=entries.iter_mut().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))else{return Err(());};
        let Some(r)=e.windows.lock().get(id)else{return Err(());};let target=r.owner_tid;
        // A waited send reaches only this process's threads: the reply queue
        // is this process's (KI-1762).
        if r.process!=e.windows.process(){return Err(());}
        if target==cur.tid as u64{None}else{
            let Some((_,reply))=e.sent.admit(cur.tid as u64,target,Message{hwnd,message,wparam,lparam,record})else{return Err(());};
            Some((reply,Arc::clone(&e.wait)))
        }
    };
    let Some((reply,wait))=queued else{return Ok(deliver(hwnd,message,wparam,lparam,record,SENT_HERE));};
    wait.wake_all();wait_for(reply)
}
/// SendNotifyMessage to another thread's window: queue the work and return
/// without waiting. `false` when it cannot be queued.
/// # C: O(processes + sends + windows); # Sleeps: no
pub(crate) fn notify_current(hwnd:u64,message:u32,wparam:u64,lparam:u64)->bool{notify(hwnd,message,wparam,lparam,None)}
/// SendNotifyMessage with a record the queued work owns. # C: O(processes + sends + windows); # Sleeps: no
pub(crate) fn notify_record_current(hwnd:u64,message:u32,wparam:u64,record:[u8;RECORD_BYTES])->bool{notify(hwnd,message,wparam,0,Some(record))}
fn notify(hwnd:u64,message:u32,wparam:u64,lparam:u64,record:Option<[u8;RECORD_BYTES]>)->bool{
    let Some(cur)=sched::live::current().filter(|cur|cur.is_nt_personality())else{return false;};
    let Some(id)=u32::try_from(hwnd).ok().and_then(WindowId::from_raw)else{return false;};
    let wait={
        let mut entries=GUI.lock();let Some(e)=entries.iter_mut().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))else{return false;};
        let Some(r)=e.windows.lock().get(id)else{return false;};let target=r.owner_tid;
        // Another process's window takes its notification through `notify_any`.
        if r.process!=e.windows.process(){return false;}
        if e.sent.admit(cur.tid as u64,target,Message{hwnd,message,wparam,lparam,record}).is_none(){return false;}
        Arc::clone(&e.wait)
    };
    wait.wake_all();true
}
/// SendNotifyMessage to any process's window: the calling process's window
/// as `notify_current`, another process's as work its thread runs with no
/// sender waiting. `false` when it cannot be queued.
/// # C: O(processes + sends + windows); # Sleeps: no
pub(crate) fn notify_any(hwnd:u64,message:u32,wparam:u64,lparam:u64)->bool{
    let Some(cur)=sched::live::current().filter(|cur|cur.is_nt_personality())else{return false;};
    let Some(id)=u32::try_from(hwnd).ok().and_then(WindowId::from_raw)else{return false;};
    let wait={
        let mut entries=GUI.lock();
        // The process that created the window, on whichever desktop holds it.
        let Some(process)=entries.iter().find_map(|e|e.windows.desktop().lock().get(id).map(|r|r.process))else{return false;};
        let Some(index)=entries.iter().position(|e|e.windows.process()==process)else{return false;};
        let e=&mut entries[index];
        if e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)){None}else{
            let Some(target)=e.windows.lock().get(id).map(|r|r.owner_tid)else{return false;};
            if !e.sent.admit_unwaited(target,hwnd,message,wparam,lparam){return false;}
            Some(Arc::clone(&e.wait))
        }
    };
    let Some(wait)=wait else{return notify(hwnd,message,wparam,lparam,None);};
    wait.wake_all();true
}
/// Post onto the hook owner's existing queue, including another process's queue.
/// # C: O(processes + queues + windows); # Sleeps: no
pub(crate) fn post_event(hook:ipc::win32_hook::Hook,event:super::super::HookNotification)->bool{
    let target=hook.owner;
    let wait={
        let mut entries=GUI.lock();
        let window=u32::try_from(event.hwnd).ok().and_then(WindowId::from_raw);
        let window_thread=window.and_then(|id|entries.iter().find_map(|entry|entry.windows.desktop().lock().get(id).map(|record|record.owner_tid)));
        // The queue's own process: every process on a desktop sees its queue.
        let Some(entry)=entries.iter_mut().find(|entry|entry.group.upgrade().is_some()
            &&entry.windows.desktop().lock().queue_process(target)==Some(entry.windows.process()))else{return false;};
        let message=Message{hwnd:event.hwnd,message:event.event,wparam:event.object_id as u32 as u64,lparam:event.child_id as u32 as u64,record:None};
        let payload=super::work::Event{hook,thread:event.thread,time:event.time,cancel_on_destroy:window_thread==Some(target)};
        if entry.sent.admit_event(target,message,payload).is_none(){return false;}
        Arc::clone(&entry.wait)
    };
    wait.wake_all();true
}
/// Acquires GUI; do not call from GUI-locked predicates. # C: O(processes + sends)
pub(crate) fn has_current()->bool{
    let Some(cur)=sched::live::current()else{return false;};let entries=GUI.lock();
    entries.iter().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group))).is_some_and(|e|e.sent.has_for_tid(cur.tid as u64))
}
/// Run the oldest work another thread queued for this one and answer it.
/// `false` when none is queued. # C: O(processes + sends) plus the procedure; # Sleeps: yes
pub(crate) fn pump_current()->bool{
    let Some(cur)=sched::live::current()else{return false;};
    let (work,owned)={
        let mut entries=GUI.lock();let Some(e)=entries.iter_mut().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))else{return false;};
        let Some(work)=e.sent.start(cur.tid as u64,None)else{return false;};
        let owned=u32::try_from(work.message.hwnd).ok().and_then(WindowId::from_raw)
            .and_then(|id|e.windows.lock().get(id)).is_some_and(|r|r.owner_tid==cur.tid as u64);
        (work,owned)
    };
    let result=if work.reply.result().is_some(){None}else if work.event.is_some(){deliver_event(&work);None}
        else if owned{let m=work.message;
            // Internal work too: the procedure-call owner hands it to its own owner.
            Some(deliver(m.hwnd,m.message,m.wparam,m.lparam,m.record,RECEIVED))}else{None};
    finish(work.token,result);true
}
/// The procedure call, handed an owned record in place of the lParam value.
fn deliver(hwnd:u64,message:u32,wparam:u64,lparam:u64,record:Option<[u8;RECORD_BYTES]>,how:CallKind)->u64{
    match record{
        Some(mut record)=>winproc::call_window_proc(hwnd,message,wparam,LParam::Kernel(&mut record),how),
        None=>winproc::call_window_proc(hwnd,message,wparam,LParam::Value(lparam),how),
    }
}
fn deliver_event(work:&Work){
    let Some(event)=&work.event else{return;};let message=work.message;
    let notification=super::super::HookNotification{event:message.message,hwnd:message.hwnd,
        object_id:message.wparam as u32 as i32,child_id:message.lparam as u32 as i32,thread:event.thread,time:event.time};
    let _=super::super::hook_deliver_queued(&event.hook,notification);
}
fn finish(token:u64,result:Option<u64>){
    let Some(cur)=sched::live::current()else{return;};
    let wait={let mut entries=GUI.lock();let Some(e)=entries.iter_mut().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))else{return;};
        let _=e.sent.finish(cur.tid as u64,token,result);Arc::clone(&e.wait)};
    wait.wake_all();super::super::paint_callbacks::reap_retired_current();
}
/// Wait for one reply, servicing incoming sends meanwhile; 0 when the reply
/// was cancelled. The wait loop's contract, driven directly by its tests.
/// # C: O(sends) per wake plus the procedures; # Sleeps: yes
#[cfg(test)]
pub(crate) fn wait_reply(reply:Arc<Reply>)->u64{wait_for(reply).unwrap_or(0)}
/// Wait for one reply, servicing incoming sends meanwhile. # Sleeps: yes
fn wait_for(reply:Arc<Reply>)->Result<u64,()>{
    let Some(cur)=sched::live::current()else{return Err(());};
    let wait={let entries=GUI.lock();let Some(e)=entries.iter().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))else{return Err(());};Arc::clone(&e.wait)};
    loop{
        if let Some(value)=reply.outcome(){return value;}
        if pump_current(){continue;}
        // SAFETY: wait_for retains owned reply/wait references and rechecks
        // completion plus canonical sent readiness without holding the GUI lock.
        unsafe{sched::live::wait_event_uninterruptible(&wait,||reply.result().is_some()||has_current());}
    }
}
fn cancel(group:&Arc<sched::thread_group::ThreadGroup>,f:impl FnOnce(&mut Queue)){
    let wait={let mut entries=GUI.lock();let Some(e)=entries.iter_mut().find(|e|e.group.ptr_eq(&Arc::downgrade(group)))else{return;};
        f(&mut e.sent);Arc::clone(&e.wait)};wait.wake_all();super::super::paint_callbacks::reap_retired_current();
}
/// After canonical thread revocation, outside GUI. # C: O(processes + sends)
pub(crate) fn cancel_thread(group:&Arc<sched::thread_group::ThreadGroup>,tid:u64){cancel(group,|q|q.cancel_thread(tid));}
/// Running work keeps a tombstone until its procedure returns. # C: O(processes + sends)
pub(crate) fn cancel_window(group:&Arc<sched::thread_group::ThreadGroup>,hwnd:u64){cancel(group,|q|q.cancel_window(hwnd));}
