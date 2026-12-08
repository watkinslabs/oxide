//! Sent-message delivery (`31fd`): a same-thread send calls the window procedure
//! directly; a cross-thread send queues work for the owner and waits, running
//! this thread's own incoming sends meanwhile; a send to another process's
//! window queues on that process's queue with its record packed and waits the
//! same way. No GUI lock across a procedure call, a usercopy or a wait.
use alloc::sync::Arc;
use super::{work::{Message,Work,RECORD_BYTES},policy::Wait,Queue,Reply};
use super::super::GUI;
use super::super::winproc::{self,CallKind,CharMapping,LParam,MessageType};
use ipc::win32_window::WindowId;
/// A send the calling thread makes to its own window.
const SENT_HERE:CallKind=CallKind{message:MessageType::Unicode,same_thread:true,mapping:CharMapping::SendMessage,ansi_dst:false};
/// A send another thread queued for this one.
const RECEIVED:CallKind=CallKind{message:MessageType::Unicode,same_thread:false,mapping:CharMapping::RecvMessage,ansi_dst:false};
/// A value-only send another process queued for this thread.
const FOREIGN:CallKind=CallKind{message:MessageType::OtherProcess,same_thread:false,mapping:CharMapping::RecvMessage,ansi_dst:false};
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
    send_as(hwnd,message,wparam,lparam,record,false,Wait::default()).map_err(|_|())
}
/// Why a waited send has no result.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub(crate) enum Failed {
    /// No such window, a refused message, or the receiver went away.
    Refused,
    /// The deadline passed, or the receiver was hung and the send asked to abort.
    Timeout,
}
/// `NtUserSendMessage` from the client: the caller's encoding travels with
/// a send to another process. # C: O(sends + windows + record) plus the procedure; # Sleeps: yes
pub(crate) fn send_message_current(hwnd:u64,message:u32,wparam:u64,lparam:u64,ansi:bool)->Result<u64,()>{
    send_as(hwnd,message,wparam,lparam,None,ansi,Wait::default()).map_err(|_|())
}
/// `SendMessageTimeout`: the send waits as `wait` says.
/// # C: O(sends + windows + record) plus the procedure; # Sleeps: yes
pub(crate) fn send_timeout_current(hwnd:u64,message:u32,wparam:u64,lparam:u64,ansi:bool,wait:Wait)->Result<u64,Failed>{
    send_as(hwnd,message,wparam,lparam,None,ansi,wait)
}
/// Where one waited send runs.
enum Route {Here,Thread,Process{process:u64,target:u64}}
fn send_as(hwnd:u64,message:u32,wparam:u64,lparam:u64,record:Option<[u8;RECORD_BYTES]>,ansi:bool,how:Wait)->Result<u64,Failed>{
    let Some(cur)=sched::live::current().filter(|cur|cur.is_nt_personality())else{return Err(Failed::Refused);};
    let Some(id)=u32::try_from(hwnd).ok().and_then(WindowId::from_raw)else{return Err(Failed::Refused);};
    let (route,queued)={
        let mut entries=GUI.lock();let Some(e)=entries.iter_mut().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))else{return Err(Failed::Refused);};
        let state=e.windows.lock();let Some(r)=state.get(id)else{return Err(Failed::Refused);};let target=r.owner_tid;
        // A hung receiver fails a send that asked to abort, before anything is queued.
        if how.abort_if_hung&&target!=cur.tid as u64&&state.thread_hung(target,timekeeper::monotonic_ns()){return Err(Failed::Timeout);}
        drop(state);
        if r.process!=e.windows.process(){(Route::Process{process:r.process,target},None)}
        else if target==cur.tid as u64{(Route::Here,None)}else{
            let own=e.windows.lock().queue_wait(cur.tid as u64,reply_classes(how),reply_classes(how));
            let Some((_,reply))=e.sent.admit_waited(cur.tid as u64,target,Message{hwnd,message,wparam,lparam,record},own)else{return Err(Failed::Refused);};
            (Route::Thread,Some(reply))
        }
    };
    match route{
        Route::Here=>Ok(deliver(hwnd,message,wparam,lparam,record,SENT_HERE)),
        Route::Thread=>{let Some(reply)=queued else{return Err(Failed::Refused);};wait_until(reply,how)}
        Route::Process{process,target}=>send_foreign(cur.tid as u64,&cur.thread_group,process,target,Message{hwnd,message,wparam,lparam,record},ansi,how),
    }
}
/// A waited send to another process's window (KI-1762): the record the
/// lParam names is packed from this process's memory, queued on the
/// receiving thread's queue, and this thread waits on its own queue, running
/// its own incoming sends, until the reply comes back; the reply record is
/// then copied into this process's lParam. # Sleeps: yes
fn send_foreign(tid:u64,group:&Arc<sched::thread_group::ThreadGroup>,process:u64,target:u64,m:Message,ansi:bool,how:Wait)->Result<u64,Failed>{
    use winproc::cross::{self,Marshal,Marshalled};
    let packed=if m.record.is_some(){None}else{
        let measure=|len:u32|send_as(m.hwnd,len,m.wparam,0,None,ansi,how).unwrap_or(0);
        match cross::marshal(&mut winproc::UserMemory,m.message,m.wparam,m.lparam,ansi,measure).map_err(|()|Failed::Refused)?{
            Marshal::Plain=>None,
            Marshal::Packed(Marshalled{bytes,reply,extra,ansi})=>Some(super::work::Packed{bytes,reply,extra,ansi}),
        }
    };
    let shape=packed.as_ref().map(|p|Marshalled{reply:p.reply,ansi:p.ansi,..Marshalled::default()});
    let id=u32::try_from(m.hwnd).ok().and_then(WindowId::from_raw).ok_or(Failed::Refused)?;
    let reply={
        let mut entries=GUI.lock();
        let own=entries.iter().find(|e|e.group.ptr_eq(&Arc::downgrade(group))).map(|e|e.windows.lock().queue_wait(tid,reply_classes(how),reply_classes(how))).ok_or(Failed::Refused)?;
        let e=entries.iter_mut().find(|e|e.windows.process()==process&&e.group.upgrade().is_some()).ok_or(Failed::Refused)?;
        // The window may have gone, or changed hands, while the record was packed.
        if e.windows.lock().get(id).map(|r|r.owner_tid)!=Some(target){return Err(Failed::Refused);}
        let (_,reply)=e.sent.admit_foreign(tid,target,m,packed,own).ok_or(Failed::Refused)?;
        reply
    };
    let result=wait_until(Arc::clone(&reply),how)?;
    if let Some(shape)=shape{
        let mut data=reply.take_data();
        let _=cross::unmarshal(&mut winproc::UserMemory,&shape,&mut data,result,m.message,m.wparam,m.lparam);
    }
    Ok(result)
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
    let mut entries=GUI.lock();let Some(e)=entries.iter_mut().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))else{return false;};
    let Some(r)=e.windows.lock().get(id)else{return false;};let target=r.owner_tid;
    // Another process's window takes its notification through `notify_any`.
    if r.process!=e.windows.process(){return false;}
    let queued=e.sent.admit(cur.tid as u64,target,Message{hwnd,message,wparam,lparam,record}).is_some();
    queued
}
/// SendNotifyMessage to any process's window: the calling process's window
/// as `notify_current`, another process's as work its thread runs with no
/// sender waiting. `false` when it cannot be queued.
/// # C: O(processes + sends + windows); # Sleeps: no
pub(crate) fn notify_any(hwnd:u64,message:u32,wparam:u64,lparam:u64)->bool{
    let Some(cur)=sched::live::current().filter(|cur|cur.is_nt_personality())else{return false;};
    let Some(id)=u32::try_from(hwnd).ok().and_then(WindowId::from_raw)else{return false;};
    {
        let mut entries=GUI.lock();
        // The process that created the window, on whichever desktop holds it.
        let Some(process)=entries.iter().find_map(|e|e.windows.desktop().lock().get(id).map(|r|r.process))else{return false;};
        let Some(index)=entries.iter().position(|e|e.windows.process()==process)else{return false;};
        let e=&mut entries[index];
        if !e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)){
            let Some(target)=e.windows.lock().get(id).map(|r|r.owner_tid)else{return false;};
            return e.sent.admit_unwaited(target,hwnd,message,wparam,lparam);
        }
    }
    notify(hwnd,message,wparam,lparam,None)
}
/// Post onto the hook owner's existing queue, including another process's queue.
/// # C: O(processes + queues + windows); # Sleeps: no
pub(crate) fn post_event(hook:ipc::win32_hook::Hook,event:super::super::HookNotification)->bool{
    let target=hook.owner;
    let mut entries=GUI.lock();
    let window=u32::try_from(event.hwnd).ok().and_then(WindowId::from_raw);
    let window_thread=window.and_then(|id|entries.iter().find_map(|entry|entry.windows.desktop().lock().get(id).map(|record|record.owner_tid)));
    // The queue's own process: every process on a desktop sees its queue.
    let Some(entry)=entries.iter_mut().find(|entry|entry.group.upgrade().is_some()
        &&entry.windows.desktop().lock().queue_process(target)==Some(entry.windows.process()))else{return false;};
    let message=Message{hwnd:event.hwnd,message:event.event,wparam:event.object_id as u32 as u64,lparam:event.child_id as u32 as u64,record:None};
    let payload=super::work::Event{hook,thread:event.thread,time:event.time,cancel_on_destroy:window_thread==Some(target)};
    let queued=entry.sent.admit_event(target,message,payload).is_some();
    queued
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
    let (work,owned,foreign)={
        let mut entries=GUI.lock();let Some(e)=entries.iter_mut().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))else{return false;};
        let Some(work)=e.sent.start(cur.tid as u64,None)else{return false;};
        let owned=u32::try_from(work.message.hwnd).ok().and_then(WindowId::from_raw)
            .and_then(|id|e.windows.lock().get(id)).is_some_and(|r|r.owner_tid==cur.tid as u64);
        let foreign=work.foreign;(work,owned,foreign)
    };
    let mut data=alloc::vec::Vec::new();
    let result=if work.reply.result().is_some(){None}else if work.event.is_some(){deliver_event(&work);None}
        else if owned{let m=work.message;
            match &work.packed{
                // Another process's record: the receiving callback takes it as packed.
                Some(p)=>{let (result,reply)=winproc::call_packed(m.hwnd,m.message,m.wparam,&p.bytes,p.reply,p.extra.as_deref(),p.ansi);data=reply;Some(result)}
                // Internal work too: the procedure-call owner hands it to its own owner.
                None=>Some(deliver(m.hwnd,m.message,m.wparam,m.lparam,m.record,if foreign{FOREIGN}else{RECEIVED})),
            }}else{None};
    finish(work.token,result,data);true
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
fn finish(token:u64,result:Option<u64>,data:alloc::vec::Vec<u8>){
    let Some(cur)=sched::live::current()else{return;};
    let waker={let mut entries=GUI.lock();let Some(e)=entries.iter_mut().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))else{return;};
        e.sent.finish_with(cur.tid as u64,token,result,data).and_then(|reply|reply.waker())};
    // The settled reply wakes its sender's queue, in whichever process.
    if let Some(waker)=waker{waker.wake_all();}super::super::paint_callbacks::reap_retired_current();
}
/// Wait for one reply, servicing incoming sends meanwhile; 0 when the reply
/// was cancelled. The wait loop's contract, driven directly by its tests.
/// # C: O(sends) per wake plus the procedures; # Sleeps: yes
#[cfg(test)]
pub(crate) fn wait_reply(reply:Arc<Reply>)->u64{wait_until(reply,Wait::default()).unwrap_or(0)}
/// Classes a waited send's sender answers to: its reply, and sent work
/// unless the send blocks. # C: O(1)
fn reply_classes(how:Wait)->u32{
    use ipc::win32_window::{QS_SENDMESSAGE,QS_SMRESULT};
    QS_SMRESULT|if how.block{0}else{QS_SENDMESSAGE}
}
/// Wait for one reply as `how` says: running this thread's own incoming
/// sends meanwhile unless it blocks, and giving up at its deadline. A reply
/// given up on is cancelled, so a later answer is dropped. # Sleeps: yes
fn wait_until(reply:Arc<Reply>,how:Wait)->Result<u64,Failed>{
    let Some(cur)=sched::live::current()else{return Err(Failed::Refused);};
    let wait={let entries=GUI.lock();let Some(e)=entries.iter().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))else{return Err(Failed::Refused);};
        let own=e.windows.lock().queue_wait(cur.tid as u64,reply_classes(how),reply_classes(how));own};
    loop{
        if let Some(value)=reply.outcome(){return value.map_err(|()|Failed::Refused);}
        if !how.block&&pump_current(){continue;}
        if how.deadline_ns!=0&&timekeeper::monotonic_ns()>=how.deadline_ns{
            reply.cancel();
            return match reply.outcome(){Some(Ok(value))=>Ok(value),_=>Err(Failed::Timeout)};
        }
        // SAFETY: wait_until retains owned reply/queue-list references and rechecks
        // completion plus canonical sent readiness without holding the GUI lock.
        unsafe{sched::live::wait_event_uninterruptible_until(&wait,how.deadline_ns,timekeeper::monotonic_ns,||reply.result().is_some()||(!how.block&&has_current()));}
    }
}
fn cancel(group:&Arc<sched::thread_group::ThreadGroup>,f:impl FnOnce(&mut Queue)->alloc::vec::Vec<Arc<sched::live::WaitList>>){
    let wakers={let mut entries=GUI.lock();let Some(e)=entries.iter_mut().find(|e|e.group.ptr_eq(&Arc::downgrade(group)))else{return;};f(&mut e.sent)};
    // Each cancelled reply wakes its sender's queue.
    for waker in wakers{waker.wake_all();}super::super::paint_callbacks::reap_retired_current();
}
/// After canonical thread revocation, outside GUI. # C: O(processes + sends)
pub(crate) fn cancel_thread(group:&Arc<sched::thread_group::ThreadGroup>,tid:u64){cancel(group,|q|q.cancel_thread(tid));}
/// Running work keeps a tombstone until its procedure returns. # C: O(processes + sends)
pub(crate) fn cancel_window(group:&Arc<sched::thread_group::ThreadGroup>,hwnd:u64){cancel(group,|q|q.cancel_window(hwnd));}
