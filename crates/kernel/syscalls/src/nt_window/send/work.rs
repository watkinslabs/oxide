//! One bounded inbox including active callbacks; HWND semantics remain in WindowManager.
use alloc::{sync::Arc,vec::Vec};
#[path="reply.rs"] mod reply;
pub(crate) use reply::Reply;
const LIMIT:usize=64;
/// The largest record a send owns: a `WINDOWPOS`.
pub(crate) const RECORD_BYTES:usize=40;
/// Sender of work the display queued: no thread waits on its reply.
const DISPLAY:u64=0;
/// `record`, when present, is the lParam record the send owns; the receiver
/// is handed a kernel record in place of `lparam`.
#[derive(Clone,Copy)]
pub(super) struct Message {pub hwnd:u64,pub message:u32,pub wparam:u64,pub lparam:u64,pub record:Option<[u8;RECORD_BYTES]>}
pub(super) struct Event {pub hook:ipc::win32_hook::Hook,pub thread:u32,pub time:u32,pub cancel_on_destroy:bool}
/// `packed`, when present, is a send from another process: the lParam is the
/// record it carries and the reply goes back through `reply`'s record.
/// `foreign`: the sender runs in another process.
#[derive(Clone)]
pub(super) struct Work {pub token:u64,pub sender:u64,pub target:u64,pub message:Message,pub event:Option<Arc<Event>>,pub reply:Arc<Reply>,
    pub packed:Option<Arc<Packed>>,pub foreign:bool,active:bool,cancelled:bool}
/// The record a send from another process carries: the packed lParam the
/// receiving callback takes (`winproc::cross`), its reply bound, a large
/// payload placed apart, and the sender's encoding.
pub(crate) struct Packed {pub bytes:Vec<u8>,pub reply:usize,pub extra:Option<Vec<u8>>,pub ansi:bool}
// Per-recipient status shares the existing sent-owner thread lifetime records.
struct Thread {tid:u64,changed:bool,exiting:bool}
/// `signalled`: threads given work since their queues were last signalled.
pub(crate) struct Queue {next:u64,work:Vec<Work>,threads:Vec<Thread>,signalled:Vec<u64>}
impl Queue {
    /// # C: O(1)
    pub(crate) fn new()->Self{Self{next:1,work:Vec::new(),threads:Vec::new(),signalled:Vec::new()}}
    /// Whether work arrived for a thread whose queue is not yet signalled. # C: O(1)
    pub(crate) fn has_signalled(&self)->bool{!self.signalled.is_empty()}
    /// Signal the sent-work class on each thread given work since the last
    /// call, on `state`, the desktop window state holding the threads'
    /// queues. Caller holds the GUI lock. # C: O(N_signalled * N_queues)
    pub(crate) fn signal_into(&mut self,state:&mut ipc::win32_window::WindowManager){
        for tid in self.signalled.drain(..){state.signal_queue(tid,ipc::win32_window::QS_SENDMESSAGE);}
    }
    /// GUI-locked readiness; takes no additional lock. # C: O(sends)
    pub(crate) fn has_for_tid(&self,tid:u64)->bool{self.work.iter().any(|w|w.target==tid&&!w.active)}
    /// Report queued sent work and clear only the requested changed class. # C: O(N_work + N_changed)
    pub(crate) fn queue_status(&mut self,tid:u64,flags:u32)->u32{
        use ipc::win32_window::queue_status::{QS_SENDMESSAGE,queue_status_result};
        let wake=if self.has_for_tid(tid){QS_SENDMESSAGE}else{0};
        let changed=if self.threads.iter().any(|thread|thread.tid==tid&&thread.changed){QS_SENDMESSAGE}else{0};
        if flags&QS_SENDMESSAGE!=0{self.threads.retain_mut(|thread|{if thread.tid==tid{thread.changed=false;}thread.changed||thread.exiting});}
        queue_status_result(changed,wake,flags)
    }
    fn clear_drained(&mut self){
        self.threads.retain_mut(|thread|{
            if !self.work.iter().any(|work|work.target==thread.tid&&!work.active){thread.changed=false;}
            thread.changed||thread.exiting
        });
    }
    /// A retiring sender cannot free resources used by a surviving recipient callback.
    /// # C: O(sends); caller holds canonical GUI ownership
    pub(crate) fn has_foreign_active(&self,sender:u64,hwnd:u64)->bool{
        self.work.iter().any(|w|w.event.is_none()&&w.sender==sender&&w.target!=sender&&w.message.hwnd==hwnd&&w.active)
    }
    /// Announce that one thread is exiting; sends to it stop being admitted.
    /// # C: O(N_exiting)
    pub(crate) fn mark_exiting(&mut self,tid:u64){
        if let Some(thread)=self.threads.iter_mut().find(|thread|thread.tid==tid){thread.exiting=true;return;}
        if self.threads.try_reserve(1).is_err(){return;}
        self.threads.push(Thread{tid,changed:false,exiting:true});
    }
    /// Queue one send for `target` that no thread waits on; refused for a
    /// retiring target or a full inbox. # C: O(N_threads)
    pub(super) fn admit(&mut self,sender:u64,target:u64,message:Message)->Option<(u64,Arc<Reply>)>{
        self.admit_with(sender,target,message,Reply::new(),None,false)
    }
    /// Queue one send thread `sender` of this process waits on: its reply
    /// wakes `waker`, the sender's queue list. # C: O(N_threads)
    pub(super) fn admit_waited(&mut self,sender:u64,target:u64,message:Message,waker:Arc<sched::live::WaitList>)->Option<(u64,Arc<Reply>)>{
        self.admit_with(sender,target,message,Reply::with_waker(waker),None,false)
    }
    /// Queue one send another process's thread `sender` waits on: its reply
    /// wakes `waker`, the sender's queue list, and carries `packed`'s reply
    /// record back. # C: O(N_threads)
    pub(super) fn admit_foreign(&mut self,sender:u64,target:u64,message:Message,packed:Option<Packed>,
        waker:Arc<sched::live::WaitList>)->Option<(u64,Arc<Reply>)>{
        let packed=match packed{Some(packed)=>Some(Arc::new(packed)),None=>None};
        self.admit_with(sender,target,message,Reply::with_waker(waker),packed,true)
    }
    fn admit_with(&mut self,sender:u64,target:u64,message:Message,reply:Reply,packed:Option<Arc<Packed>>,foreign:bool)->Option<(u64,Arc<Reply>)>{
        let thread=self.threads.iter().position(|thread|thread.tid==target);
        if thread.is_some_and(|index|self.threads[index].exiting){return None;}
        let next=self.next.checked_add(1)?;
        if thread.is_none()&&self.threads.try_reserve(1).is_err(){return None;}
        if self.work.len()>=LIMIT||self.work.try_reserve(1).is_err(){return None;}
        if !self.signalled.contains(&target)&&self.signalled.try_reserve(1).is_err(){return None;}
        let reply=Arc::new(reply);let token=self.next;self.next=next;
        self.work.push(Work{token,sender,target,message,event:None,reply:reply.clone(),packed,foreign,active:false,cancelled:false});
        if !self.signalled.contains(&target){self.signalled.push(target);}
        if let Some(index)=thread{self.threads[index].changed=true;}
        else{self.threads.push(Thread{tid:target,changed:true,exiting:false});}Some((token,reply))
    }
    /// Queue a copied event without waiting for its announcing thread. # C: O(N_work + allocation)
    pub(super) fn admit_event(&mut self,target:u64,message:Message,event:Event)->Option<u64>{
        let (token,_)=self.admit(event.thread as u64,target,message)?;
        self.work.last_mut()?.event=Some(Arc::new(event));Some(token)
    }
    /// Queue display-driver work for the window's thread; nothing waits on it.
    /// A display reports state, not a history: while the same notification
    /// for the window still waits unstarted, the newer record replaces its
    /// record in place, so the thread applies only the latest state once and
    /// a burst of notifications neither runs once per event nor fills the
    /// inbox. Caller holds the GUI lock. # C: O(N_work + N_threads)
    pub(crate) fn admit_display(&mut self,target:u64,hwnd:u64,message:u32,record:[u8;RECORD_BYTES])->bool{
        if let Some(w)=self.work.iter_mut().find(|w|w.sender==DISPLAY&&w.target==target&&!w.active&&w.event.is_none()
            &&w.message.hwnd==hwnd&&w.message.message==message&&w.message.record.is_some()){w.message.record=Some(record);return true;}
        self.admit(DISPLAY,target,Message{hwnd,message,wparam:0,lparam:0,record:Some(record)}).is_some()
    }
    /// Queue work no thread of this process waits on: a display driver
    /// message or another process's notification. Caller holds the GUI lock.
    /// # C: O(N_threads)
    pub(crate) fn admit_unwaited(&mut self,target:u64,hwnd:u64,message:u32,wparam:u64,lparam:u64)->bool{
        self.admit(DISPLAY,target,Message{hwnd,message,wparam,lparam,record:None}).is_some()
    }
    /// Queued work for `tid`, oldest first: `(hwnd, message, wparam, lparam)`.
    #[cfg(test)]
    pub(crate) fn queued(&self,tid:u64)->Vec<(u64,u32,u64,u64)>{
        self.work.iter().filter(|w|w.target==tid&&!w.active).map(|w|(w.message.hwnd,w.message.message,w.message.wparam,w.message.lparam)).collect()
    }
    /// The send this thread is currently receiving, as the in-send-message
    /// thread-state class describes it. # C: O(sends)
    pub(crate) fn received_send(&self,tid:u64)->Option<ipc::win32_window::ReceivedSend>{
        self.work.iter().find(|w|w.target==tid&&w.active&&w.event.is_none()&&w.sender!=DISPLAY).map(|w|ipc::win32_window::ReceivedSend{
            inter_thread:w.sender!=w.target,replied:matches!(w.reply.outcome(),Some(Ok(_)))})
    }
    /// The reply of the message this thread is currently receiving. # C: O(sends)
    #[cfg(any(test, target_os = "oxide-kernel"))]
    pub(crate) fn active_reply(&self,tid:u64)->Option<Arc<Reply>>{
        self.work.iter().find(|w|w.target==tid&&w.active&&w.event.is_none()).map(|w|Arc::clone(&w.reply))
    }
    /// Mark the oldest queued work for `tid` (or exactly `token`) as running. # C: O(sends)
    pub(super) fn start(&mut self,tid:u64,token:Option<u64>)->Option<Work>{
        let w=self.work.iter_mut().find(|w|w.target==tid&&!w.active&&token.is_none_or(|t|w.token==t))?;
        w.active=true;let work=w.clone();self.clear_drained();Some(work)
    }
    /// Retire running work; a cancelled tombstone or a `None` result cancels the reply. # C: O(sends)
    #[cfg(test)]
    pub(super) fn finish(&mut self,tid:u64,token:u64,result:Option<u64>)->Option<Arc<Reply>>{self.finish_with(tid,token,result,Vec::new())}
    /// `finish` with the reply record of a send from another process. # C: O(sends)
    pub(super) fn finish_with(&mut self,tid:u64,token:u64,result:Option<u64>,data:Vec<u8>)->Option<Arc<Reply>>{
        let i=self.work.iter().position(|w|w.target==tid&&w.token==token&&w.active)?;
        let w=self.work.remove(i);if let Some(result)=result.filter(|_|!w.cancelled){w.reply.complete_with(result,data);}else{w.reply.cancel();}Some(w.reply)
    }
    /// Cancel `w`'s reply, keeping the waiting sender's queue list. # C: O(1)
    fn cancel_reply(w:&Work,wakers:&mut Vec<Arc<sched::live::WaitList>>){
        w.reply.cancel();
        if let Some(waker)=w.reply.waker(){if wakers.try_reserve(1).is_ok(){wakers.push(waker);}}
    }
    /// Answers the queue lists of the senders whose replies it cancelled.
    pub(super) fn cancel_thread(&mut self,tid:u64)->Vec<Arc<sched::live::WaitList>>{
        let mut wakers=Vec::new();
        self.threads.retain(|thread|thread.tid!=tid);
        self.work.retain_mut(|w|{
            if w.target==tid{Self::cancel_reply(w,&mut wakers);return false;}
            if w.sender==tid&&w.event.is_none(){if w.active{w.cancelled=true;return true;}w.reply.cancel();return false;}true
        });self.clear_drained();wakers
    }
    /// Answers the queue lists of the senders whose replies it cancelled.
    pub(super) fn cancel_window(&mut self,hwnd:u64)->Vec<Arc<sched::live::WaitList>>{
        let mut wakers=Vec::new();
        self.work.retain_mut(|w|{if w.message.hwnd!=hwnd||w.event.as_ref().is_some_and(|event|!event.cancel_on_destroy){return true;}if w.active{w.cancelled=true;true}else{Self::cancel_reply(w,&mut wakers);false}});self.clear_drained();wakers
    }
}
#[cfg(test)]
#[path="tests/work.rs"]mod tests;

#[cfg(test)]
#[path="tests/status.rs"]mod status_tests;

#[cfg(test)]
#[path="tests/signal.rs"]mod signal_tests;
