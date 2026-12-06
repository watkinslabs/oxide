//! Shared send/position completion; values never encode pending state.
use alloc::{sync::Arc,vec::Vec};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU8,AtomicU64,Ordering};
const PENDING:u8=0;
const WRITING:u8=1;
const COMPLETE:u8=2;
const CANCELLED:u8=3;
/// `data` is the reply record of a send to another process: written once by
/// the completing thread inside the WRITING state, read only by the waiting
/// sender after it observes COMPLETE. `waker` is the sender's wait list when
/// the receiver runs in another process and wakes another list.
pub(crate) struct Reply {state:AtomicU8,value:AtomicU64,data:UnsafeCell<Vec<u8>>,waker:Option<Arc<sched::live::WaitList>>}
// SAFETY: Reply::data is only written by the one thread that wins the
// PENDING->WRITING exchange and only read after COMPLETE is observed with
// Acquire ordering, so no access to it is ever concurrent.
unsafe impl Sync for Reply {}
// SAFETY: every Reply field is owned data or an Arc of a Sync wait list; the
// UnsafeCell holds a Vec, which may move between threads.
unsafe impl Send for Reply {}
impl Reply {
    /// # C: O(1)
    pub(crate) fn new()->Self{Self{state:AtomicU8::new(PENDING),value:AtomicU64::new(0),data:UnsafeCell::new(Vec::new()),waker:None}}
    /// A reply whose sender waits on `waker`, another process's list. # C: O(1)
    pub(crate) fn with_waker(waker:Arc<sched::live::WaitList>)->Self{Self{waker:Some(waker),..Self::new()}}
    /// The sender's list to wake when this reply settles in another process. # C: O(1)
    pub(crate) fn waker(&self)->Option<Arc<sched::live::WaitList>>{self.waker.clone()}
    /// # C: O(1)
    pub(crate) fn result(&self)->Option<u64>{self.outcome().map(|r|r.unwrap_or(0))}
    /// # C: O(1)
    pub(crate) fn outcome(&self)->Option<Result<u64,()>>{match self.state.load(Ordering::Acquire){COMPLETE=>Some(Ok(self.value.load(Ordering::Relaxed))),CANCELLED=>Some(Err(())),_=>None}}
    /// Single assignment publishes all 64 result bits. # C: O(1)
    pub(crate) fn complete(&self,value:u64){self.complete_with(value,Vec::new());}
    /// Single assignment of the result and the reply record. # C: O(1)
    pub(crate) fn complete_with(&self,value:u64,data:Vec<u8>){
        if self.state.compare_exchange(PENDING,WRITING,Ordering::AcqRel,Ordering::Acquire).is_ok(){
            // SAFETY: complete_with won PENDING->WRITING, so this thread is
            // the only writer and no reader runs until COMPLETE is published.
            unsafe{*self.data.get()=data;}
            self.value.store(value,Ordering::Relaxed);self.state.store(COMPLETE,Ordering::Release);
        }
    }
    /// The reply record, once: only the one waiting sender calls this, after
    /// observing a completed outcome. Empty otherwise. # C: O(1)
    pub(crate) fn take_data(&self)->Vec<u8>{
        if self.state.load(Ordering::Acquire)!=COMPLETE{return Vec::new();}
        // SAFETY: take_data runs after COMPLETE was observed (Acquire), when
        // the writer has finished, and only on the one sender waiting on it.
        unsafe{core::mem::take(&mut *self.data.get())}
    }
    /// # C: O(1)
    pub(crate) fn cancel(&self){let _=self.state.compare_exchange(PENDING,CANCELLED,Ordering::AcqRel,Ordering::Acquire);}
}
