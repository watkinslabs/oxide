//! Dirty backing publication boundary; canonical generation ownership remains IPC, 31fk§9.
use alloc::vec::Vec;
use syscall::nt_compositor::Record;
use ipc::win32_gdi::{GdiManager,OutputToken};
const BUSY_IDLE_GRACE_NS:u64=50_000_000;

/// Per-process flush owner: the busy-grace clock, a display repaint request,
/// and the windows that have sent output since their paint burst last ended.
#[derive(Clone,Debug,Default)]
pub(crate) struct OutputPump { last_idle_ns:u64, requested:bool, owed:Vec<u32> }
impl OutputPump {
    /// A frame for `hwnd` reached the transport; its burst owes a commit.
    /// Allocation failure leaves it uncommitted: the display then shows the
    /// window once its frames cover all of it. # C: O(owed windows)
    pub(crate) fn sent(&mut self,hwnd:u32){
        if self.owed.contains(&hwnd)||self.owed.try_reserve(1).is_err(){return;}
        self.owed.push(hwnd);
    }
    /// The idle flush ends every burst: the windows owed a commit. # C: O(1)
    pub(crate) fn take_owed(&mut self)->Vec<u32>{core::mem::take(&mut self.owed)}
    /// Commits the transport refused stay owed to the next idle flush. # C: O(owed windows)
    pub(crate) fn restore_owed(&mut self,hwnds:Vec<u32>){for hwnd in hwnds{self.sent(hwnd);}}
    /// Caller holds the existing process GDI owner lock. # C: O(1)
    pub(crate) fn allow(&mut self,idle:bool,now_ns:u64)->bool{
        if idle{self.last_idle_ns=now_ns;self.requested=false;return true;}
        if self.requested{self.requested=false;return true;}
        now_ns.saturating_sub(self.last_idle_ns)>=BUSY_IDLE_GRACE_NS
    }
    /// The display asked for these pixels rather than the application choosing
    /// to draw them, so the window is short of what is already on screen until
    /// they are sent. The grace period batches an application's own burst of
    /// paints and must not hold a repaint the display is waiting for.
    /// # C: O(1)
    pub(crate) fn request(&mut self){self.requested=true;}
}

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub(crate) enum FlushOutcome { Clean, Presented, Retry }

#[must_use = "captured output should be submitted; dropping leaves canonical output pending"]
pub(crate) struct PreparedFrame { pub token:OutputToken,pub record:Record }
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub(crate) enum PrepareError { Invalid, Busy, Capture, Settled }

/// Explicit paint requests publication even for unchanged zero pixels. # C: O(DCs + frame pixels)
pub(crate) fn prepare_explicit(state:&mut GdiManager,hwnd:u32,dc:u32)->Result<PreparedFrame,PrepareError>{
    let token=state.request_output(hwnd,dc).map_err(|_|PrepareError::Invalid)?;
    let record=snapshot(state,token).map_err(|_|PrepareError::Capture)?;
    Ok(PreparedFrame{token,record})
}

/// Caller holds GDI continuously from pixel capture through output demand. No second frame allocation.
/// # C: O(windows + DCs + frame validation)
#[allow(dead_code)] // KI-0708: unwired capture/publish pipeline
pub(crate) fn reserve_captured(state:&mut GdiManager,hwnd:u32,dc:u32,record:Record)->Result<PreparedFrame,PrepareError>{
    if record.header.hwnd!=u64::from(hwnd)||record.header.opcode!=syscall::nt_compositor::Opcode::Frame
        ||record.validate().is_err()||state.window_dc(hwnd)!=Some(dc){return Err(PrepareError::Invalid);}
    let (width,height,_)=state.surface(dc).ok_or(PrepareError::Invalid)?;
    let word=|offset|u32::from_le_bytes(record.payload[offset..offset+4].try_into().unwrap());
    if word(0)!=width as u32||word(4)!=height as u32{return Err(PrepareError::Invalid);}
    let token=state.request_output(hwnd,dc).map_err(|_|PrepareError::Invalid)?;
    Ok(PreparedFrame{token,record})
}

/// Acquire ownership only at submission. A stale capture is replaced, never uploaded over newer pixels.
/// # C: O(DCs + frame pixels on generation change)
pub(crate) fn reserve_prepared(state:&mut GdiManager,prepared:PreparedFrame)->Result<PreparedFrame,PrepareError>{
    if state.window_dc(prepared.token.hwnd)!=Some(prepared.token.dc){return Err(PrepareError::Invalid);}
    if !state.surface(prepared.token.dc).is_some_and(|(w,h,_)|w>0&&h>0){return Err(PrepareError::Invalid);}
    let current=state.pending_output(prepared.token.hwnd,prepared.token.dc).ok_or(PrepareError::Settled)?;
    if current!=prepared.token{
        return match reserve_snapshot(state,current).map_err(|_|PrepareError::Capture)?{
            Some((token,record))=>Ok(PreparedFrame{token,record}),None=>Err(PrepareError::Busy),
        };
    }
    if !state.reserve_output(current){return Err(PrepareError::Busy);}
    Ok(prepared)
}

/// Frames of the window the transport had not started are taken back before
/// its next capture (`nt_compositor::Queue::withdraw_frames`); their coverage
/// rejoins the pending bounds here, so the one frame that replaces them is
/// cut from the current pixels and covers everything they would have.
/// # C: O(windows + DCs)
pub(crate) fn reclaim_withdrawn(state:&mut GdiManager,hwnd:u32,dc:u32,withdrawn:Option<syscall::nt_compositor::Damage>){
    let Some(d)=withdrawn else{return;};
    let _=state.reclaim_output(hwnd,dc,ipc::win32_gdi::Rect{left:d.left,top:d.top,right:d.right,bottom:d.bottom});
}

/// The pump's capture of one window: what `withdrawn` gave back joins the
/// pending output, which is then reserved and serialised from the current
/// pixels. Caller holds the GDI owner lock. # C: O(DCs + frame pixels)
pub(crate) fn capture_replacing(state:&mut GdiManager,hwnd:u32,dc:u32,withdrawn:Option<syscall::nt_compositor::Damage>)
    ->Result<Option<(OutputToken,Record)>,()>{
    reclaim_withdrawn(state,hwnd,dc,withdrawn);
    let Some(current)=state.pending_output(hwnd,dc)else{return Ok(None);};
    reserve_snapshot(state,current)
}

/// Exactly one finish accompanies each submitted reservation, including transport failure.
/// # C: transport + completion cost
pub(crate) fn publish_prepared(prepared:PreparedFrame,publish:impl FnOnce(Record)->u64,
    finish:impl FnOnce(OutputToken,bool))->u64{
    let status=publish(prepared.record);finish(prepared.token,status==0);status
}

/// Caller owns canonical capture/reservation lock; only owned bytes escape. # C: O(DCs + frame pixels)
pub(crate) fn snapshot(state:&GdiManager,token:OutputToken)->Result<Record,()>{
    if state.pending_output(token.hwnd,token.dc)!=Some(token){return Err(());}
    let (width,height,pixels)=state.surface(token.dc).ok_or(())?;
    let d=token.damage;
    let start=crate::nt_gdi_frame_trace::now();
    let record=crate::nt_gdi_frame::snapshot_display(token.hwnd,1,width,height,pixels,
        syscall::nt_compositor::Damage{left:d.left,top:d.top,right:d.right,bottom:d.bottom},state.output_gamma()).map_err(|_|())?;
    crate::nt_gdi_frame_trace::serialised(start,record.payload.len());
    Ok(record)
}

/// Reservation and serialization share one owner lock; allocation failure releases reservation.
/// # C: O(DCs + frame pixels)
pub(crate) fn reserve_snapshot(state:&mut GdiManager,token:OutputToken)->Result<Option<(OutputToken,Record)>,()>{
    if !state.reserve_output(token){return Ok(None);}
    match snapshot(state,token){Ok(frame)=>Ok(Some((token,frame))),Err(())=>{state.finish_output(token,false);Err(())}}
}

/// Closures acquire owner locks individually; publication owns its frame and holds none.
/// Capture must cancel its reservation on serialization failure. # C: capture + transport + completion cost
pub(crate) fn flush_one<T,E>(capture:impl FnOnce()->Result<Option<(T,Record)>,E>,
    publish:impl FnOnce(Record)->bool,complete:impl FnOnce(T,bool))->Result<FlushOutcome,E>{
    let Some((ticket,frame))=capture()? else{return Ok(FlushOutcome::Clean);};
    let presented=publish(frame);
    complete(ticket,presented);
    Ok(if presented{FlushOutcome::Presented}else{FlushOutcome::Retry})
}

/// The record ending one window's paint burst. # C: O(1)
pub(crate) fn commit_record(hwnd:u32)->Result<Record,syscall::nt_compositor::Error>{
    Record::new(syscall::nt_compositor::Opcode::Commit,1,u64::from(hwnd),Vec::new())
}

/// After an idle pass has published its frames, end each owed window's burst
/// with a commit, after every frame it sent. A destroyed window owes nothing;
/// a refused commit is returned to stay owed. Only the idle pass commits: a
/// busy flush is a burst still being painted. # C: O(owed windows + transport)
pub(crate) fn commit_owed(idle:bool,owed:Vec<u32>,mut alive:impl FnMut(u32)->bool,mut publish:impl FnMut(Record)->bool)->Vec<u32>{
    if !idle{return owed;}
    owed.into_iter().filter(|hwnd|alive(*hwnd)&&!commit_record(*hwnd).is_ok_and(|record|publish(record))).collect()
}

#[cfg(target_os="oxide-kernel")]
#[path="output/transport.rs"]
mod transport;
#[cfg(target_os="oxide-kernel")]
#[path="output/kernel.rs"]
mod kernel;
#[cfg(target_os="oxide-kernel")]
pub(crate) use kernel::{flush_pending_for_current,request_output_for_group,submit_prepared_for_current};

#[cfg(test)]
#[path="output/tests/boundary.rs"]
mod tests;

#[cfg(test)]
#[path="output/tests/commit.rs"]
mod commit_tests;

#[cfg(test)]
#[path="output/tests/supersede.rs"]
mod supersede_tests;
