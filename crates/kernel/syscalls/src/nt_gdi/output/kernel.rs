// One bounded process-output pass; GUI/GDI locks never cross transport waits.
use super::{capture_replacing,commit_owed,flush_one,reclaim_withdrawn,reserve_prepared,PrepareError,PreparedFrame,publish_prepared};
use super::super::{GDI,Arc,STATUS_SUCCESS};
use super::transport::submit_frame;
const STATUS_PENDING:u64=0x103;

/// Call after releasing GDI; explicit paint and pump share the same reservation owner.
/// # C: transport + process/DC lookup
pub(crate) fn submit_prepared_for_current(prepared:Result<PreparedFrame,u64>)->u64{
    let prepared=match prepared{Ok(prepared)=>prepared,Err(status)=>return status};
    let Some(current)=sched::live::current()else{return super::super::STATUS_INVALID_HANDLE;};
    let group=Arc::downgrade(&current.thread_group);
    // Taken back outside GDI: the transport lock never nests in it.
    let withdrawn=crate::nt_compositor::withdraw_frames_current(u64::from(prepared.token.hwnd));
    let prepared={
        let mut entries=GDI.lock();
        let Some(entry)=entries.iter_mut().find(|entry|entry.group.ptr_eq(&group))else{return super::super::STATUS_INVALID_HANDLE;};
        reclaim_withdrawn(&mut entry.state,prepared.token.hwnd,prepared.token.dc,withdrawn);
        match reserve_prepared(&mut entry.state,prepared){Ok(prepared)=>prepared,
            Err(PrepareError::Settled)=>return STATUS_SUCCESS,
            Err(PrepareError::Busy)=>return STATUS_PENDING,Err(_)=>return super::super::STATUS_INVALID_HANDLE}
    };
    let mut retained=false;
    let status=publish_prepared(prepared,|frame|submit_frame(Ok(frame)),|token,presented|{
        let mut entries=GDI.lock();
        if let Some(entry)=entries.iter_mut().find(|entry|entry.group.ptr_eq(&group)){
            entry.state.finish_output(token,presented);
            if presented{entry.output_pump.sent(token.hwnd);}
            retained=entry.state.pending_output(token.hwnd,token.dc).is_some();
        }
    });
    if status!=STATUS_SUCCESS&&retained{STATUS_PENDING}else{status}
}

/// The display asked for pixels of a window this process owns, so the next
/// flush publishes rather than waiting out the grace period that batches an
/// application's own paints. Caller holds no GDI lock. # C: O(processes)
pub(crate) fn request_output_for_group(group:&Arc<sched::thread_group::ThreadGroup>){
    let weak=Arc::downgrade(group);
    let mut entries=GDI.lock();
    if let Some(entry)=entries.iter_mut().find(|entry|entry.group.ptr_eq(&weak)){entry.output_pump.request();}
}

/// Main calls outside GUI/client locks before message-pump blocking. # C: O(windows + dirty frame pixels + transport)
pub(crate) fn flush_pending_for_current(idle:bool){
    let Some(current)=sched::live::current().filter(|task|task.is_nt_personality())else{return;};
    let group=Arc::downgrade(&current.thread_group);
    let candidates={
        let mut entries=GDI.lock();
        let Some(entry)=entries.iter_mut().find(|entry|entry.group.ptr_eq(&group))else{return;};
        if !entry.output_pump.allow(idle,timekeeper::monotonic_ns()){return;}
        entry.state.pending_outputs().unwrap_or_default()
    };
    for candidate in candidates{
        // Window liveness belongs to GUI; hidden windows retain frames without mapping.
        if crate::nt_window::window_rect_for_current(candidate.hwnd).is_none(){continue;}
        // A frame of this window still waiting for the socket is replaced,
        // not followed: the capture below carries its coverage.
        let withdrawn=crate::nt_compositor::withdraw_frames_current(u64::from(candidate.hwnd));
        let _=flush_one(||{
            let mut entries=GDI.lock();
            let Some(entry)=entries.iter_mut().find(|entry|entry.group.ptr_eq(&group))else{return Ok::<_,()>(None);};
            capture_replacing(&mut entry.state,candidate.hwnd,candidate.dc,withdrawn)
        },|frame|{
            let sent=submit_frame(Ok(frame))==STATUS_SUCCESS;
            // Pixels reach the desktop from the flush, not from the paint that
            // drew them: the milestone belongs where the frame is handed over.
            if sent{crate::nt_milestone::paint_present();}
            sent
        },|token,presented|{
            let mut entries=GDI.lock();
            if let Some(entry)=entries.iter_mut().find(|entry|entry.group.ptr_eq(&group)){
                entry.state.finish_output(token,presented);
                if presented{entry.output_pump.sent(token.hwnd);}
            }
        });
    }
    if !idle{return;}
    // The thread is going idle: its paint burst is over, and every window it
    // sent output for is now a complete picture on the display's side.
    let owed={
        let mut entries=GDI.lock();
        let Some(entry)=entries.iter_mut().find(|entry|entry.group.ptr_eq(&group))else{return;};
        entry.output_pump.take_owed()
    };
    let refused=commit_owed(idle,owed,|hwnd|crate::nt_window::window_rect_for_current(hwnd).is_some(),|record|submit_frame(Ok(record))==STATUS_SUCCESS);
    if refused.is_empty(){return;}
    let mut entries=GDI.lock();
    if let Some(entry)=entries.iter_mut().find(|entry|entry.group.ptr_eq(&group)){entry.output_pump.restore_owed(refused);}
}
