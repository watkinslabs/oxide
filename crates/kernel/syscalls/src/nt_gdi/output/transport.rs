//! A drawing submission is handed over, not transacted with the desktop.
const STATUS_SUCCESS:u64=0;
const STATUS_INVALID_PARAMETER:u64=0xc000000d;

/// Hand one frame to the desktop and return. The reference resets a window
/// surface's accumulated bounds when its driver accepts the flush, not when
/// the display server answers for it: a paint that waits for that answer
/// stops the application for a round trip it has no use for, and the answer
/// arrives long after the pixels the next paint already wants to replace.
/// A full queue is not an answer: the transport waits for the desktop to free
/// room (`nt_compositor::submit_current`), as a surface flush waits for a free
/// buffer, so the frame is never dropped for being behind.
/// # C: bounded queue lookup + room wait; # Sleeps: on a full queue
/// # Ctx: no GUI/GDI/transport lock held
pub(crate) fn submit_frame(frame:Result<syscall::nt_compositor::Record,u64>)->u64{
    let frame=match frame{Ok(frame)=>frame,Err(status)=>return status};
    let start=crate::nt_gdi_frame_trace::now();
    match crate::nt_compositor::submit_current(frame.header.opcode,frame.header.hwnd,frame.payload){
        Ok(sequence)=>{crate::nt_gdi_frame_trace::enqueued(start,sequence);STATUS_SUCCESS},
        // The null display driver's surface flush shows nothing and succeeds.
        Err(error) if error.null_driver()=>STATUS_SUCCESS,
        // An ended connection, a fatal signal, or a record that cannot be encoded.
        Err(_)=>STATUS_INVALID_PARAMETER,
    }
}
