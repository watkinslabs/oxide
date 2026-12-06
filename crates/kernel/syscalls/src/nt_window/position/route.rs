//! SetWindowPos on another thread's window travels as WM_WINE_SETWINDOWPOS
//! through the send owner, its `WINDOWPOS` owned by the send; with
//! SWP_ASYNCWINDOWPOS it is a notify nothing waits on. The window's thread
//! runs it through the internal-message owner.
use alloc::sync::Arc;
use super::super::{send,GUI};
use super::super::internal_message::{windowpos_bytes,WM_WINE_SETWINDOWPOS};
use ipc::win32_window::WindowId;
const ASYNCWINDOWPOS:u32=0x4000;
const _:()=assert!(super::super::internal_message::WINDOWPOS_BYTES==send::RECORD_BYTES);
/// `None` when the calling thread owns the window and runs the position
/// itself; otherwise the BOOL the send answered. # C: O(processes + windows) plus the send; # Sleeps: yes
pub(crate) fn route_for_current(args:&[u64;7])->Option<u64> {
    let cur=sched::live::current()?;
    if !cur.is_nt_personality(){return Some(0);}
    let Some(id)=u32::try_from(args[0]).ok().and_then(WindowId::from_raw)else{return Some(0);};
    let owner={
        let entries=GUI.lock();let Some(e)=entries.iter().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))else{return Some(0);};
        let Some(record)=e.windows.lock().get(id)else{return Some(0);};record.owner_tid
    };
    if owner==cur.tid as u64{return None;}
    let record=windowpos_bytes(args);
    Some(if args[6] as u32&ASYNCWINDOWPOS!=0{u64::from(send::notify_record_current(args[0],WM_WINE_SETWINDOWPOS,0,record))}
        else{send::send_record_current(args[0],WM_WINE_SETWINDOWPOS,0,record).unwrap_or(0)})
}
