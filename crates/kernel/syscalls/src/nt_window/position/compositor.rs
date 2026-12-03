//! Incoming display geometry: the display queues WM_WINE_DISPLAY_CONFIGURE
//! for the window's thread through the send owner, one pending per window
//! holding the latest report (`send::Queue::admit_display`); that thread plans it
//! (`plan`) against the geometry current when it runs and applies it as
//! display-origin (`live::apply_display_for_current`).
use ipc::win32_window::{WindowId,WindowManager,WindowRect};
use super::super::send;
use super::super::internal_message::{windowpos_bytes,WM_WINE_DISPLAY_CONFIGURE};
const NOSIZE:u32=0x0001;
const NOMOVE:u32=0x0002;
const NOZORDER:u32=0x0004;
const NOACTIVATE:u32=0x0010;

/// Queue callbacks without changing canonical geometry in the display worker.
/// Windows without a procedure retain the immediate geometry path.
/// Caller holds the GUI lock. # C: O(windows + queued sends)
pub(crate) fn queue_compositor(state:&mut WindowManager,sent:&mut send::Queue,id:WindowId,next:WindowRect)->bool {
    let Some(record)=state.get(id)else{return false;};
    if !display_owns_geometry(record.style){return true;}
    if record.wndproc==0{return state.configure_compositor_window(id,next).is_ok();}
    let owner=record.owner_tid;
    let Ok(next)=state.compositor_parent_space(id,next)else{return false;};
    let Some(width)=next.right.checked_sub(next.left).filter(|v|*v>=0)else{return false;};
    let Some(height)=next.bottom.checked_sub(next.top).filter(|v|*v>=0)else{return false;};
    let args=[id.raw() as u64,0,next.left as u32 as u64,next.top as u32 as u64,width as u64,height as u64,(NOZORDER|NOACTIVATE) as u64];
    sent.admit_display(owner,args[0],WM_WINE_DISPLAY_CONFIGURE,windowpos_bytes(&args))
}

/// Whether a display notification may set this window's geometry. A child
/// window is never the window manager's: only its application sizes or moves
/// it, so a notification about one only echoes a position the application
/// already published - possibly one it has since replaced, as when a combo
/// box and its integral-height list each correct the list's height. Adopting
/// such an echo reverts the newer position, the application re-applies it, and
/// the two alternate without end; every pass also rolls a dropped list back up.
/// # C: O(1)
pub(crate) fn display_owns_geometry(style:u32)->bool {
    use syscall::nt_compositor::managed::{WS_CHILD,WS_POPUP};
    style&(WS_CHILD|WS_POPUP)!=WS_CHILD
}

/// Compare at consumption, after preceding queued positions have committed. # C: O(1)
pub(super) fn plan(args:&mut [u64;7],old:WindowRect)->bool {
    let (Some(right),Some(bottom))=((args[2] as i32).checked_add(args[4] as i32),(args[3] as i32).checked_add(args[5] as i32))else{return false;};
    let next=WindowRect{left:args[2] as i32,top:args[3] as i32,right,bottom};
    let mut flags=NOZORDER|NOACTIVATE;
    if (old.left,old.top)==(next.left,next.top){flags|=NOMOVE;}
    if (old.right as i64-old.left as i64,old.bottom as i64-old.top as i64)==(next.right as i64-next.left as i64,next.bottom as i64-next.top as i64){flags|=NOSIZE;}
    if flags&(NOMOVE|NOSIZE)==NOMOVE|NOSIZE{return false;}
    args[6]=flags as u64;true
}
