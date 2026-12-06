//! Position transaction (`31fd`): WM_WINDOWPOSCHANGING, WM_NCCALCSIZE, the
//! commit and WM_WINDOWPOSCHANGED, straight-line on the window's own thread
//! through the synchronous window-procedure call. A window with no procedure
//! takes the default procedure's answer to each.
use super::layout::*;
use super::super::{GUI,bridge};
use super::super::winproc::{call_window_proc,CallKind,LParam,KERNEL_LPARAM};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64,Ordering};
use crate::nt_wine_window::position::{Context,Request,Order,plan_current};
use ipc::win32_window::{WindowId,WindowRect,WindowPosition,PositionOrder};
#[path="nccalc.rs"]mod nccalc;
const WM_WINDOWPOSCHANGING:u32=0x0046;
const WM_WINDOWPOSCHANGED:u32=0x0047;
const WM_NCCALCSIZE:u32=0x0083;
/// `WM_NCCALCSIZE` of a reposition carries the three-rectangle parameter block.
const NCCALCSIZE_VALID:u64=1;
const FRAMECHANGED:u32=0x0020;
const NOCLIENTSIZE:u32=0x0800;
const NOCLIENTMOVE:u32=0x1000;
const WS_EX_TOPMOST:u32=0x0008;
/// Nesting bound on transactions in flight per process.
const MAX_IN_FLIGHT:usize=64;
static NEXT_TOKEN:AtomicU64=AtomicU64::new(1);

/// A transaction in flight. Display-originated geometry is not echoed back to
/// the display unless the application changed it: in its own
/// WM_WINDOWPOSCHANGING answer, or by a nested position of the same window.
#[derive(Clone,Copy)]
pub(crate) struct InFlight {token:u64,hwnd:u64,compositor:bool}

/// Registration of one transaction; removed on every return path.
struct Registered(u64);
impl Drop for Registered {
    fn drop(&mut self){
        let Some(cur)=sched::live::current()else{return;};
        let mut entries=GUI.lock();
        if let Some(e)=entries.iter_mut().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group))){e.positions.retain(|p|p.token!=self.0);}
    }
}

/// One transaction's state between its steps.
struct Transaction {
    token:u64,request:Request,wndproc:u64,old:WindowRect,old_client:WindowRect,
    client:Option<WindowRect>,class_style:u32,valid:Option<[WindowRect;2]>,
}

/// Canonical process and HWND validation before a transient snapshot. # C: O(processes + windows)
pub(crate) fn position_context_for_current(hwnd:u64)->Option<Context> {
    let cur=sched::live::current()?;if !cur.is_nt_personality(){return None;}
    let id=WindowId::from_raw(u32::try_from(hwnd).ok()?)?;
    let entries=GUI.lock();let entry=entries.iter().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
    let record=entry.windows.lock().get(id)?;
    let value = Some(Context {rect:entry.windows.lock().rect(id)?,parent:record.parent.map(|id|id.raw() as u64),style:record.style,visible:record.is_visible()});
    value
}

/// SetWindowPos on a window of the calling thread; answers the BOOL.
/// # C: O(processes + windows + publication) plus the procedures; # Sleeps: yes
/// # Ctx: NT syscall work fn, no GUI lock held
pub(crate) fn position_apply_for_current(request:Request)->u64 {run(request,false)}

/// Display geometry run on the owning thread. # C: as `position_apply_for_current`
fn start_queued(request:Request,compositor:bool)->u64 {run(request,compositor)}

/// Run one display configure on the window's thread: an unchanged geometry
/// answers TRUE untouched, an invalid one FALSE. # C: as the position transaction; # Sleeps: yes
pub(crate) fn apply_display_for_current(args:[u64;7])->u64 {
    match prepare(args){Ok(request)=>start_queued(request,true),Err(result)=>result}
}

// The context snapshot and planning temporaries end before the callback chain
// begins; they must not occupy its stack frame.
#[inline(never)]
fn prepare(mut args:[u64;7])->Result<Request,u64>{
    let context=position_context_for_current(args[0]).ok_or(0u64)?;
    if !super::compositor::plan(&mut args,context.rect){return Err(1);}
    match crate::nt_wine_window::position::plan_current(&args){Err(())=>Err(0),Ok(None)=>Err(1),Ok(Some(request))=>Ok(request)}
}


/// Run one closure on the calling process's GUI entry. # C: O(processes)
fn with_entry<T>(f:impl FnOnce(&mut super::super::GuiEntry)->T)->Option<T> {
    let cur=sched::live::current()?;let mut entries=GUI.lock();
    let entry=entries.iter_mut().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;Some(f(entry))
}

/// Mark every transaction in flight on `hwnd` as no longer display-originated. # C: O(in flight)
fn demote(hwnd:u64){let _=with_entry(|e|for p in &mut e.positions{if p.hwnd==hwnd{p.compositor=false;}});}

fn compositor_origin(token:u64)->bool {
    with_entry(|e|e.positions.iter().any(|p|p.token==token&&p.compositor)).unwrap_or(false)
}

fn alive(hwnd:u64)->bool {
    let Some(id)=u32::try_from(hwnd).ok().and_then(WindowId::from_raw)else{return false;};
    let value = with_entry(|e|e.windows.lock().get(id).is_some()).unwrap_or(false);
    value
}

fn run(request:Request,compositor:bool)->u64 {
    let Some(cur)=sched::live::current() else{return 0;};if !cur.is_nt_personality(){return 0;}
    let Some(id)=u32::try_from(request.hwnd).ok().and_then(WindowId::from_raw) else{return 0;};
    let token=NEXT_TOKEN.fetch_add(1,Ordering::Relaxed);
    let snapshot=with_entry(|entry|{
        let record=entry.windows.lock().get(id)?;
        if record.owner_tid!=cur.tid as u64{return None;}
        let old=entry.windows.lock().rect(id)?;
        if entry.positions.len()>=MAX_IN_FLIGHT||entry.positions.try_reserve(1).is_err(){return None;}
        // A position of a window whose display-originated transaction is
        // still running makes that transaction's geometry the application's.
        for p in &mut entry.positions{if p.hwnd==request.hwnd{p.compositor=false;}}
        entry.positions.push(InFlight{token,hwnd:request.hwnd,compositor});
        Some((record.wndproc,old,record.client_rect.unwrap_or(old)))
    }).flatten();
    let Some((wndproc,old,old_client))=snapshot else{return 0;};
    super::dropdown_trace::show(b"show-request",request.hwnd,request.flags,compositor,request.rect);
    super::dropdown_trace::resize(request.hwnd,request.flags,compositor,old,request.rect);
    let _registered=Registered(token);
    let mut t=Transaction{token,request,wndproc,old,old_client,client:None,class_style:0,valid:None};
    if t.wndproc!=0&&t.request.flags&NOSENDCHANGING==0 {
        super::trace::position(b"request",&t.request,t.token,&t.old_client,0);
        let mut bytes=encode(t.request);
        let _=call_window_proc(t.request.hwnd,WM_WINDOWPOSCHANGING,0,LParam::Kernel(&mut bytes),CallKind::SENT);
        if !alive(t.request.hwnd){return 0;}
        let Some(args)=decode(&bytes,t.request.hwnd) else{return 0;};
        match plan_current(&args) {
            Err(())=>return 0,Ok(None)=>return 1,
            Ok(Some(next))=>{if next.rect!=t.request.rect{demote(t.request.hwnd);}t.request=next;}
        }
    }
    if !client_area(&mut t)||!commit(&mut t){return 0;}
    activate(&t);
    if !alive(t.request.hwnd){return 1;}
    changed(&t);1
}

/// The client rectangle the committed position gives the window. # C: O(processes + windows) plus the procedure
fn client_area(t:&mut Transaction)->bool {
    super::trace::position(b"after-changing",&t.request,t.token,&t.old_client,0);
    if t.request.flags&NOSIZE==0||t.request.flags&FRAMECHANGED!=0 {
        let Some(id)=u32::try_from(t.request.hwnd).ok().and_then(WindowId::from_raw)else{return false;};
        let Some(Some(class_style))=with_entry(|e|e.windows.lock().position_class_style(id))else{return false;};
        t.class_style=class_style;
        if t.wndproc!=0 {return calculate_client(t);}
        t.client=Some(t.request.rect);
    }else{
        let dx=t.request.rect.left as i64-t.old.left as i64;let dy=t.request.rect.top as i64-t.old.top as i64;
        let shift=|value:i32,delta:i64|i32::try_from(value as i64+delta).ok();
        let (Some(left),Some(top),Some(right),Some(bottom))=(shift(t.old_client.left,dx),shift(t.old_client.top,dy),shift(t.old_client.right,dx),shift(t.old_client.bottom,dy)) else{return false;};
        t.client=Some(WindowRect {left,top,right,bottom});
    }
    t.valid=nccalc::valid(t.old_client,t.client.unwrap_or(t.request.rect),t.class_style,0,t.request.flags,[t.old_client;2]);
    true
}

/// `WM_NCCALCSIZE` with the new window rectangle, the old one and the old
/// client, and the WINDOWPOS the parameter block points at.
/// # C: O(1) plus the procedure; # Sleeps: yes
#[inline(never)]
fn calculate_client(t:&mut Transaction)->bool {
    super::trace::position(b"nccalc-input",&t.request,t.token,&t.old_client,0);
    let mut bytes=[0;NCCALC_BYTES];bytes[..16].copy_from_slice(&encode_rect(t.request.rect));
    bytes[16..32].copy_from_slice(&encode_rect(t.old));bytes[32..48].copy_from_slice(&encode_rect(t.old_client));
    bytes[NCCALC_POINTER as usize..NCCALC_WINPOS as usize].copy_from_slice(&(KERNEL_LPARAM+NCCALC_WINPOS).to_le_bytes());
    bytes[NCCALC_WINPOS as usize..].copy_from_slice(&encode(t.request));
    let result=call_window_proc(t.request.hwnd,WM_NCCALCSIZE,NCCALCSIZE_VALID,LParam::Kernel(&mut bytes),CallKind::SENT);
    if !alive(t.request.hwnd){return false;}
    let raw_rect=|offset:usize|{let n=|i:usize|i32::from_le_bytes(bytes[offset+i*4..offset+i*4+4].try_into().unwrap());WindowRect{left:n(0),top:n(1),right:n(2),bottom:n(3)}};
    super::trace::position(b"nccalc-answer",&t.request,t.token,&raw_rect(0),result);
    let Some(client)=decode_rect(bytes[..16].try_into().unwrap()) else{return false;};
    t.valid=nccalc::valid(t.old_client,client,t.class_style,result as u32,t.request.flags,[raw_rect(16),raw_rect(32)]);
    t.client=Some(client);true
}

/// Commit to the canonical owner and publish. # C: O(processes + windows + publication)
fn commit(t:&mut Transaction)->bool {
    let Some(cur)=sched::live::current() else{return false;};
    let Some(id)=u32::try_from(t.request.hwnd).ok().and_then(WindowId::from_raw) else{return false;};
    let order=match t.request.order {
        None=>None,Some(Order::Top)=>Some(PositionOrder::Top),Some(Order::Bottom)=>Some(PositionOrder::Bottom),
        Some(Order::Topmost)=>Some(PositionOrder::Topmost),Some(Order::NotTopmost)=>Some(PositionOrder::NotTopmost),
        Some(Order::After(raw))=>{let Some(id)=u32::try_from(raw).ok().and_then(WindowId::from_raw) else{return false;};Some(PositionOrder::After(id))}
    };
    let client=t.client.unwrap_or(t.request.rect);
    t.request.flags|=NOCLIENTMOVE|NOCLIENTSIZE;
    if (client.left,client.top)!=(t.old_client.left,t.old_client.top){t.request.flags&=!NOCLIENTMOVE;}
    if (client.right as i64-client.left as i64,client.bottom as i64-client.top as i64)
        !=(t.old_client.right as i64-t.old_client.left as i64,t.old_client.bottom as i64-t.old_client.top as i64){t.request.flags&=!NOCLIENTSIZE;}
    let Some(Some((wait,stack)))=with_entry(|entry|{
        let change=WindowPosition {window:id,rect:t.request.rect,client:t.client,order,visible:t.request.visible,flags:t.request.flags};
        entry.windows.lock().apply_position_preserving(cur.tid as u64,change,t.valid).ok()?;
        let mut stack=alloc::vec::Vec::new();
        if t.request.order.is_some(){
            let mut previous=None;
            let state=entry.windows.lock();
            for sibling in state.sibling_set_of(id).into_iter().rev(){
                let Some(r)=state.get(sibling)else{continue;};
                if !r.presentation_ready{continue;}
                let insertion=previous.unwrap_or(if r.ex_style&WS_EX_TOPMOST!=0 {u64::MAX}else{0});
                stack.push((sibling.raw() as u64,insertion));previous=Some(sibling.raw() as u64);
            }
        }
        Some((Arc::clone(&entry.wait),stack))
    })else{return false;};
    super::trace::position(b"commit",&t.request,t.token,t.client.as_ref().unwrap_or(&t.request.rect),1);
    super::dropdown_trace::show(b"show-commit",t.request.hwnd,t.request.flags,compositor_origin(t.token),t.request.rect);
    wait.wake_all();
    // The position is committed: the display must learn the new geometry
    // even if the surface could not follow, or the two disagree on the
    // window's extent and the display refuses every later frame.
    let _=crate::nt_gdi::position_preserve_for_current(id.raw(),t.old,t.request.rect,t.valid,t.request.flags);
    if !compositor_origin(t.token)&&bridge::publish_geometry_current(t.request.hwnd).is_err(){return false;}
    // Either origin can move the client area; its surfaces follow it.
    super::super::client_surface::follow_for_current(t.request.hwnd);
    if t.request.visible.is_some()&&bridge::publish_visibility_current(t.request.hwnd).is_err(){return false;}
    for (hwnd,insertion) in stack {if bridge::publish_position_current(hwnd,Some(insertion),false).is_err(){return false;}}
    true
}

/// The committed position's activation: WM_CHILDACTIVATE to a pure child,
/// the foreground to any other window. # Sleeps: yes
fn activate(t:&Transaction) {
    use super::super::activation::rules::{position_activation,PositionActivation,WM_CHILDACTIVATE};
    let Some(id)=u32::try_from(t.request.hwnd).ok().and_then(WindowId::from_raw) else{return;};
    let Some(Some(style))=with_entry(|e|e.windows.lock().get(id).map(|r|r.style)) else{return;};
    match position_activation(t.request.flags,style) {
        PositionActivation::Nothing=>{}
        PositionActivation::ChildActivate=>{let _=super::super::send::send_for_current(t.request.hwnd,WM_CHILDACTIVATE,0,0);}
        PositionActivation::Foreground=>{let _=super::super::activation::set_foreground_window(t.request.hwnd);}
    }
}

/// WM_WINDOWPOSCHANGED with the committed position; its default turns into
/// the sent WM_MOVE/WM_SIZE. # Sleeps: yes
fn changed(t:&Transaction) {
    if t.wndproc==0 {super::super::def_window_proc::window_pos_changed_for_current(t.request.hwnd,t.request.flags);return;}
    let mut bytes=encode(t.request);
    let _=call_window_proc(t.request.hwnd,WM_WINDOWPOSCHANGED,0,LParam::Kernel(&mut bytes),CallKind::SENT);
}
