use super::{Prepared,Owner,finish,whole_window_covered};
use super::super::{GUI,paint_callbacks::Resources};
use alloc::sync::Arc;
use ipc::win32_window::{WindowId,WindowRect};
struct Current;
impl Owner for Current {
    fn commit(&mut self,p:Prepared,erase:bool)->Option<WindowRect>{
        let cur=sched::live::current().filter(|c|c.is_nt_personality()&&c.tid as u64==p.tid)?;
        let id=WindowId::from_raw(p.hwnd)?;
        let mut entries=GUI.lock();let entry=entries.iter_mut().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
        if entry.windows.lock().get(id)?.owner_tid!=p.tid{return None;}
        entry.windows.lock().validate_paint_session(id,p.dc).ok()?;
        entry.windows.lock().finish_paint_erase(id,p.dc,erase).ok()?;
        let value = entry.windows.lock().paint_rect(id).ok();
        value
    }
    fn copy(&mut self,destination:u64,bytes:&[u8])->bool{uaccess::copy_to_user(destination,bytes).is_ok()}
    fn retain(&mut self,p:Prepared)->bool{
        let Some((layout,region))=crate::nt_window::paint::presentation_for_current(p.hwnd)else{return false;};
        if region.is_empty(){return true;}
        crate::nt_gdi::retain_erase_for_current(p.hwnd,p.dc,&region,layout).is_ok()
    }
    fn abort(&mut self,p:Prepared){
        let Some(cur)=sched::live::current()else{return;};let Some(id)=WindowId::from_raw(p.hwnd)else{return;};
        let mut entries=GUI.lock();let Some(entry)=entries.iter_mut().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))else{return;};
        let mut state=entry.windows.lock();if state.get(id).is_some_and(|record|record.owner_tid==p.tid){let _=state.end_paint_session(id,p.dc);}
    }
    fn delete(&mut self,handle:u32){let _=crate::nt_gdi::delete_paint_dc_current(handle);}
}
/// Takes ownership of a fresh bound paint HDC and optional nonclient HRGN on every path.
/// Erase flags come from the canonical session; `run` retains Prepared in the existing callback queue.
/// # C: O(processes + windows + region); # Sleeps: yes (callbacks after unlock)
/// Superseded in production by factory::prepare_with, which computes nc_region
/// itself and calls begin_with directly; kept as a directly-testable seam for
/// hosted.rs's begin_with unit tests.
#[cfg(test)]
pub(crate) fn begin_for_current(hwnd:u32,dc:u32,destination:u64,nc_region:u32,
    run:fn(Resources,Prepared)->u64)->u64{
    begin_with(hwnd,dc,destination,false,nc_region,run)
}
/// `kernel` keeps the PAINTSTRUCT in the kernel: the caller consumes the HDC. # C: as begin_for_current
pub(crate) fn begin_with(hwnd:u32,dc:u32,destination:u64,kernel:bool,nc_region:u32,
    run:fn(Resources,Prepared)->u64)->u64{
    let tid=sched::live::current().map_or(0,|c|c.tid as u64);
    let prepared=Prepared{hwnd,dc,destination,nc_region,tid,kernel};
    let snapshot=(||{
        if !prepared.valid(){return None;}
        let cur=sched::live::current().filter(|c|c.is_nt_personality())?;let id=WindowId::from_raw(hwnd)?;
        let entries=GUI.lock();let entry=entries.iter().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
        if entry.windows.lock().get(id)?.owner_tid!=tid{return None;}
        let session=entry.windows.lock().validate_paint_session(id,dc).ok()?;
        let region=entry.windows.lock().paint_region(id).ok()?;
        // Nonclient damage requires the owner's real region (or validated whole-window sentinel).
        if session.nonclient&&!session.region.is_empty()&&nc_region==0{return None;}
        if session.nonclient&&nc_region==1{
            let (bounds,client)={let state=entry.windows.lock();let bounds=state.rect(id)?;let client=state.get(id)?.client_rect.unwrap_or(bounds);(bounds,client)};
            let frame=WindowRect{left:bounds.left.checked_sub(client.left)?,top:bounds.top.checked_sub(client.top)?,
                right:bounds.right.checked_sub(client.left)?,bottom:bounds.bottom.checked_sub(client.top)?};
            if !whole_window_covered(&session.region,frame){return None;}
        }
        Some((Resources{hwnd:hwnd as u64,dc:dc as u64,nc_region:if session.nonclient{nc_region as u64}else{0},
            erase:session.erase,delayed:session.delayed_erase,empty_clip:region.is_empty()},region))
    })();
    let Some((resources,region))=snapshot else{trace_region(hwnd,dc,None);prepared.discard(&mut Current);return 0;};
    trace_region(hwnd,dc,Some(&region));
    if crate::nt_gdi::set_paint_region_for_current(dc as u64,region).is_err(){prepared.discard(&mut Current);return 0;}
    run(resources,prepared)
}
/// Coverage one paint admitted, before any window procedure can draw into it.
/// An empty region clips every glyph away while the erase and the paint
/// message still run, which reads exactly like a control that drew nothing.
/// Bounded per window, so a dialog created into a session that has already
/// traced its budget still reports its own first paints.
#[cfg_attr(not(feature = "debug-wintrace"), allow(unused_variables))]
fn trace_region(hwnd:u32,dc:u32,region:Option<&ipc::win32_window::PaintRegion>){
    #[cfg(feature = "debug-wintrace")] {
        if !crate::nt_window::paint_trace::take(hwnd){return;}
        klog::write_raw(b"[WINDOWS-PAINT-REGION] hwnd=");klog::write_hex_u64(hwnd as u64);
        klog::write_raw(b" dc=");klog::write_hex_u64(dc as u64);
        let Some(region)=region else{klog::write_raw(b" open=0\n");return;};
        klog::write_raw(b" rects=");klog::write_hex_u64(region.rects().len() as u64);
        let bounds=region.bounds().unwrap_or(ipc::win32_window::WindowRect{left:0,top:0,right:0,bottom:0});
        for (name,value) in [(&b" l="[..],bounds.left),(&b" t="[..],bounds.top),(&b" r="[..],bounds.right),(&b" b="[..],bounds.bottom)]{
            klog::write_raw(name);klog::write_hex_u64(value as i64 as u64);
        }
        klog::write_raw(b"\n");
    }
}
/// Existing callback queue calls exactly once on original sender after final Send or cancellation.
/// # C: O(processes + windows + usercopy)
pub(crate) fn finish_for_current(prepared:Prepared,result:Result<bool,()>)->u64{
    if !sched::live::current().is_some_and(|c|c.is_nt_personality()&&c.tid as u64==prepared.tid){return 0;}
    let result=finish(&mut Current,prepared,result);
    if result!=0{crate::nt_milestone::paint_begin();}
    result
}
/// Queue teardown drains owned payloads before GDI/MM teardown, without entering a user callback.
/// # C: O(processes + windows)
pub(crate) fn discard_for_current(prepared:Prepared){
    prepared.discard(&mut Current);
}
