//! Production live adapter with real IPC/GDI owners and instrumented scheduler, usercopy and recipient procedure.
use std::{sync::{Arc,Weak,Mutex,MutexGuard},cell::RefCell};
use ipc::{win32_window::{WindowManager,WindowView,PaintRegion},win32_gdi::GdiManager};
#[path="hosted_adapter.rs"]mod paint_prepare;
#[path="hosted_callbacks.rs"]mod paint_callbacks;
mod default_paint{pub(crate) fn finish_for_current(_:super::paint_prepare::Prepared,_:Result<bool,()>)->u64{unreachable!("default paint is a kernel-only path")}}
#[path="hosted_redraw.rs"]mod redraw;
#[path="hosted_gdi.rs"]pub(crate) mod gdi_adapter;
pub mod thread_group{pub struct ThreadGroup;}
#[derive(Clone)]pub struct Task{pub tid:usize,pub thread_group:Arc<thread_group::ThreadGroup>}
impl Task{pub fn is_nt_personality(&self)->bool{true}}
pub mod live{
    #[derive(Default)]pub struct WaitList;
    impl WaitList{pub(crate) fn wake_all(&self){}}
    pub(crate) fn current()->Option<super::Task>{super::ENV.with(|e|e.borrow().task.clone())}
}
#[derive(Default)]struct Env{task:Option<Task>,pending:Option<(paint_callbacks::Resources,paint_prepare::Prepared)>,bytes:Vec<u8>,copy_fault:bool,
    messages:Vec<(u64,u32,u64)>,fail_send:bool,milestones:usize,immediate:Option<u64>,deletions:Vec<u32>}
thread_local!{static ENV:RefCell<Env>=RefCell::new(Env::default());}
struct Lock<T>(Mutex<T>);impl<T> Lock<T>{fn lock(&self)->MutexGuard<'_,T>{self.0.lock().unwrap()}}
struct Entry{group:Weak<thread_group::ThreadGroup>,windows:WindowView,paint_callbacks:paint_callbacks::Queue,sent:send::Queue}
static GUI:Lock<Vec<Entry>>=Lock(Mutex::new(Vec::new()));
static GDI:Mutex<Option<GdiManager>>=Mutex::new(None);
static SERIAL:Mutex<()>=Mutex::new(());
pub(crate) fn milestone(){ENV.with(|e|e.borrow_mut().milestones+=1);}
/// An LRESULT with the NTSTATUS pending bit pattern: a value, never a suspension.
const LRESULT_0X103:u64=0x103;
#[path="hosted_send.rs"]mod send;
#[path="../paint_trace.rs"]mod paint_trace;
mod scroll {
    pub mod control_paint {
        pub fn finish_for_current(_:super::super::paint_prepare::Prepared,_:Result<bool,()>)->u64{panic!("control paint belongs to the scrollbar fixture")}
    }
    pub mod control_refresh {pub fn discard(_:u32){panic!("control refresh belongs to the scrollbar fixture")}}
}
pub fn copy_to_user(_:u64,bytes:&[u8])->Result<(),()>{
    assert!(GUI.0.try_lock().is_ok());ENV.with(|e|{let mut e=e.borrow_mut();e.bytes=bytes.to_vec();if e.copy_fault{Err(())}else{Ok(())}})
}
pub(crate) fn delete_paint_dc_current(dc:u32)->Result<(),()>{
    assert!(GUI.0.try_lock().is_ok());ENV.with(|e|e.borrow_mut().deletions.push(dc));GDI.lock().unwrap().as_mut().unwrap().delete_object(dc).map_err(|_|())
}
pub(crate) fn set_paint_region_for_current(dc:u64,region:PaintRegion)->Result<(),()>{
    assert!(GUI.0.try_lock().is_ok());GDI.lock().unwrap().as_mut().unwrap().set_paint_region(dc as u32,region).map_err(|_|())
}
pub(crate) fn create_region_for_current(region:PaintRegion)->Result<u32,u64>{
    assert!(GUI.0.try_lock().is_ok());GDI.lock().unwrap().as_mut().unwrap().create_region(region).map_err(|_|0)
}
fn run(resources:paint_callbacks::Resources,p:paint_prepare::Prepared)->u64{
    assert!(GUI.0.try_lock().is_ok());ENV.with(|e|e.borrow_mut().pending=Some((resources,p)));0x103
}
/// Hosted seam for the canonical layout+damage snapshot `live.rs` reads via
/// `crate::nt_window::paint::presentation_for_current`; mirrors the production
/// bounds/client-rect-relative-to-bounds `PaintBacking` derivation.
pub(crate) mod paint{
    use super::{GUI,Arc};
    use ipc::{win32_window::{WindowId,PaintRegion},win32_gdi::{PaintBacking,Rect}};
    pub(crate) fn presentation_for_current(hwnd:u32)->Option<(PaintBacking,PaintRegion)>{
        let cur=super::live::current()?;
        let id=WindowId::from_raw(hwnd)?;
        let entries=GUI.lock();
        let entry=entries.iter().find(|e|e.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
        let bounds=entry.windows.lock().rect(id)?;
        let client=entry.windows.lock().get(id)?.client_rect.unwrap_or(bounds);
        let backing=PaintBacking{width:bounds.right.checked_sub(bounds.left)?,height:bounds.bottom.checked_sub(bounds.top)?,
            client:Rect{left:client.left.checked_sub(bounds.left)?,top:client.top.checked_sub(bounds.top)?,
                right:client.right.checked_sub(bounds.left)?,bottom:client.bottom.checked_sub(bounds.top)?}};
        let region=entry.windows.lock().paint_region(id).ok()?;
        Some((backing,region))
    }
}
#[path="live_tests.rs"]mod tests;
