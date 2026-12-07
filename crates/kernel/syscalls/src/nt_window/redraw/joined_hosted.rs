//! Joined canonical paint, redraw and Send execution; only the scheduler and the window procedure are hosted.
#![allow(dead_code, unused_imports, unused_mut, unexpected_cfgs)]
extern crate alloc;
extern crate self as sched;
pub use ipc::{win32_sysparams,win32_gdi,win32_imc,win32_window};
extern crate self as uaccess;
#[path="../desktop/geometry.rs"] mod desktop_geometry;
static GDI:std::sync::LazyLock<Mutex<win32_gdi::GdiManager>>=std::sync::LazyLock::new(||Mutex::new(win32_gdi::GdiManager::new()));
mod nt_gdi {
    use crate::{GDI,win32_window::PaintRegion,win32_gdi::{PaintBacking,Rect}};
    pub fn get_dc_ex_for_current(hwnd:u32,region:u32,flags:u32)->u64{
        let c={let entries=crate::GUI.lock();let c=entries[0].windows.lock().dc_lease_context(crate::win32_window::WindowId::from_raw(hwnd).unwrap(),flags).unwrap();c};
        let mut gdi=GDI.lock().unwrap();let backing=gdi.acquire_window_dc(c.backing_hwnd,c.backing_width,c.backing_height).unwrap();
        gdi.acquire_dc_lease(crate::win32_gdi::DcLeaseRequest{hwnd,backing_hwnd:c.backing_hwnd,backing,origin:c.origin,
            screen_origin:c.screen_origin,width:c.logical_width,height:c.logical_height,visible:c.visible,
            flags:c.flags,owner:c.owner,clip_handle:region}).map(u64::from).unwrap_or(0)
    }
    fn layout(hwnd:u32)->Result<PaintBacking,()> {
        let entries=crate::GUI.lock();let state=&entries[0].windows.lock();
        let id=crate::win32_window::WindowId::from_raw(hwnd).ok_or(())?;
        let b=state.rect(id).ok_or(())?;let c=state.get(id).ok_or(())?.client_rect.unwrap_or(b);
        Ok(PaintBacking{width:b.right-b.left,height:b.bottom-b.top,client:Rect{left:c.left-b.left,top:c.top-b.top,right:c.right-b.left,bottom:c.bottom-b.top}})
    }
    pub fn create_region_for_current(r:PaintRegion)->Result<u32,()>{GDI.lock().unwrap().create_region(r).map_err(|_|())}
    pub fn create_paint_dc_for_current(w:i32,h:i32)->Result<u32,()>{GDI.lock().unwrap().create_dc(w,h).map_err(|_|())}
    pub fn acquire_window_dc_for_current(hwnd:u32,w:i32,h:i32)->u64{GDI.lock().unwrap().acquire_window_dc(hwnd,w,h).map(u64::from).unwrap_or(0xc000000d)}
    pub fn release_window_dc_for_current(hwnd:u32,dc:u32)->u64{GDI.lock().unwrap().release_window_dc(hwnd,dc).map(|_|0).unwrap_or(0xc000000d)}
    pub fn seed_paint_for_current(hwnd:u32,dc:u32)->Result<(),()>{let l=layout(hwnd)?;GDI.lock().unwrap().seed_paint(hwnd,dc,l).map_err(|_|())}
    pub fn set_paint_region_for_current(dc:u64,r:PaintRegion)->Result<(),()>{GDI.lock().unwrap().set_paint_region(dc as u32,r).map_err(|_|())}
    pub fn retain_erase_for_current(hwnd:u32,dc:u32,r:&PaintRegion,l:PaintBacking)->Result<(),()>{
        if layout(hwnd)?!=l{return Err(());}GDI.lock().unwrap().retain_paint_region(hwnd,dc,r,l).map(|_|()).map_err(|_|())
    }
    pub fn delete_paint_dc_current(dc:u32)->Result<(),()>{
        let mut gdi=GDI.lock().unwrap();
        if gdi.lease_window(dc).is_some(){gdi.clear_paint_clip(dc).map_err(|_|())?;gdi.release_dc_lease(dc).map_err(|_|())}
        else{gdi.delete_object(dc).map_err(|_|())}
    }
    pub fn delete_region_for_current(h:u64)->Result<(),()>{GDI.lock().unwrap().delete_region(h as u32).map_err(|_|())}
    pub fn region_snapshot_for_current(handle:u64)->Result<crate::win32_window::PaintRegion,()> {
        assert!(!crate::GUI_HELD.with(|v|v.get()));
        crate::GDI.lock().unwrap().region_snapshot(u32::try_from(handle).map_err(|_|())?).map_err(|_|())
    }
}
pub fn copy_from_user(out: &mut [u8], address: u64) -> Result<(), ()> {
    if address != 0x10000 || out.len() != 16 { return Err(()); }
    for (i,value) in [7i32,7,3,3].iter().enumerate() {out[i*4..i*4+4].copy_from_slice(&value.to_le_bytes());}
    Ok(())
}
// Production send boundary harness body shared by rustc and Cargo wrappers.
use std::sync::{Arc,Weak,Mutex,MutexGuard};
use std::cell::Cell;
pub mod thread_group {pub struct ThreadGroup;}
pub struct Task {pub tid:u64,pub thread_group:Arc<thread_group::ThreadGroup>}
impl Task {pub fn is_nt_personality(&self)->bool{true}}
thread_local!{static CURRENT:Cell<Option<&'static Task>>=const{Cell::new(None)};}
type Body=Box<dyn FnMut(u64,u32,u64)->u64>;
// The window procedure this thread runs; `None` validates a WM_PAINT window and answers 0, anything else 1.
thread_local!{static PROC:std::cell::RefCell<Option<Body>>=const{std::cell::RefCell::new(None)};}
fn procedure(body:impl FnMut(u64,u32,u64)->u64+'static){PROC.with(|p|*p.borrow_mut()=Some(Box::new(body)));}
const WM_PAINT:u32=15;
/// What a WM_PAINT handler's BeginPaint/EndPaint does to its window.
fn validate(hwnd:u64){
    let mut entries=GUI.lock();let state=&mut entries[0].windows.lock();
    let id=win32_window::WindowId::from_raw(hwnd as u32).unwrap();
    state.begin_paint(id).unwrap();state.end_paint(id).unwrap();
}
thread_local!{static DEADLINE:Cell<Option<std::time::Instant>>=const{Cell::new(None)};}
pub mod live {
    use super::*;
    pub struct WaitList;
    impl WaitList {pub(crate) fn wake_all(&self){}}
    pub(crate) fn current()->Option<&'static Task>{CURRENT.with(Cell::get)}
    pub unsafe fn wait_event_uninterruptible(_: &WaitList,ready:impl Fn()->bool){
        assert!(std::time::Instant::now()<DEADLINE.with(|d|d.get().unwrap()),"hosted GUI wait made no progress");
        let end=std::time::Instant::now()+std::time::Duration::from_secs(5);
        while !ready(){assert!(std::time::Instant::now()<end,"hosted sender failed to wake");std::thread::yield_now();}
    }
    pub unsafe fn wait_event_uninterruptible_until(list:&WaitList,deadline_ns:u64,now:fn()->u64,ready:impl Fn()->bool){
        if deadline_ns!=0&&now()>=deadline_ns{return;}
        unsafe{wait_event_uninterruptible(list,ready)}
    }
}
static CALLS:Mutex<Vec<(u64,u64,u64,u64,u64)>>=Mutex::new(Vec::new());
#[path="../families/hook_event.rs"]mod hook_event;
use hook_event::Notification as HookNotification;
mod nt_user_callback {
    /// The client callback-table ids the code under test issues.
    pub(crate) const NT_USER_CALL_WIN_EVENT_HOOK:u32=3;
    pub mod sync {
    pub enum Entry{Dispatcher{id:u32}}
    pub struct Reply;
    pub fn call(_:Entry,_:&[u8])->Result<Reply,u64>{panic!("queued hooks belong to the send boundary fixture")}
}}
fn hook_deliver_queued(_: &ipc::win32_hook::Hook,_:HookNotification)->u64{panic!("queued hooks belong to the send boundary fixture")}
mod winproc {
    pub struct UserMemory;
    pub mod cross{
        #[derive(Clone,Debug,Default,Eq,PartialEq)]
        pub struct Marshalled{pub bytes:alloc::vec::Vec<u8>,pub reply:usize,pub extra:Option<alloc::vec::Vec<u8>>,pub ansi:bool}
        #[derive(Clone,Debug,Eq,PartialEq)]pub enum Marshal{Plain,Packed(Marshalled)}
        pub(crate) fn marshal(_: &mut super::UserMemory,_:u32,_:u64,_:u64,_:bool,_:impl FnOnce(u32)->u64)->Result<Marshal,()>{Ok(Marshal::Plain)}
        pub(crate) fn unmarshal(_: &mut super::UserMemory,_:&Marshalled,_:&mut[u8],_:u64,_:u32,_:u64,_:u64)->bool{true}
    }
    pub(crate) fn call_packed(_:u64,_:u32,_:u64,_:&[u8],_:usize,_:Option<&[u8]>,_:bool)->(u64,alloc::vec::Vec<u8>){
        unreachable!("the joined redraw fixture has one process")
    }
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]pub enum MessageType{Unicode,OtherProcess}
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]pub enum CharMapping{SendMessage,RecvMessage}
    pub enum LParam<'a>{Value(u64),Kernel(&'a mut [u8])}
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]pub struct CallKind{pub message:MessageType,pub same_thread:bool,pub mapping:CharMapping,pub ansi_dst:bool}
    /// The window procedure, run synchronously on its owner thread with no GUI lock held.
    pub fn call_window_proc(hwnd:u64,msg:u32,wparam:u64,lparam:LParam<'_>,_:CallKind)->u64{
        assert!(!crate::GUI_HELD.with(|v|v.get()),"GUI held across a window procedure");
        let LParam::Value(lparam)=lparam else{panic!("sends carry a value lParam")};
        let tid=crate::live::current().unwrap().tid;
        crate::CALLS.lock().unwrap().push((tid,hwnd,msg as u64,wparam,lparam));
        let body=crate::PROC.with(|p|p.borrow_mut().take());
        let Some(mut body)=body else{if msg==crate::WM_PAINT{crate::validate(hwnd);return 0;}return 1;};
        let result=body(hwnd,msg,wparam);
        crate::PROC.with(|p|{let mut p=p.borrow_mut();if p.is_none(){*p=Some(body);}});result
    }
}
thread_local!{static GUI_HELD:Cell<bool>=const{Cell::new(false)};}
struct Lock<T>(Mutex<T>);
struct Guard<'a,T>(MutexGuard<'a,T>);
impl<T> core::ops::Deref for Guard<'_,T>{type Target=T;fn deref(&self)->&T{&self.0}}
impl<T> core::ops::DerefMut for Guard<'_,T>{fn deref_mut(&mut self)->&mut T{&mut self.0}}
impl<T> Drop for Guard<'_,T>{fn drop(&mut self){GUI_HELD.with(|v|v.set(false));}}
impl<T> Lock<T>{fn lock(&self)->Guard<'_,T>{
    assert!(!GUI_HELD.with(Cell::get),"recursive GUI acquisition");
    let guard=self.0.lock().unwrap();GUI_HELD.with(|v|v.set(true));Guard(guard)
}}
mod nt_window {
    use super::*;
    pub(crate) use crate::{paint_callbacks,paint_prepare};
    pub mod client_ids {
        pub(crate) fn client_tid(tid:u64)->u64{tid}
    }
    pub struct GuiEntry{pub group:Weak<thread_group::ThreadGroup>,pub windows:win32_window::WindowView,pub redraw:redraw::Queue,pub sent:send::Queue,pub wait:Arc<live::WaitList>,pub paint_callbacks:paint_callbacks::Queue}
    pub static GUI:Lock<Vec<GuiEntry>>=Lock(Mutex::new(Vec::new()));
}
use nt_window::GUI;
#[path="../send.rs"]mod send;
#[path="../paint_prepare"] mod paint_prepare {
    #[path="policy.rs"] mod policy;
    pub(crate) use policy::*;
    pub(crate) fn finish_for_current(_:Prepared,_:Result<bool,()>)->u64 { unreachable!("BeginPaint preparation has a separate owner harness") }
    pub(crate) fn discard_for_current(_:Prepared) { unreachable!("BeginPaint preparation has a separate owner harness") }
}
// Scrollbar drawing executes in its own boundary fixture; these branches must never run here.
mod scroll {
    pub(crate) mod control_paint {pub(crate) fn finish_for_current(_:crate::paint_prepare::Prepared,_:Result<bool,()>)->u64 {unreachable!("scroll control paint has a separate owner harness")}}
    pub(crate) mod control_refresh {pub(crate) fn discard(_:u32) {unreachable!("scroll control refresh has a separate owner harness")}}
}
mod default_paint{pub(crate) fn finish_for_current(_:crate::paint_prepare::Prepared,_:Result<bool,()>)->u64{unreachable!("default paint is a kernel-only path")}}
#[path="../paint_callbacks"] mod paint_callbacks {
    use crate::paint_prepare;
    use crate::redraw;
    #[path="../paint_callbacks.rs"] mod policy;
    pub(crate) use policy::*;
    #[path="live.rs"] mod live;
    pub(crate) use live::{for_current,dispose_for_current,cancel_window_current,reap_retired_current};
}
#[path="."] mod redraw {
    use ipc::win32_window::WindowId;
    #[path="../redraw.rs"] mod policy;
    pub(crate) use policy::*;
    #[path="live.rs"] mod live;
    pub(crate) use live::for_current;
    #[path="."] pub(crate) mod erase {
        pub(crate) use super::policy::erase::ErasePrepared;
        #[path="erase_live.rs"] mod live;
        pub(crate) use live::{begin_for_current,finish_for_current,discard_for_current};
    }
}
mod show_window {
    // No cross-thread show is queued in this fixture.
    pub fn run_internal(_:u64,_:u32,_:u64)->Option<u64>{None}
}
static SERIAL:Mutex<()>=Mutex::new(());
fn setup()->Arc<thread_group::ThreadGroup>{
    *GDI.lock().unwrap()=win32_gdi::GdiManager::new();
    let group=Arc::new(thread_group::ThreadGroup);
    let windows=win32_window::WindowView::private(win32_window::WindowManager::new());
    {
        let mut state=windows.lock();
        let root=state.create(2,None,0x1234).unwrap();
        let child=state.create(2,Some(root),0x2345).unwrap();
        assert_eq!((root.raw(),child.raw()),(1,2));
        for id in [root,child] {
            state.set_visible(id,true).unwrap();
            state.set_window_styles(id,0x10000000,0).unwrap();
            state.set_rect(id,win32_window::WindowRect{left:0,top:0,right:10,bottom:10}).unwrap();
            state.invalidate(id,None).unwrap();
        }
    }
    *GUI.lock()=vec![nt_window::GuiEntry{group:Arc::downgrade(&group),sent:send::Queue::new(),
        wait:Arc::new(live::WaitList),redraw:redraw::Queue::new(),paint_callbacks:paint_callbacks::Queue::new(),windows}];
    CALLS.lock().unwrap().clear();group
}

#[path="joined_erase_tests.rs"] mod joined_erase_tests;
fn current(group:&Arc<thread_group::ThreadGroup>,tid:u64){
    CURRENT.with(|c|c.set(Some(Box::leak(Box::new(Task{tid,thread_group:group.clone()})))));
    PROC.with(|p|*p.borrow_mut()=None);
    DEADLINE.with(|d|d.set(Some(std::time::Instant::now()+std::time::Duration::from_secs(5))));
}
fn until(ready:impl Fn()->bool){
    let end=std::time::Instant::now()+std::time::Duration::from_secs(5);
    while !ready(){assert!(std::time::Instant::now()<end,"hosted receiver never became ready");std::thread::yield_now();}
}

#[test]
fn joined_same_thread_paints_children_before_returning_bool() {
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    procedure(|hwnd,_,_|{validate(hwnd);if hwnd==1{0}else{u64::MAX}});
    assert_eq!(redraw::for_current(1,0,0,0x180),1);
    assert_eq!(*CALLS.lock().unwrap(),vec![(2,1,15,0,0),(2,2,15,0,0)]);
    assert_eq!(redraw::for_current(1,0,0,0x180),1);
    assert_eq!(CALLS.lock().unwrap().len(),2,"validated windows are not painted again");
}
#[test]
fn joined_cross_thread_executes_on_owner_and_returns_bool_to_sender() {
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    procedure(|hwnd,_,_|{validate(hwnd);0x103});
    let other=group.clone();
    let sender=std::thread::spawn(move||{current(&other,1);redraw::for_current(1,0,0,0x180)});
    for count in [1,2] {
        until(send::has_current);
        assert!(send::pump_current());assert_eq!(CALLS.lock().unwrap().len(),count);
    }
    assert_eq!(sender.join().unwrap(),1);
    assert_eq!(*CALLS.lock().unwrap(),vec![(2,1,15,0,0),(2,2,15,0,0)]);
}
#[test]
fn joined_revoked_window_and_exited_owner_cannot_report_success() {
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    let revoking=group.clone();
    procedure(move|hwnd,_,_|{
        GUI.lock()[0].redraw.cancel_window(win32_window::WindowId::from_raw(hwnd as u32).unwrap());send::cancel_window(&revoking,hwnd);0
    });
    assert_eq!(redraw::for_current(1,0,0,0x180),0);
    assert_eq!(*CALLS.lock().unwrap(),vec![(2,1,15,0,0)],"the walk stops at the destroyed root");
    CALLS.lock().unwrap().clear();
    let other=group.clone();
    let sender=std::thread::spawn(move||{current(&other,1);redraw::for_current(1,0,0,0x180)});
    until(send::has_current);send::cancel_thread(&group,2);
    assert_eq!(sender.join().unwrap(),0);assert!(CALLS.lock().unwrap().is_empty());
}

#[test]
fn joined_nonclient_then_erase_completion_preserves_zero_and_cleanup_error() {
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    let resources=paint_callbacks::Resources{hwnd:1,dc:22,nc_region:33,erase:true,delayed:false,empty_clip:false};
    let completion=paint_callbacks::Completion::Callback{token:71,finish:|token,result|{
        assert_eq!(token,71);assert!(!GUI_HELD.with(Cell::get));
        match result {Ok(needed)=>if needed{9}else{8},Err(())=>7}
    }};
    for (erase_result,expected) in [(0,9),(u64::MAX,8),(0x103,8)] {
        CALLS.lock().unwrap().clear();
        procedure(move|_,msg,_|if msg==0x14{erase_result}else{0});
        assert_eq!(paint_callbacks::for_current(resources,completion),expected);
        assert_eq!(*CALLS.lock().unwrap(),vec![(2,1,0x85,33,0),(2,1,0x14,22,0)]);
    }
    assert_eq!(paint_callbacks::for_current(paint_callbacks::Resources{hwnd:9,..resources},completion),7,"an unknown window is refused");
    CALLS.lock().unwrap().clear();
    procedure(|hwnd,_,_|{GUI.lock()[0].paint_callbacks.cancel_window(hwnd);1});
    assert_eq!(paint_callbacks::for_current(resources,completion),7,"destroyed during WM_NCPAINT");
    assert_eq!(*CALLS.lock().unwrap(),vec![(2,1,0x85,33,0)]);
}

#[test]
fn joined_raw_redraw_mutates_exact_region_before_synchronous_send() {
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    // Whole-tree validation consumes pre-existing setup damage, not a posted queue copy.
    assert_eq!(redraw::for_current(1,0,0,0x488),1);
    assert_eq!(redraw::for_current(1,0,0,0x180),1);
    assert!(CALLS.lock().unwrap().is_empty());
    procedure(|hwnd,_,_|{
        let id=win32_window::WindowId::from_raw(hwnd as u32).unwrap();
        let mut entries=GUI.lock();let state=&mut entries[0].windows.lock();
        assert_eq!(state.begin_paint(id).unwrap(),Some(win32_window::WindowRect{left:3,top:3,right:7,bottom:7}));
        assert!(state.paint_session(id).unwrap().erase);state.end_paint(id).unwrap();0
    });
    assert_eq!(redraw::for_current(1,0x10000,0,0x1c5),1);
    assert_eq!(CALLS.lock().unwrap().len(),1);
    PROC.with(|p|*p.borrow_mut()=None);
    assert_eq!(redraw::for_current(1,0xdead,0,0x81),0);
    assert_eq!(redraw::for_current(1,0,0,0x180),1);
    assert_eq!(redraw::for_current(1,0,0,0x142),1);
    assert_eq!(CALLS.lock().unwrap().len(),2);
    assert_eq!(redraw::for_current(1,0,0,0x180),1);
}

#[test]
fn joined_raw_hrgn_preserves_holes_and_never_reads_ignored_rect() {
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    assert_eq!(redraw::for_current(1,0,0,0x488),1);
    let r=|l,t,r,b|win32_window::WindowRect{left:l,top:t,right:r,bottom:b};
    let region=win32_window::PaintRegion::from_rects(&[r(0,0,2,2),r(8,8,10,10)]).unwrap();
    let handle=GDI.lock().unwrap().create_region(region).unwrap();
    procedure(move|hwnd,_,_|{
        let mut entries=GUI.lock();let state=&mut entries[0].windows.lock();let id=win32_window::WindowId::from_raw(hwnd as u32).unwrap();
        state.begin_paint(id).unwrap();let exact=state.paint_region(id).unwrap();
        assert_eq!(exact.rects().len(),2);assert_eq!(exact.bounds(),Some(r(0,0,10,10)));state.end_paint(id).unwrap();0
    });
    assert_eq!(redraw::for_current(1,u64::MAX,handle as u64,0x141),1);
    assert_eq!(CALLS.lock().unwrap().len(),1);
    assert_eq!(redraw::for_current(1,0,u64::MAX,0x41),0);
    assert_eq!(redraw::for_current(1,0,0,0x180),1);
    GDI.lock().unwrap().delete_region(handle).unwrap();
}

#[test]
fn joined_nonclient_paint_unmarks_each_styled_standard_bar_before_the_send() {
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    let id=win32_window::WindowId::from_raw(1).unwrap();
    {let mut entries=GUI.lock();let state=&mut entries[0].windows.lock();
        let (_,ex)=state.window_styles(id).unwrap();state.set_window_styles(id,0x0020_0000,ex).unwrap();
        for bar in [win32_window::SB_HORZ,win32_window::SB_VERT]{state.set_standard_scroll_painted(id,bar,true);}}
    procedure(move|_,msg,_|{
        if msg==0x85 {let entries=GUI.lock();let state=&entries[0].windows.lock();
            assert!(!state.owned_scroll_state(id,win32_window::SB_VERT).unwrap().painted,"the styled bar is unpainted when WM_NCPAINT runs");
            assert!(state.owned_scroll_state(id,win32_window::SB_HORZ).unwrap().painted,"an unstyled bar keeps its record");}
        0
    });
    let resources=paint_callbacks::Resources{hwnd:1,dc:22,nc_region:33,erase:false,delayed:false,empty_clip:false};
    let completion=paint_callbacks::Completion::Callback{token:72,finish:|_,_|5};
    assert_eq!(paint_callbacks::for_current(resources,completion),5);
    assert_eq!(*CALLS.lock().unwrap(),vec![(2,1,0x85,33,0)]);
}
