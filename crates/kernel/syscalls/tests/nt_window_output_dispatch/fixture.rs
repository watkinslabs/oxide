use std::sync::{Arc,Weak,Mutex,MutexGuard};
use std::cell::RefCell;
use syscall::nt::{self,NtCall,NtWindowCall,NtWindowMessage};
use ipc::win32_window::{WindowManager,WindowId,MessageFilter};
static SERIAL:Mutex<()>=Mutex::new(());
static EVENTS:Mutex<Vec<&'static str>>=Mutex::new(Vec::new());
const OMIT_FLUSH:bool=false;

struct Lock<T>(Mutex<T>);
impl<T> Lock<T>{const fn new(value:T)->Self{Self(Mutex::new(value))}
    fn lock(&self)->MutexGuard<'_,T>{self.0.lock().unwrap()}
    fn unlocked(&self)->bool{self.0.try_lock().is_ok()}}
struct Wait;
impl Wait{fn wake_all(&self){}}
mod sched{
    use super::*;
    pub mod thread_group{pub struct ThreadGroup;}
    pub struct Task{pub thread_group:Arc<thread_group::ThreadGroup>,pub tid:usize}
    impl Task{pub fn is_nt_personality(&self)->bool{true}}
    thread_local!{pub static CURRENT:RefCell<Option<Arc<Task>>>=const{RefCell::new(None)};}
    pub mod task{#[derive(Eq,PartialEq)]pub enum WaitOutcome{Ready,TimedOut,Interrupted}}
    pub mod live{
        use super::*;
        #[derive(Default)]pub struct WaitList;
        impl WaitList{pub(crate) fn wake_all(&self){}}
        pub fn current()->Option<Arc<Task>>{CURRENT.with(|c|c.borrow().clone())}
        pub unsafe fn wait_event_interruptible_until(_: &Arc<Wait>,_:u64,_:impl Fn()->u64,mut ready:impl FnMut()->bool)->task::WaitOutcome{
            assert!(crate::nt_window::GUI.unlocked(),"GetMessage waited with GUI locked");
            assert!(!ready());
            assert!(EVENTS.lock().unwrap().contains(&"frame"),"dirty backing must publish before wait");
            EVENTS.lock().unwrap().push("wait");task::WaitOutcome::Interrupted
        }
    }
}
mod timekeeper{pub fn monotonic_ns()->u64{1_000_000}}
mod input{
    pub fn set_native_key_hook<T>(_:Option<T>){}
    pub fn set_native_rel_hook<T>(_:Option<T>){}
    pub fn set_native_mouse_hook<T>(_:Option<T>){}
}
mod uaccess{
    pub fn copy_to_user(_:u64,_:&[u8])->Result<(),syscall::Errno>{panic!("unexpected output copy")}
    pub fn copy_from_user(_:&mut[u8],_:u64)->Result<(),syscall::Errno>{panic!("unexpected input copy")}
    pub fn get_user_u32(_:u64)->Result<u32,syscall::Errno>{panic!("unexpected input read")}
}
mod nt_compositor{
    pub fn monitors_current()->Option<()>{Some(())}
    pub use crate::protocol_fixture::{enqueue_current,submit_current,wait_completion_current,withdraw_frames_current,Completion,TransportError};
    pub use crate::protocol_fixture::queue::Queue;
}
mod nt_milestone{pub fn desktop_ack(){crate::EVENTS.lock().unwrap().push("ack");}
    pub fn paint_present(){crate::EVENTS.lock().unwrap().push("present");}}
mod nt_gdi{
    use super::*;
    const STATUS_SUCCESS:u64=0;const STATUS_INVALID_HANDLE:u64=0xc0000008;
    pub(super) struct Entry{pub(super) group:Weak<sched::thread_group::ThreadGroup>,pub(super) state:ipc::win32_gdi::GdiManager,output_pump:crate::output::OutputPump}
    pub(super) static GDI:Lock<Vec<Entry>>=Lock::new(Vec::new());
    pub(super) static TRANSPORT:Mutex<Option<fn(&syscall::nt_compositor::Record)->u64>>=Mutex::new(None);
    pub(super) mod output{
        pub(crate) use crate::output::{capture_replacing,commit_owed,flush_one,reclaim_withdrawn,reserve_snapshot,reserve_prepared,PrepareError,PreparedFrame,publish_prepared};
        mod transport{pub(crate) use super::super::submit_frame;}
        pub mod kernel{
            use crate::{sched,timekeeper};
            include!(concat!(env!("CARGO_MANIFEST_DIR"),"/src/nt_gdi/output/kernel.rs"));
        }
    }
    pub(crate) fn move_viewport_org_for_current(_:u64,_:(i32,i32),_:bool)->Result<(i32,i32),u64>{panic!("viewport origin not covered by this fixture")}
    pub fn delete_paint_dc_current(_:u32)->Result<(),()>{panic!("unexpected paint cleanup")}
    pub fn destroy_window_dc_for_current(hwnd:u32){crate::teardown_fixture::destroy_dc(hwnd)}
    pub fn flush_pending_for_current(idle:bool){
        assert!(nt_window::GUI.unlocked(),"flush hook called with GUI locked");
        EVENTS.lock().unwrap().push(if idle{"idle"}else{"busy"});
        if OMIT_FLUSH{return;}
        output::kernel::flush_pending_for_current(idle);
    }
    pub(crate) fn submit_frame(frame:Result<syscall::nt_compositor::Record,u64>)->u64{
        assert!(nt_window::GUI.unlocked());assert!(GDI.unlocked());
        let frame=frame.unwrap();assert!(nt_window::window_rect_for_current(frame.header.hwnd as u32).is_some());
        // A paint burst ends with a payload-free commit after the idle pass's frames.
        let commit=frame.header.opcode==syscall::nt_compositor::Opcode::Commit;
        EVENTS.lock().unwrap().push(if commit{"commit"}else{"frame"});
        let transport=*TRANSPORT.lock().unwrap();
        if let Some(transport)=transport{return transport(&frame);}
        if commit{assert!(frame.payload.is_empty());return STATUS_SUCCESS;}
        assert_eq!(&frame.payload[PIXELS..PIXELS+4],&0x00abcdefu32.to_le_bytes());STATUS_SUCCESS
    }
    pub fn setup(hwnd:u32){let task=sched::live::current().unwrap();let mut state=ipc::win32_gdi::GdiManager::new();
        let dc=state.acquire_window_dc(hwnd,2,2).unwrap();state.write_dc_pixel(dc,0,0,0xabcdef).unwrap();
        let mut entries=GDI.lock();entries.clear();entries.push(Entry{group:Arc::downgrade(&task.thread_group),state,output_pump:Default::default()});}
    pub fn clean()->bool{GDI.lock()[0].state.pending_outputs().unwrap().is_empty()}
    /// A window-sized paint DC and the coverage one paint of it claims.
    pub fn paint_fixture()->(u32,ipc::win32_window::PaintRegion,ipc::win32_gdi::PaintBacking){
        let mut entries=GDI.lock();let state=&mut entries[0].state;
        let token=state.pending_outputs().unwrap()[0];
        let rect=ipc::win32_gdi::Rect{left:0,top:0,right:2,bottom:2};
        (token.hwnd,ipc::win32_window::PaintRegion::from_rect(ipc::win32_window::WindowRect{left:0,top:0,right:2,bottom:2}).unwrap(),
            ipc::win32_gdi::PaintBacking{width:2,height:2,client:rect})
    }
    /// One paint: merge its coverage into the backing, then ask the pump for a
    /// rate-limited flush, exactly as the paint end does.
    pub fn merge_paint(hwnd:u32,region:&ipc::win32_window::PaintRegion,layout:ipc::win32_gdi::PaintBacking)->Result<(),u64>{
        {
            let mut entries=GDI.lock();let state=&mut entries[0].state;
            let dc=state.create_dc(2,2).unwrap();
            state.fill_rect(dc,ipc::win32_gdi::Rect{left:0,top:0,right:2,bottom:2},0xabcdef).unwrap();
            crate::erase_fixture::paint_frame::merge_region(state,hwnd,dc,region,layout).map_err(|_|1u64)?;
        }
        flush_pending_for_current(false);Ok(())
    }
    pub fn explicit_publish()->u64{
        let prepared={let mut entries=GDI.lock();let state=&mut entries[0].state;
            let token=state.pending_outputs().unwrap()[0];let(w,h,pixels)=state.surface(token.dc).unwrap();
            let record=crate::nt_gdi_frame::snapshot(token.hwnd,1,w,h,pixels,whole(w,h)).unwrap();
            crate::output::reserve_captured(state,token.hwnd,token.dc,record).unwrap()};
        output::kernel::submit_prepared_for_current(Ok(prepared))
    }
}
mod nt_window{
    use super::*;
    const STATUS_SUCCESS:u64=0;pub(super) const STATUS_INVALID_PARAMETER:u64=0xc000000d;const STATUS_INVALID_HANDLE:u64=0xc0000008;
    const STATUS_ACCESS_DENIED:u64=0xc0000022;pub const STATUS_NO_MORE_ENTRIES:u64=0x8000001a;
    const STATUS_QUOTA_EXCEEDED:u64=0xc0000044;pub const STATUS_ALERTED:u64=0x101;
    struct Cleanup;
    impl Cleanup{fn cancel_window<T>(&mut self,_:T){}fn holds_dc(&self,_:u32)->bool{false}fn has_for_tid(&self,_:u64)->bool{false}fn release_property_atom<T>(&mut self,_:T){}}
    pub(super) struct Entry{pub(super) group:Weak<sched::thread_group::ThreadGroup>,pub(super) windows:ipc::win32_window::WindowView,wait:Arc<Wait>,foreground:bool,
        redraw:Cleanup,paint_callbacks:Cleanup,sent:Cleanup,native:bool,menus:ipc::win32_menu::MenuManager,
        key_menu:ipc::win32_window::nonclient_menu::KeyMenuLatch}
    pub(super) static GUI:Lock<Vec<Entry>>=Lock::new(Vec::new());
    static USER_ATOMS:Lock<Cleanup>=Lock::new(Cleanup);
    fn new_entry(group:&Arc<sched::thread_group::ThreadGroup>)->Entry{Entry{group:Arc::downgrade(group),windows:ipc::win32_window::WindowView::private(WindowManager::new()),
        wait:Arc::new(Wait),foreground:false,redraw:Cleanup,paint_callbacks:Cleanup,sent:Cleanup,native:false,
        menus:ipc::win32_menu::MenuManager::new(),key_menu:Default::default()}}
    mod owner{use super::*;
        /// The production entry lookup, which keeps the whole `GuiEntry`
        /// temporary out of the dispatcher's own frame.
        pub(super) fn entry_index(entries:&mut Vec<Entry>,group:&Arc<sched::thread_group::ThreadGroup>)->usize{
            entries.retain(|entry|entry.group.upgrade().is_some());
            if let Some(index)=entries.iter().position(|entry|entry.group.upgrade().is_some_and(|candidate|Arc::ptr_eq(&candidate,group))){return index;}
            entries.push(new_entry(group));entries.len()-1}
        pub(super) fn current_tid()->Option<u64>{sched::live::current().map(|task|task.tid as u64)}
        pub(in crate::nt_window) fn post_to_owner(_:WindowId,_:ipc::win32_window::WinMessage)->bool{panic!("owner posts not covered by this fixture")}}
    // The state accessor the destruction owner reads, as production resolves it.
    mod access{use super::*;
        pub(crate) fn with_state<T>(f:impl FnOnce(&WindowManager)->T)->Option<T>{
            let cur=sched::live::current().filter(|task|task.is_nt_personality())?;
            let entries=GUI.lock();
            let entry=entries.iter().find(|entry|entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
            let value=f(&entry.windows.lock());Some(value)}}
    // These windows have no parent and no desktop parent, so no notice is owed.
    mod parent_notify{use super::*;
        pub(super) fn notify_for_current(_:WindowId,_:ipc::win32_window::Lifetime){}
        pub(super) fn post_desktop(_:&sched::Task,notices:&[(u64,i64)]){assert!(notices.is_empty(),"no desktop notice expected in this fixture");}
        pub(super) fn desktop_destroy_notices(_:&[WindowId],_:&[WindowId])->Vec<(u64,i64)>{Vec::new()}}
    mod drag{pub fn mark_idle_for_current(){}}
    mod icon_display{pub fn installed_current(_:u64){panic!("icons not covered by this fixture")}}
    mod families{pub fn help_context_for_current(_:u64)->u32{panic!("help not covered by this fixture")}}
    mod message_queue{
        pub(crate) enum PostError{SyncOnly,NoWindow,QueueFull}
        pub(crate) fn post_message_current(_:u64,_:u32,_:u64,_:u64)->Result<(),PostError>{panic!("posted messages not covered by this fixture")}
        pub mod modal_live{pub fn next_message(_:ipc::win32_window::MessageFilter,_:Option<i32>)->Option<ipc::win32_window::WinMessage>{panic!("modal retrieval not covered by this fixture")}}
    }
    mod scroll{pub mod track_live{
        pub fn track_nonclient(_:u64,_:i32,_:u64){panic!("scroll tracking not covered by this fixture")}
        pub fn nonclient_hover(_:u64,_:i32,_:bool,_:u64){panic!("scroll tracking not covered by this fixture")}}}
    mod native_input { pub(super) fn install() {} }
    fn valid_window(hwnd:u64)->Option<WindowId>{u32::try_from(hwnd).ok().and_then(WindowId::from_raw)}
    fn message_filter(state:&WindowManager,hwnd:u64,first:u32,last:u32)->Option<MessageFilter>{
        let hwnd=u32::try_from(hwnd).ok().and_then(WindowId::from_raw);state.validate_message_filter(hwnd).ok()?;Some(MessageFilter{hwnd,first,last})}
    fn copy_message(_:syscall::UserPtr<NtWindowMessage>,message:ipc::win32_window::WinMessage,stamp:ipc::win32_window::MessageStamp)->Result<(),syscall::Errno>{*crate::retrieval_status_fixture::STAMP.lock().unwrap()=Some(stamp);if crate::retrieval_status_fixture::copy(message){Ok(())}else{crate::hardware_view_fixture::copy(message)}}
    fn copy_rect(_:syscall::UserPtr<nt::NtWindowRect>,_:ipc::win32_window::WindowRect)->u64{panic!("unexpected rect")}
    fn read_rect(_:syscall::UserPtr<nt::NtWindowRect>)->Option<ipc::win32_window::WindowRect>{panic!("unexpected rect input")}
    struct CreateStructArgs;impl CreateStructArgs{fn empty(_:u64)->Self{Self}}
    enum CreateReturnConvention{NativeStatus}
    mod create{use super::*;pub(super) fn create_window_for_current(_:u64,_:CreateStructArgs,_:CreateReturnConvention,_:u32)->u64{panic!("unexpected create")}}
    // The one destruction owner and the canonical release, compiled from
    // production; this fixture's windows have no procedure to call.
    pub(crate) mod winproc{pub enum LParam<'a>{Value(u64),Kernel(&'a mut [u8])}pub struct CallKind;impl CallKind{pub const SENT:Self=Self;}
        pub fn call_window_proc(_:u64,_:u32,_:u64,_:LParam<'_>,_:CallKind)->u64{panic!("no procedure in this fixture")}
        // The CBT codes and records from production; no CBT hook is installed here.
        pub(crate) use crate::winproc_cbt as cbt;
        pub fn call_cbt(_:i32,_:u64,_:cbt::CbtParam<'_>)->bool{false}}
    mod destroy{include!(concat!(env!("CARGO_MANIFEST_DIR"),"/src/nt_window/destroy.rs"));}
    mod release{include!(concat!(env!("CARGO_MANIFEST_DIR"),"/src/nt_window/release.rs"));}
    mod paint_callbacks{pub fn cancel_window_current(_:u64){}}
    fn clipboard_forget_window(_:WindowId){}
    fn clipboard_release_owner(_:WindowId){}
    mod control_color{pub fn for_current(_:u64,_:u32,_:u64)->Option<u64>{None}}
    mod erase_background{pub mod kernel{pub fn for_current(_:u32,_:u64,_:u64)->Option<u64>{None}}}
    mod desktop{pub fn resolve_for_current()->Option<u32>{Some(crate::set_cursor_fixture::desktop())}
        pub(crate) fn is_desktop_window_for_current(_:u32)->bool{false}
}
    mod default_paint{pub fn for_current(_:u64)->u64{0}}
    mod retrieval{pub fn pump(){crate::retrieval_status_fixture::pump()}}
    pub(super) mod paint{
        pub fn begin(_:u64,_:syscall::UserPtr<syscall::nt::NtWindowRect>)->u64{panic!("unexpected paint")}
        pub fn backing_for_current(hwnd:u32)->Option<ipc::win32_gdi::PaintBacking>{
            assert!(crate::nt_gdi::GDI.unlocked());
            let(bounds,_)=super::window_rect_for_current(hwnd)?;
            let(width,height)=(bounds.right-bounds.left,bounds.bottom-bounds.top);
            Some(ipc::win32_gdi::PaintBacking{width,height,client:ipc::win32_gdi::Rect{left:0,top:0,right:width,bottom:height}})
        }
    }
    mod caret{pub mod blink{pub fn expire_for_current(_:u64)->u64{0}pub fn retrieval_deadline_for_current()->Option<u64>{None}}}
    mod paint_cleanup{pub fn window_for_current(_:u64){}}
    // The pump profile reports to the console, which this fixture has none of.
    mod pump_profile{pub fn note_retrieval(){}}
    pub(crate) use crate::position_fixture as position;
    pub(crate) mod internal_message{pub(crate) use crate::internal_message::*;
        pub fn ime_target_for_current(_:u64)->Option<u64>{panic!("IME not covered by this fixture")}}
    /// The activation owner: its hosted policy from production; the live
    /// SetFocus and hide handoff are outside this fixture.
    pub(crate) mod activation{pub(crate) use crate::activation::*;
        pub fn set_focus_for_current(_:u64)->u64{panic!("SetFocus not covered by this fixture")}
        pub fn activate_other_window_for_current(_:u64){panic!("activation handoff not covered by this fixture")}}
    pub(crate) mod send{pub(crate) use crate::send::Queue;pub fn cancel_window<T>(_:&T,_:u64){} pub(super) use crate::mouse_activate_fixture::send_current;
        pub fn send_for_current(_:u64,_:u32,_:u64,_:u64)->u64{panic!("plain sends not covered by this fixture")}}
    mod nonclient_frame {
        pub fn nc_paint_for_current(_:u64)->Option<u64>{panic!("nonclient paint not covered by this fixture")}
        pub fn nc_calc_size_for_current(_:u64,_:u64,_:u64)->Option<u64>{panic!("nonclient layout not covered by this fixture")}
        pub fn default_nc_paint(_:u64){panic!("nonclient paint not covered by this fixture")}
    }
    mod menu_raw{pub mod bar{
        pub fn nc_paint_for_current(_:u64)->Option<u64>{None}
        pub fn nc_calc_size_for_current(_:u64,_:u64)->Option<u64>{None}
        pub fn hit_test_for_current(_:u64,_:i64)->Option<i16>{None}
        pub fn default_proc_for_current(_:u64,_:u32,_:u64,_:i64)->Option<u64>{None}}
        pub fn cancel_mode_for_current(_:u64)->u64{panic!("menus not covered by this fixture")}
        pub fn get_system_menu(_:u64,_:bool)->u64{panic!("menus not covered by this fixture")}
        pub fn track_popup_at(_:u64,_:u32,_:i32,_:i32,_:u64)->u64{panic!("menus not covered by this fixture")}
        pub fn top_popup_window()->Option<u64>{panic!("menus not covered by this fixture")}
        pub fn menu_item_from_point(_:u64,_:u64,_:i32,_:i32)->u64{panic!("menus not covered by this fixture")}
        pub fn context_help_id(_:u64)->u32{panic!("menus not covered by this fixture")}}
    pub(super) mod hardware{
        mod delivery {
            use crate::{sched, timekeeper};
            include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/nt_window/hardware/delivery.rs"));
        }
        pub(crate) use delivery::{deliver_for_current, note_get};
        #[derive(Clone,Copy,Debug,Eq,PartialEq)]pub struct Selected{pub id:u64,pub message:ipc::win32_window::WinMessage}
        #[derive(Clone,Debug,Eq,PartialEq)]pub enum Stage{Ready,Drained(u64),Next(u64),Again,Prepared(Box<Selected>)}
        pub fn process_for_current(_:syscall::nt::NtWindowCall)->Stage{crate::hardware_view_fixture::stage()}}
    mod bridge{pub fn publish_destroy_current(hwnd:u64)->Result<(),()>{crate::teardown_fixture::publish(hwnd)}pub fn publish_visibility_current(_:u64)->Result<(),()>{Ok(())}
        pub fn publish_title_current(_:u64)->Result<(),()>{Ok(())}pub fn publish_geometry_current(_:u64)->Result<(),()>{Ok(())}}
    // Every show and the default procedure's show messages belong to the show owner.
    pub(crate) mod show_window{
        pub mod policy{pub const SW_SHOW:u32=5;}
        pub(crate) use crate::show_commit as commit;
        pub fn show_for_current(_:u64,_:u32)->u64{panic!("show not covered by this fixture")}
        pub fn show_owned_popups_for_current(_:u64,_:bool){panic!("owned popups not covered by this fixture")}
        pub fn owned_popup_default_for_current(_:u64,_:bool){panic!("owned popups not covered by this fixture")}
        pub fn window_pos_changing_for_current(_:u64,_:u64,_:bool)->u64{panic!("position defaults not covered by this fixture")}
    }
    pub mod production{include!(concat!(env!("CARGO_MANIFEST_DIR"),"/src/nt_window/dispatch.rs"));}
    // The one default window procedure, compiled from production; effects
    // this fixture does not drive are seams that fail if reached.
    type GuiEntry=Entry;
    mod def_window_proc{include!(concat!(env!("CARGO_MANIFEST_DIR"),"/src/nt_window/def_window_proc.rs"));}
    pub(crate) use production::dispatch;
    mod redraw{pub fn for_current(_:u64,_:u64,_:u64,_:u32)->u64{panic!("redraw not covered by this fixture")}}
    mod user_input{pub fn release_capture_for_current()->bool{panic!("capture not covered by this fixture")}
        pub fn set_capture_for_current(_:u64,_:u32)->Option<u64>{panic!("capture not covered by this fixture")}
        pub fn message_stamp_for_current()->ipc::win32_window::MessageStamp{panic!("stamp not covered by this fixture")}
        pub fn set_window_icon_for_current(_:u64,_:u64,_:u64)->Option<u64>{panic!("icons not covered by this fixture")}
        pub fn load_image_for_current(_:u64,_:u64,_:u32,_:(i32,i32),_:u32)->u64{panic!("images not covered by this fixture")}
        pub fn cursor_pos_for_current()->Option<(i32,i32)>{panic!("cursor not covered by this fixture")}
        pub fn activate_keyboard_layout_for_current(_:u64)->Result<u64,()>{panic!("layouts not covered by this fixture")}}
    fn window_text_length_for_current(_:u64)->Option<u64>{panic!("text not covered by this fixture")}
    fn set_window_text_for_current(_:u64,_:&[u16])->Result<(),()>{panic!("text not covered by this fixture")}
    fn internal_window_text_for_current(_:u64,_:&mut Vec<u16>)->Option<()>{panic!("text not covered by this fixture")}
    mod dwm_frame{pub fn extend_for_current(_:u64,_:i32,_:i32,_:i32,_:i32)->u64{panic!("frame extension not covered by this fixture")}}
    mod client_surface{pub fn bind_for_current(_:u64,_:u64,_:u64)->u64{panic!("client surfaces not covered by this fixture")}}
    fn creation_dpi_context_for_current()->u32{panic!("window creation not covered by this fixture")}
    pub(super) fn setup()->u32{let task=sched::live::current().unwrap();let mut entry=new_entry(&task.thread_group);
        let hwnd=entry.windows.lock().create(task.tid as u64,None,0).unwrap();
        entry.windows.lock().set_rect(hwnd,ipc::win32_window::WindowRect{left:0,top:0,right:2,bottom:2}).unwrap();
        entry.windows.lock().set_visible(hwnd,true).unwrap();
        let mut entries=GUI.lock();entries.clear();entries.push(entry);hwnd.raw()}
    pub fn window_rect_for_current(hwnd:u32)->Option<(ipc::win32_window::WindowRect,bool)>{
        let task=sched::live::current()?;let entries=GUI.lock();let entry=entries.iter().find(|e|e.group.ptr_eq(&Arc::downgrade(&task.thread_group)))?;
        let hwnd=WindowId::from_raw(hwnd)?;let state=entry.windows.lock();let found=(state.rect(hwnd)?,state.get(hwnd)?.is_visible());Some(found)}
    pub(super) fn deliver_test_event(hwnd:u32){
        let mut entries=GUI.lock();
        crate::protocol_fixture::deliver_gui_event(&mut entries[0].windows.lock(),hwnd);
    }
}
fn setup(){
    *nt_gdi::TRANSPORT.lock().unwrap()=None;
    EVENTS.lock().unwrap().clear();let group=Arc::new(sched::thread_group::ThreadGroup);
    sched::CURRENT.with(|c|*c.borrow_mut()=Some(Arc::new(sched::Task{thread_group:group,tid:41})));
    let hwnd=nt_window::setup();nt_gdi::setup(hwnd);
}
fn call(service:nt::NtService)->NtCall{NtCall{service,args:syscall::SyscallArgs{a0:0x1000,a1:0,a2:0,a3:0,a4:0,a5:0}}}
#[test]
fn actual_empty_peek_flushes_after_gui_unlock_before_return(){
    let _serial=SERIAL.lock().unwrap();setup();
    assert_eq!(nt_window::production::dispatch(call(nt::NtService::PeekMessage)),Some(nt_window::STATUS_NO_MORE_ENTRIES));
    assert_eq!(*EVENTS.lock().unwrap(),["busy","idle","frame","present","commit"]);
    assert!(nt_gdi::clean());
}
#[test]
fn actual_empty_get_flushes_after_gui_unlock_before_wait(){
    let _serial=SERIAL.lock().unwrap();setup();
    assert_eq!(nt_window::production::dispatch(call(nt::NtService::GetMessage)),Some(nt_window::STATUS_ALERTED));
    assert_eq!(*EVENTS.lock().unwrap(),["busy","idle","frame","present","commit","wait"]);
}
#[test]
fn actual_explicit_submit_finishes_reserved_backing_outside_gui_and_gdi_locks(){
    let _serial=SERIAL.lock().unwrap();setup();assert_eq!(nt_gdi::explicit_publish(),0);
    assert_eq!(*EVENTS.lock().unwrap(),["frame"]);assert!(nt_gdi::clean());
}

/// A burst of paints reaches the desktop as one frame. The reference lets
/// drawing accumulate a surface's damage bounds and leaves the flush to the
/// message pump, so the number of frames a burst costs is set by the pump's
/// schedule, not by how many times the application painted.
#[test]
fn actual_a_burst_of_paints_costs_one_frame_not_one_per_paint() {
    let _serial = SERIAL.lock().unwrap(); setup();
    let (hwnd, region, layout) = nt_gdi::paint_fixture();
    for _ in 0..13 { assert_eq!(nt_gdi::merge_paint(hwnd, &region, layout), Ok(())); }
    assert!(!EVENTS.lock().unwrap().iter().any(|event| *event == "frame"),
        "a paint accumulates coverage; it does not hand a frame over");
    assert!(!nt_gdi::clean(), "the burst is owed to the desktop");
    nt_gdi::flush_pending_for_current(true);
    assert_eq!(EVENTS.lock().unwrap().iter().filter(|event| **event == "frame").count(), 1,
        "thirteen paints reach the desktop as one frame");
    assert!(nt_gdi::clean());
}

/// The busy flush a paint asks for is refused inside the grace period after an
/// idle one and allowed outside it, which is what keeps an application that
/// never goes idle from paying a frame per paint while still reaching the
/// screen.
#[test]
fn actual_the_busy_flush_grace_period_bounds_a_never_idle_application() {
    let mut pump = crate::output::OutputPump::default();
    const GRACE_NS: u64 = 50_000_000;
    assert!(pump.allow(true, 1_000), "an idle point always flushes");
    assert!(!pump.allow(false, 1_000 + GRACE_NS - 1), "inside the grace period a paint does not flush");
    assert!(pump.allow(false, 1_000 + GRACE_NS), "outside it, a never-idle application still reaches the screen");
    assert!(pump.allow(false, 1_000 + GRACE_NS * 4), "and keeps reaching it");
    assert!(pump.allow(true, 1_000 + GRACE_NS * 4), "an idle point restarts the period");
    assert!(!pump.allow(false, 1_000 + GRACE_NS * 4 + 1));
}

/// A burst-ending commit, which carries no pixels.
fn is_commit(record: &syscall::nt_compositor::Record) -> bool { record.header.opcode == syscall::nt_compositor::Opcode::Commit }

/// Whole-surface coverage, the damage a fixture with no narrower one sends.
fn whole(width: i32, height: i32) -> syscall::nt_compositor::Damage {
    syscall::nt_compositor::Damage { left: 0, top: 0, right: width, bottom: height }
}

/// First pixel byte of a frame payload, after the extent, format and damage.
const PIXELS: usize = syscall::nt_compositor::FRAME_HEADER_BYTES;
