//! Drawing-callback seam; DC acquisition/release uses real canonical GUI/GDI owners.
use super::*;
use win32_gdi::{GdiManager,DcLeaseRequest};
type Draw=Box<dyn FnMut(&[u8])>;
pub(crate) struct State {pub gdi:GdiManager,pub calls:Vec<Vec<u8>>,pub released:Vec<u32>,pub acquired:Vec<(u32,u32,u32)>,pub fail_dc:bool,pub fail_callback:bool}
impl Default for State {fn default()->Self{Self{gdi:GdiManager::new(),calls:Vec::new(),released:Vec::new(),acquired:Vec::new(),fail_dc:false,fail_callback:false}}}
thread_local!{pub(crate) static STATE:RefCell<State>=RefCell::new(State::default());
    static DRAW:RefCell<Option<Draw>>=const{RefCell::new(None)};}
pub(crate) fn reset(){STATE.with(|s|*s.borrow_mut()=State::default());DRAW.with(|d|*d.borrow_mut()=None);}
/// What the client's drawing callback does with its record while the DC is held.
pub(crate) fn on_draw(body:impl FnMut(&[u8])+'static){DRAW.with(|d|*d.borrow_mut()=Some(Box::new(body)));}
pub(crate) fn get_dc_ex_for_current(hwnd:u32,region:u32,flags:u32)->u64{
    assert!(nt_window::GUI.0.try_lock().is_ok());
    STATE.with(|s|s.borrow_mut().acquired.push((hwnd,region,flags)));
    if STATE.with(|s|s.borrow().fail_dc){return 0;}
    let context={let entries=nt_window::GUI.lock();let Some(window)=win32_window::WindowId::from_raw(hwnd)else{return 0;};
        let Ok(context)=entries[0].windows.lock().dc_lease_context(window,flags)else{return 0;};context};
    STATE.with(|s|{let mut s=s.borrow_mut();let g=&mut s.gdi;
        let backing=g.acquire_window_dc(context.backing_hwnd,context.backing_width,context.backing_height).unwrap();
        g.acquire_dc_lease(DcLeaseRequest{hwnd,backing_hwnd:context.backing_hwnd,backing,origin:context.origin,
            screen_origin:context.screen_origin,width:context.logical_width,height:context.logical_height,
            flags:context.flags,owner:context.owner,visible:context.visible,clip_handle:region}).unwrap()as u64})
}
pub(crate) fn release_dc_lease_for_current(dc:u32)->bool{
    assert!(nt_window::GUI.0.try_lock().is_ok());
    STATE.with(|s|{let mut s=s.borrow_mut();s.released.push(dc);s.gdi.release_dc_lease(dc).is_ok()})
}
/// The synchronous client callback: record it, run the drawing body, return.
pub(crate) fn call(entry:nt_user_callback::sync::Entry,bytes:&[u8])->Result<nt_user_callback::sync::Reply,u64>{
    assert!(nt_window::GUI.0.try_lock().is_ok());let nt_user_callback::sync::Entry::Dispatcher{id}=entry;assert_eq!(id,8);
    let fail=STATE.with(|s|{let mut s=s.borrow_mut();s.calls.push(bytes.to_vec());s.fail_callback});
    if fail{return Err(0xc000000d);}
    let body=DRAW.with(|d|d.borrow_mut().take());
    if let Some(mut body)=body{body(bytes);DRAW.with(|d|{let mut d=d.borrow_mut();if d.is_none(){*d=Some(body);}});}
    Ok(nt_user_callback::sync::Reply)
}
pub(crate) fn latest()->Vec<u8>{STATE.with(|s|s.borrow().calls.last().unwrap().clone())}
