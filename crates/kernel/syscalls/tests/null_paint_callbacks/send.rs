//! Only recipient execution is simulated; the production callback queue selects messages in order.
use super::*;
#[path="../../src/nt_window/send/work.rs"]mod work;
pub(crate) use work::Queue;
/// The recipient's procedure runs synchronously: NC paint, then erase, each drawing one pixel.
pub(crate) fn send_current(hwnd:u64,message:u32,wparam:u64,_:u64)->Result<u64,()>{
    assert!(GUI.0.try_lock().is_ok());assert!(GDI.try_lock().is_ok());assert_eq!(hwnd,1);
    let (event,x,color)=match message{0x85=>(Event::Nc,0,0x123456),0x14=>(Event::Erase,1,0x654321),_=>panic!("unexpected callback message")};
    ENV.with(|e|{let mut e=e.borrow_mut();
        assert_eq!(e.events,if message==0x85{vec![]}else{vec![Event::Nc]},"NC paint precedes erase; nothing else runs first");
        assert!(e.copies.is_empty());e.sent.push(message);});
    let dc={let entries=GUI.lock();let dc=entries[0].windows.lock().paint_session(WindowId::from_raw(1).unwrap()).unwrap().dc;dc};
    {let mut gdi=GDI.lock().unwrap();let state=gdi.as_mut().unwrap();assert!(state.contains_object(dc),"the DC outlives every callback");
        if message==0x85{assert!(wparam>1);assert!(state.region_snapshot(wparam as u32).is_ok());}else{assert_eq!(wparam,dc as u64);}
        if !OMIT_CALLBACK_PIXELS_CONTROL{state.write_dc_pixel(dc,x,0,color).unwrap();}
    }
    ENV.with(|e|e.borrow_mut().events.push(event));
    Ok(1)
}
