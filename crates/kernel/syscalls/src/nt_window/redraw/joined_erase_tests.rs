use super::*;
use win32_window::{WindowId,RDW_ERASE,RDW_ERASENOW,RDW_INVALIDATE,RDW_NOCHILDREN,RDW_UPDATENOW};

// Wine 10.20 dce.c erase_now: auxiliary callbacks leave client damage pending;
// NtUserRedrawWindow chooses UPDATENOW before ERASENOW.
#[test]
fn raw_erasenow_first_use_retains_pixels_without_beginpaint() {
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    procedure(|_,msg,dc|{assert_eq!(msg,0x14);GDI.lock().unwrap().fill_rect(dc as u32,win32_gdi::Rect{left:0,top:0,right:10,bottom:10},0xabcdef).unwrap();1});
    assert_eq!(redraw::for_current(1,0,0,RDW_INVALIDATE|RDW_ERASE|RDW_ERASENOW|RDW_NOCHILDREN),1);
    let calls=CALLS.lock().unwrap().clone();assert_eq!(calls.len(),1);
    let(tid,hwnd,msg,dc,lp)=calls[0];assert_eq!((tid,hwnd,msg,lp),(2,1,0x14,0));
    assert!(GDI.lock().unwrap().validate_dc(dc as u32).is_err());
    let backing=nt_gdi::acquire_window_dc_for_current(1,10,10) as u32;
    assert!(GDI.lock().unwrap().pixels(backing).unwrap().iter().all(|p|*p==0xabcdef));
    assert_eq!(nt_gdi::release_window_dc_for_current(1,backing),0);
    let entries=GUI.lock();let id=WindowId::from_raw(1).unwrap();
    assert!(entries[0].windows.lock().paint_session(id).is_err());
    let pending=entries[0].windows.lock().erase_damage(id).unwrap();
    assert!(!pending.region.is_empty());assert!(!pending.erase);assert!(!pending.delayed_erase);
}

#[test]
fn raw_erasenow_cross_thread_runs_recipient_then_returns_sender_bool() {
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    procedure(|_,_,_|0);
    let other=group.clone();
    let sender=std::thread::spawn(move||{current(&other,1);redraw::for_current(1,0,0,RDW_INVALIDATE|RDW_ERASE|RDW_ERASENOW|RDW_NOCHILDREN)});
    until(send::has_current);
    assert!(send::pump_current());
    assert_eq!(sender.join().unwrap(),1);
    let calls=CALLS.lock().unwrap().clone();assert_eq!(calls.len(),1);
    assert_eq!((calls[0].0,calls[0].1,calls[0].2),(2,1,0x14));
    assert!(GDI.lock().unwrap().validate_dc(calls[0].3 as u32).is_err());
    assert!(GUI.lock()[0].windows.lock().erase_damage(WindowId::from_raw(1).unwrap()).unwrap().delayed_erase);
}

#[test]
fn raw_updatenow_wins_over_erasenow() {
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    assert_eq!(redraw::for_current(1,0,0,RDW_ERASENOW|RDW_UPDATENOW|RDW_NOCHILDREN),1);
    assert_eq!(*CALLS.lock().unwrap(),vec![(2,1,15,0,0)]);
}

#[test]
fn raw_erasenow_allchildren_completes_both_without_consuming_parent_damage() {
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    procedure(|_,_,_|1);
    assert_eq!(redraw::for_current(1,0,0,RDW_INVALIDATE|RDW_ERASE|RDW_ERASENOW|win32_window::RDW_ALLCHILDREN),1);
    // Inherited FRAME requests a real WM_NCPAINT for the child before erase.
    let calls=CALLS.lock().unwrap().iter().map(|call|(call.1,call.2)).collect::<Vec<_>>();
    assert_eq!(calls,vec![(1,0x14),(2,0x85),(2,0x14)]);
    for hwnd in [1,2]{assert!(!GUI.lock()[0].windows.lock().erase_damage(WindowId::from_raw(hwnd).unwrap()).unwrap().region.is_empty());}
}

#[test]
fn foreign_thread_disposal_releases_prepared_handles_without_running_a_procedure() {
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,1);
    let dc=nt_gdi::create_paint_dc_for_current(10,10).unwrap();
    let region=win32_window::PaintRegion::from_rect(win32_window::WindowRect{left:0,top:0,right:10,bottom:10}).unwrap();
    let nc_region=nt_gdi::create_region_for_current(region.try_copy().unwrap()).unwrap();
    let client_region=nt_gdi::create_region_for_current(region).unwrap();
    let p=redraw::erase::ErasePrepared{hwnd:1,dc,nc_region,client_region,tid:1,
        layout:win32_gdi::PaintBacking{width:10,height:10,client:win32_gdi::Rect{left:0,top:0,right:10,bottom:10}}};
    current(&group,2);paint_callbacks::dispose_for_current(paint_callbacks::Completion::Erase(p));
    for h in [dc,nc_region,client_region]{assert!(!GDI.lock().unwrap().contains_object(h));}
    assert!(CALLS.lock().unwrap().is_empty());
}

#[test]
fn raw_erase_cancel_keeps_live_dc_until_callback_returns_then_fails() {
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    procedure(|hwnd,_,dc|{
        paint_callbacks::cancel_window_current(hwnd);
        assert!(GDI.lock().unwrap().contains_object(dc as u32),"the running procedure still holds its DC");1
    });
    assert_eq!(redraw::for_current(1,0,0,RDW_INVALIDATE|RDW_ERASE|RDW_ERASENOW|RDW_NOCHILDREN),0);
    let dc=CALLS.lock().unwrap()[0].3 as u32;
    assert!(GDI.lock().unwrap().validate_dc(dc).is_err());
}

#[test]
fn raw_erase_geometry_change_rejects_old_surface_and_cleans_resources() {
    let _serial=SERIAL.lock().unwrap();let group=setup();current(&group,2);
    procedure(|hwnd,_,_|{
        GUI.lock()[0].windows.lock().set_rect(WindowId::from_raw(hwnd as u32).unwrap(),win32_window::WindowRect{left:0,top:0,right:20,bottom:20}).unwrap();1
    });
    assert_eq!(redraw::for_current(1,0,0,RDW_INVALIDATE|RDW_ERASE|RDW_ERASENOW|RDW_NOCHILDREN),0);
    let dc=CALLS.lock().unwrap()[0].3 as u32;
    assert!(GDI.lock().unwrap().validate_dc(dc).is_err());
}
