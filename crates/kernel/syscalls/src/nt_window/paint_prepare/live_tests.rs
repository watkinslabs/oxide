use super::*;
#[path = "../show_window/tests/commit.rs"]
mod commit;
use commit::CommitShow;
use ipc::win32_window::{WindowId,WindowRect,WindowPosition,RDW_INVALIDATE,RDW_ERASE,RDW_FRAME,RDW_VALIDATE,RDW_NOFRAME};
fn setup(flags:u32)->(u32,u32){
    let group=Arc::new(thread_group::ThreadGroup);ENV.with(|e|*e.borrow_mut()=Env{task:Some(Task{tid:7,thread_group:group.clone()}),..Default::default()});send::reset();
    let mut state=WindowManager::new();let id=state.create(7,None,0).unwrap();
    state.apply_position(7,WindowPosition{window:id,rect:WindowRect{left:0,top:0,right:10,bottom:10},client:None,order:None,visible:Some(true),flags:0x18}).unwrap();
    if flags!=0{let region=PaintRegion::from_rect(WindowRect{left:0,top:0,right:2,bottom:2}).unwrap();state.redraw_damage(id,Some(&region),flags,false).unwrap();}
    state.begin_paint(id).unwrap();let mut gdi=GdiManager::new();let dc=gdi.create_dc(10,10).unwrap();state.bind_paint_dc(id,dc).unwrap();
    *GDI.lock().unwrap()=Some(gdi);*GUI.lock()=vec![Entry{group:Arc::downgrade(&group),windows:ipc::win32_window::WindowView::private(state),paint_callbacks:paint_callbacks::Queue::new(),sent:send::Queue::new()}];(id.raw(),dc)
}
#[test]fn actual_begin_installs_exact_clip_then_only_final_callback_writes_paintstruct(){
    let _serial=SERIAL.lock().unwrap();let (hwnd,dc)=setup(RDW_INVALIDATE|RDW_ERASE);
    assert_eq!(paint_prepare::begin_for_current(hwnd,dc,4096,0,run),0x103);
    let (resources,p)=ENV.with(|e|{let e=e.borrow();assert!(e.bytes.is_empty());e.pending.unwrap()});
    assert!(resources.erase);assert!(!resources.delayed);assert!(!resources.empty_clip);assert_eq!(resources.dc,dc as u64);
    assert_eq!(paint_prepare::finish_for_current(p,Ok(false)),dc as u64);
    ENV.with(|e|assert_eq!(u32::from_le_bytes(e.borrow().bytes[8..12].try_into().unwrap()),0));
    assert!(GUI.lock()[0].windows.lock().validate_paint_session(WindowId::from_raw(hwnd).unwrap(),dc).is_ok());
}
#[test]fn actual_empty_clip_keeps_delayed_separate_and_retiring_cleanup_releases_dc(){
    let _serial=SERIAL.lock().unwrap();let (hwnd,dc)=setup(0);
    GUI.lock()[0].windows.lock().finish_paint_erase(WindowId::from_raw(hwnd).unwrap(),dc,true).unwrap();
    assert_eq!(paint_prepare::begin_for_current(hwnd,dc,4096,0,run),0x103);
    let (r,p)=ENV.with(|e|e.borrow().pending.unwrap());assert!(!r.erase);assert!(r.delayed);assert!(r.empty_clip);
    paint_prepare::discard_for_current(p);assert!(delete_paint_dc_current(dc).is_err());
    assert!(GUI.lock()[0].windows.lock().paint_session(WindowId::from_raw(hwnd).unwrap()).is_err());
}
#[test]fn actual_partial_nonclient_cannot_use_whole_window_sentinel(){
    let _serial=SERIAL.lock().unwrap();let (hwnd,dc)=setup(RDW_INVALIDATE|RDW_FRAME);
    assert_eq!(paint_prepare::begin_for_current(hwnd,dc,4096,1,run),0);
    assert!(ENV.with(|e|e.borrow().pending.is_none()));assert!(delete_paint_dc_current(dc).is_err());
}
fn tid(tid:usize){ENV.with(|e|e.borrow_mut().task.as_mut().unwrap().tid=tid);}
#[test]fn factory_partial_nc_uses_real_region_then_erase_and_terminal_milestone(){
    let _serial=SERIAL.lock().unwrap();let(hwnd,dc)=setup(RDW_INVALIDATE|RDW_ERASE|RDW_FRAME);
    send::procedure(|message,wparam|{
        if message==0x85{
            ENV.with(|e|{let e=e.borrow();assert_eq!(e.milestones,0);assert!(e.bytes.is_empty());});
            assert!(wparam>1);assert_eq!(GDI.lock().unwrap().as_ref().unwrap().region_snapshot(wparam as u32).unwrap().bounds(),Some(WindowRect{left:0,top:0,right:2,bottom:2}));
            u64::MAX
        }else{LRESULT_0X103}
    });
    assert_eq!(paint_prepare::prepare_for_current(hwnd,dc,4096),dc as u64);
    let region=ENV.with(|e|{let e=e.borrow();assert_eq!(e.messages.iter().map(|m|m.1).collect::<Vec<_>>(),[0x85,0x14]);e.messages[0].2 as u32});
    ENV.with(|e|assert_eq!(e.borrow().milestones,1));assert!(GDI.lock().unwrap().as_ref().unwrap().region_snapshot(region).is_err());
}
#[test]fn foreign_destroy_inside_the_procedure_keeps_active_resources_until_it_returns_failed(){
    let _serial=SERIAL.lock().unwrap();let(hwnd,dc)=setup(RDW_INVALIDATE|RDW_ERASE|RDW_FRAME);
    send::procedure(move|_,_|{
        tid(8);
        {let mut entries=GUI.lock();entries[0].windows.lock().destroy(WindowId::from_raw(hwnd).unwrap()).unwrap();entries[0].paint_callbacks.cancel_window(hwnd as u64);}
        paint_callbacks::cancel_window_current(hwnd as u64);send::cancel_window(hwnd as u64);
        assert!(GUI.lock()[0].paint_callbacks.holds_dc(dc));
        assert!(GUI.lock()[0].paint_callbacks.take_window(hwnd as u64).is_none());
        tid(7);1
    });
    assert_eq!(paint_prepare::prepare_for_current(hwnd,dc,4096),0);assert!(delete_paint_dc_current(dc).is_err());
    ENV.with(|e|{let e=e.borrow();assert_eq!(e.messages.len(),1);assert_eq!(e.milestones,0);assert!(e.bytes.is_empty());});
}
#[test]fn erase_foreign_destroy_and_recipient_exit_do_not_release_active_nc_resources_early(){
    let _serial=SERIAL.lock().unwrap();
    for recipient_exit in [false,true]{
        let(hwnd,_)=setup(0);let id=WindowId::from_raw(hwnd).unwrap();
        let region=PaintRegion::from_rect(WindowRect{left:0,top:0,right:2,bottom:2}).unwrap();
        GUI.lock()[0].windows.lock().redraw_damage(id,Some(&region),RDW_INVALIDATE|RDW_ERASE|RDW_FRAME,false).unwrap();
        tid(8);
        send::procedure(move|_,nc|{
            {let mut entries=GUI.lock();entries[0].windows.lock().destroy(id).unwrap();entries[0].paint_callbacks.cancel_window(hwnd as u64);}
            paint_callbacks::cancel_window_current(hwnd as u64);send::cancel_window(hwnd as u64);
            assert!(send::reply_pending());assert!(GDI.lock().unwrap().as_ref().unwrap().contains_object(nc as u32));
            if recipient_exit{send::cancel_sender(7);assert!(!send::reply_pending());}
            u64::MAX
        });
        assert_eq!(redraw::erase::begin_for_current(hwnd),0,"a cancelled reply fails the erase");
        let nc=ENV.with(|e|e.borrow().messages[0].2 as u32);
        assert!(!GDI.lock().unwrap().as_ref().unwrap().contains_object(nc));
        paint_callbacks::cancel_window_current(hwnd as u64);
        ENV.with(|e|{let e=e.borrow();assert_eq!(e.messages.len(),1);assert_eq!(e.deletions.iter().filter(|h|**h==nc).count(),1);});
    }
}
#[test]fn factory_send_failure_and_thread_exit_release_owned_payloads(){
    let _serial=SERIAL.lock().unwrap();
    for fail in [false,true]{let(hwnd,dc)=setup(RDW_INVALIDATE|RDW_ERASE);
        ENV.with(|e|e.borrow_mut().fail_send=fail);
        send::procedure(|_,_|{paint_callbacks::cancel_current_thread();0});
        assert_eq!(paint_prepare::prepare_for_current(hwnd,dc,4096),0);
        assert!(delete_paint_dc_current(dc).is_err());ENV.with(|e|assert_eq!(e.borrow().milestones,0));
    }
}
#[test]fn immediate_erase_lresult_103_is_completion_not_pending_and_zero_retains_erase(){
    let _serial=SERIAL.lock().unwrap();
    for value in [0,LRESULT_0X103,u64::MAX]{let(hwnd,dc)=setup(RDW_INVALIDATE|RDW_ERASE);
        ENV.with(|e|e.borrow_mut().immediate=Some(value));
        assert_eq!(paint_prepare::prepare_for_current(hwnd,dc,4096),dc as u64);
        ENV.with(|e|{let e=e.borrow();assert_eq!(e.milestones,1);
            assert_eq!(u32::from_le_bytes(e.bytes[8..12].try_into().unwrap()),u32::from(value==0));});
    }
}
#[test]fn nested_child_nc_region_uses_canonical_screen_client_origin(){
    let _serial=SERIAL.lock().unwrap();let(parent,_)=setup(0);
    let child={let mut entries=GUI.lock();let state=&mut entries[0].windows.lock();
        state.apply_position(7,WindowPosition{window:WindowId::from_raw(parent).unwrap(),rect:WindowRect{left:100,top:200,right:140,bottom:240},client:Some(WindowRect{left:105,top:210,right:135,bottom:235}),order:None,visible:None,flags:0x10}).unwrap();
        let child=state.create(7,WindowId::from_raw(parent),0).unwrap();
        state.apply_position(7,WindowPosition{window:child,rect:WindowRect{left:5,top:6,right:15,bottom:16},client:Some(WindowRect{left:7,top:9,right:14,bottom:15}),order:None,visible:Some(true),flags:0x18}).unwrap();
        let region=PaintRegion::from_rect(WindowRect{left:0,top:0,right:2,bottom:2}).unwrap();
        state.redraw_damage(child,Some(&region),RDW_INVALIDATE|RDW_FRAME,false).unwrap();state.begin_paint(child).unwrap();child
    };
    let dc=GDI.lock().unwrap().as_mut().unwrap().create_dc(10,10).unwrap();GUI.lock()[0].windows.lock().bind_paint_dc(child,dc).unwrap();
    send::procedure(|message,region|{
        if message==0x85{assert_eq!(GDI.lock().unwrap().as_ref().unwrap().region_snapshot(region as u32).unwrap().bounds(),Some(WindowRect{left:112,top:219,right:114,bottom:221}));}
        1
    });
    let _=paint_prepare::prepare_for_current(child.raw(),dc,4096);
    ENV.with(|e|assert_eq!(e.borrow().messages[0].1,0x85));
}
#[test]fn erase_payload_terminal_disposal_and_cross_thread_admission_use_erase_owner(){
    let _serial=SERIAL.lock().unwrap();let(hwnd,_)=setup(0);
    let id=WindowId::from_raw(hwnd).unwrap();let region=PaintRegion::from_rect(WindowRect{left:0,top:0,right:2,bottom:2}).unwrap();
    GUI.lock()[0].windows.lock().redraw_damage(id,Some(&region),RDW_INVALIDATE|RDW_ERASE,false).unwrap();
    tid(8);
    send::procedure(|_,_|0);
    assert_eq!(redraw::erase::begin_for_current(hwnd),1);
    GUI.lock()[0].windows.lock().redraw_damage(id,Some(&region),RDW_INVALIDATE|RDW_ERASE,false).unwrap();
    send::procedure(|_,dc|{
        paint_callbacks::cancel_current_thread();send::cancel_sender(8);
        assert!(send::reply_pending(),"a retiring sender does not end the recipient's call");
        assert!(GUI.lock()[0].paint_callbacks.holds_dc(dc as u32));
        assert!(GDI.lock().unwrap().as_ref().unwrap().contains_object(dc as u32));1
    });
    assert_eq!(redraw::erase::begin_for_current(hwnd),0);
    let dc=ENV.with(|e|e.borrow().messages.last().unwrap().2 as u32);
    assert!(!GDI.lock().unwrap().as_ref().unwrap().contains_object(dc));
    tid(7);paint_callbacks::reap_retired_current();paint_callbacks::cancel_window_current(hwnd as u64);
    ENV.with(|e|{let e=e.borrow();assert_eq!(e.deletions.iter().filter(|h|**h==dc).count(),1);});
}
// The application shape the guest measured: a window whose menu bar reserves a
// band off the top of the client area, made visible, then painted. Its whole
// frame is damaged, so the reference's whole-window sentinel goes out as
// WM_NCPAINT's wParam, ahead of WM_ERASEBKGND and the client paint. Without a
// frame request on the show transition no WM_NCPAINT is ever sent and the bar
// band stays unpainted.
#[test]fn a_shown_window_with_a_menu_band_paints_nonclient_before_erase(){
    let _serial=SERIAL.lock().unwrap();
    let group=Arc::new(thread_group::ThreadGroup);ENV.with(|e|*e.borrow_mut()=Env{task:Some(Task{tid:7,thread_group:group.clone()}),..Default::default()});send::reset();
    let mut state=WindowManager::new();let id=state.create(7,None,0).unwrap();
    state.apply_position(7,WindowPosition{window:id,rect:WindowRect{left:0,top:0,right:729,bottom:546},
        client:Some(WindowRect{left:0,top:19,right:729,bottom:546}),order:None,visible:None,flags:0x10}).unwrap();
    // Nothing but the show transition may account for the damage under test.
    state.redraw_damage(id,None,RDW_VALIDATE|RDW_NOFRAME,false).unwrap();
    assert!(!state.erase_damage(id).unwrap().nonclient);
    state.show(7,id,true).unwrap();
    state.begin_paint(id).unwrap();
    let mut gdi=GdiManager::new();let dc=gdi.create_dc(729,546).unwrap();state.bind_paint_dc(id,dc).unwrap();
    *GDI.lock().unwrap()=Some(gdi);*GUI.lock()=vec![Entry{group:Arc::downgrade(&group),windows:ipc::win32_window::WindowView::private(state),paint_callbacks:paint_callbacks::Queue::new(),sent:send::Queue::new()}];
    send::procedure(|message,_|if message==0x85{u64::MAX}else{LRESULT_0X103});
    assert_eq!(paint_prepare::prepare_for_current(id.raw(),dc,4096),dc as u64);
    ENV.with(|e|{let e=e.borrow();assert_eq!(e.messages[0].1,0x85,"the first message of the paint is WM_NCPAINT");
        assert_eq!(e.messages[0].2,1,"a whole covered frame uses the whole-window sentinel");
        assert_eq!(e.messages[1].1,0x14,"WM_ERASEBKGND follows WM_NCPAINT");});
    ENV.with(|e|assert_eq!(e.borrow().milestones,1));
}
