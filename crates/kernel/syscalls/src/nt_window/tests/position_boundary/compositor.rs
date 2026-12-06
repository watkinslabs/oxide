use super::*;

#[test]
fn preparation_preserves_noop_and_invalid_queued_request_outcomes(){
    let _serial=SERIAL.lock().unwrap();let request=setup(5);
    let id=WindowId::from_raw(request.hwnd as u32).unwrap();
    {
        let mut entries=GUI.lock();let e=&mut entries[0];e.windows.lock().set_rect(id,request.rect).unwrap();
        assert!(position::queue_compositor(&mut e.windows.lock(),&mut e.sent,id,request.rect));
    }
    assert_eq!(send::pump_current(),Some(1),"unchanged display geometry is TRUE untouched");
    assert_eq!(position::apply_display_for_current([0x7777,0,0,0,20,30,0]),0,"a window gone before its configure runs answers FALSE");
    assert_eq!(send::pump_current(),None);
    assert_eq!(GUI.lock()[0].windows.lock().rect(id),Some(request.rect));
    assert!(messages().is_empty());
}

#[test]
fn display_resize_runs_owner_procedure_and_adopts_size_dependent_client_without_echo(){
    let _serial=SERIAL.lock().unwrap();let request=setup(5);
    let id=WindowId::from_raw(request.hwnd as u32).unwrap();
    let old=WindowRect{left:0,top:0,right:600,bottom:480};
    let next=WindowRect{left:10,top:20,right:310,bottom:500};
    let client=WindowRect{left:10,top:58,right:310,bottom:500};
    {
        let mut entries=GUI.lock();let e=&mut entries[0];
        e.windows.lock().set_rect(id,old).unwrap();
        e.windows.lock().set_client_rect(id,WindowRect{top:19,..old}).unwrap();
        e.windows.lock().set_visible(id,true).unwrap();
        assert!(position::queue_compositor(&mut e.windows.lock(),&mut e.sent,id,next));
        assert_eq!(e.windows.lock().rect(id),Some(old),"display worker must not apply geometry before the procedure runs");
    }
    ENV.with(|e|e.borrow_mut().task.as_mut().unwrap().tid=2);
    assert_eq!(send::pump_current(),None,"only the HWND owner consumes its display work");
    ENV.with(|e|e.borrow_mut().task.as_mut().unwrap().tid=1);
    respond(move|_,call,record|{
        if call.message==0x83 {put_rect(record,0,client);}
        if call.message==0x47 {
            assert_eq!(GUI.lock()[0].windows.lock().rect(id),Some(next));
            assert_eq!(GUI.lock()[0].windows.lock().client_rect_raw(id),Some(client));
            assert_eq!(ENV.with(|e|e.borrow().publications),0,"accepted display geometry must not echo a configure");
        }
        0
    });
    assert_eq!(send::pump_current(),Some(1));
    assert_eq!(messages(),[0x46,0x83,0x47]);
    assert!(idle());
}

/// The display states geometry, not a history of it: a resize and the return
/// to the original size, both reported before the window's thread runs, leave
/// one queued configure holding the latest geometry. That one is compared at
/// consumption against the geometry then current, so it is a no-op here; the
/// window neither runs a transaction for the stale intermediate size nor ends
/// anywhere but where the display last put it.
#[test]
fn queued_display_reports_coalesce_to_the_latest_geometry(){
    let _serial=SERIAL.lock().unwrap();let request=setup(5);
    let id=WindowId::from_raw(request.hwnd as u32).unwrap();let old=request.rect;
    let resized=WindowRect{right:200,..old};let wider=WindowRect{right:400,..old};
    {
        let mut entries=GUI.lock();let e=&mut entries[0];e.windows.lock().set_rect(id,old).unwrap();
        assert!(position::queue_compositor(&mut e.windows.lock(),&mut e.sent,id,resized));
        assert!(position::queue_compositor(&mut e.windows.lock(),&mut e.sent,id,old));
    }
    assert_eq!(send::pump_current(),Some(1),"the latest report equals the current geometry");
    assert!(messages().is_empty(),"no transaction for the superseded intermediate size");
    assert_eq!(send::pump_current(),None,"one queued configure, not one per report");
    {
        let mut entries=GUI.lock();let e=&mut entries[0];
        for step in 0..100 {assert!(position::queue_compositor(&mut e.windows.lock(),&mut e.sent,id,WindowRect{right:old.right+step,..old}));}
        assert!(position::queue_compositor(&mut e.windows.lock(),&mut e.sent,id,wider),"a burst past the inbox bound keeps the latest report");
    }
    assert_eq!(send::pump_current(),Some(1));
    assert_eq!(messages(),[0x46,0x83,0x47],"one transaction for the whole burst");
    assert_eq!(GUI.lock()[0].windows.lock().rect(id),Some(wider));
    assert_eq!(send::pump_current(),None);
    ENV.with(|e|assert_eq!(e.borrow().publications,0));
}

#[test]
fn application_adjustment_of_display_resize_publishes_corrected_geometry(){
    let _serial=SERIAL.lock().unwrap();let request=setup(5);
    let id=WindowId::from_raw(request.hwnd as u32).unwrap();
    {
        let mut entries=GUI.lock();let e=&mut entries[0];e.windows.lock().set_rect(id,request.rect).unwrap();
        assert!(position::queue_compositor(&mut e.windows.lock(),&mut e.sent,id,WindowRect{right:200,..request.rect}));
    }
    respond(|index,_,record|{if index==0 {record[24..28].copy_from_slice(&150i32.to_le_bytes());}0});
    assert_eq!(send::pump_current(),Some(1));
    assert_eq!(messages(),[0x46,0x83,0x47]);
    assert_eq!(GUI.lock()[0].windows.lock().rect(id),Some(WindowRect{right:150,..request.rect}));
    ENV.with(|e|assert_eq!(e.borrow().publications,1,"application-adjusted geometry must reach the compositor"));
}

#[test]
fn nested_application_position_requires_display_correction_when_outer_commits(){
    let _serial=SERIAL.lock().unwrap();let request=setup(5);
    let id=WindowId::from_raw(request.hwnd as u32).unwrap();
    {
        let mut entries=GUI.lock();let e=&mut entries[0];e.windows.lock().set_rect(id,request.rect).unwrap();
        assert!(position::queue_compositor(&mut e.windows.lock(),&mut e.sent,id,WindowRect{right:200,..request.rect}));
    }
    let mut nested=request;nested.rect.right=150;
    respond(move|index,_,_|{if index==0 {assert_eq!(position::position_apply_for_current(nested),1);}0});
    assert_eq!(send::pump_current(),Some(1));
    assert_eq!(messages(),[0x46,0x83,0x47,0x83,0x47],"the nested position runs inside the outer WM_WINDOWPOSCHANGING");
    assert_eq!(GUI.lock()[0].windows.lock().rect(id),Some(WindowRect{right:200,..request.rect}));
    ENV.with(|e|assert_eq!(e.borrow().publications,2,"outer commit must correct the geometry published by its nested position"));
}

/// A combo box's drop list: the combo publishes the list at 150, the list's
/// integral height trims it to 149, and the display's notification of the
/// 150 it already replaced arrives afterwards. A child window's geometry is
/// its application's alone, so the stale echo changes nothing and queues no
/// procedure call; adopting it restarted the combo/list correction every
/// pass and rolled a dropped list back up before it could show.
#[test]
fn display_echo_never_moves_a_child_window(){
    const WS_CHILD:u32=0x4000_0000;const WS_VISIBLE:u32=0x1000_0000;const WS_BORDER:u32=0x0080_0000;
    let _serial=SERIAL.lock().unwrap();let request=setup(5);
    let id=WindowId::from_raw(request.hwnd as u32).unwrap();
    let current=WindowRect{left:0,top:0,right:263,bottom:149};
    let stale=WindowRect{bottom:150,..current};
    {
        let mut entries=GUI.lock();let e=&mut entries[0];
        e.windows.lock().set_window_styles(id,WS_CHILD|WS_VISIBLE|WS_BORDER,0).unwrap();
        e.windows.lock().set_rect(id,current).unwrap();
        assert!(position::queue_compositor(&mut e.windows.lock(),&mut e.sent,id,stale),"an echo is consumed, not refused");
        assert_eq!(e.windows.lock().rect(id),Some(current));
    }
    assert_eq!(send::pump_current(),None,"no display configure is queued for a child");
    assert_eq!(GUI.lock()[0].windows.lock().rect(id),Some(current));
    assert!(messages().is_empty());
    // A popup that is also WS_CHILD is a popup: the display still places it.
    {
        let mut entries=GUI.lock();let e=&mut entries[0];
        e.windows.lock().set_window_styles(id,WS_CHILD|0x8000_0000|WS_VISIBLE,0).unwrap();
        assert!(position::queue_compositor(&mut e.windows.lock(),&mut e.sent,id,stale));
    }
    assert_eq!(send::pump_current(),Some(1));
    assert_eq!(GUI.lock()[0].windows.lock().rect(id),Some(stale));
}
