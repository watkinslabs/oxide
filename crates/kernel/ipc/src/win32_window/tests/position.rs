use super::*;
/// A per-monitor-aware context value, as the desktop window is created with.
const DPI_CONTEXT_FIXTURE: u32 = 0x22;
use super::super::styles::{GW_CHILD,GW_HWNDNEXT};
const TID:u64=37;
const NOREDRAW:u32=0x0008;
const NOACTIVATE:u32=0x0010;
const HIDEWINDOW:u32=0x0080;
const WM_CHILDACTIVATE:u32=0x0022;
fn setup()->(WindowManager,WindowId,WindowId,WindowId) {
    let mut state=WindowManager::new();let root=state.create(TID,None,0).unwrap();
    let a=state.create(TID,Some(root),0).unwrap();let b=state.create(TID,Some(root),0).unwrap();
    state.set_window_styles(a,WS_CHILD,0).unwrap();state.set_window_styles(b,WS_CHILD,0).unwrap();
    (state,root,a,b)
}
fn request(id:WindowId)->WindowPosition {
    WindowPosition {window:id,rect:WindowRect {left:0,top:0,right:100,bottom:50},client:None,
        order:None,visible:None,flags:NOACTIVATE}
}
#[test]
fn geometry_visibility_and_messages_are_canonical() {
    let(mut s,_,a,_)=setup();let mut p=request(a);p.visible=Some(true);
    s.apply_position(TID,p).unwrap();assert_eq!(s.rect(a),Some(p.rect));assert!(s.get(a).unwrap().is_visible());
    // WM_MOVE/WM_SIZE are sent by the default WM_WINDOWPOSCHANGED, never posted here.
    let filter=MessageFilter {hwnd:Some(a),first:WM_MOVE,last:WM_SIZE};
    assert!(s.peek_for_thread(TID,filter,true).is_none());
}
#[test]
fn sibling_order_and_topmost_are_in_the_canonical_vector() {
    let(mut s,root,a,b)=setup();let mut p=request(a);p.order=Some(PositionOrder::Top);
    s.apply_position(TID,p).unwrap();assert_eq!(s.position_siblings(Some(root)),[b,a]);
    p.order=Some(PositionOrder::Bottom);s.apply_position(TID,p).unwrap();assert_eq!(s.position_siblings(Some(root)),[a,b]);
    p.order=Some(PositionOrder::Topmost);s.apply_position(TID,p).unwrap();assert_ne!(s.get(a).unwrap().ex_style&WS_EX_TOPMOST,0);
    let mut q=request(b);q.order=Some(PositionOrder::Top);s.apply_position(TID,q).unwrap();assert_eq!(s.position_siblings(Some(root)),[b,a]);
    p.order=Some(PositionOrder::NotTopmost);s.apply_position(TID,p).unwrap();assert_eq!(s.get(a).unwrap().ex_style&WS_EX_TOPMOST,0);
    p.order=Some(PositionOrder::After(b));s.apply_position(TID,p).unwrap();assert_eq!(s.position_siblings(Some(root)),[a,b]);
}
#[test]
fn wrong_thread_and_wrong_parent_cannot_mutate() {
    let(mut s,root,a,_)=setup();let before=s.rect(a);let mut p=request(a);
    assert_eq!(s.apply_position(TID+1,p),Err(WindowError::WrongThread));assert_eq!(s.rect(a),before);
    p.order=Some(PositionOrder::After(root));assert_eq!(s.apply_position(TID,p),Err(WindowError::InvalidParent));assert_eq!(s.rect(a),before);
}
#[test]
fn a_position_commit_leaves_activation_and_child_activation_to_its_caller() {
    // WM_CHILDACTIVATE is sent and the top level is activated by the live
    // commit after this record edit, never queued or decided here.
    let(mut s,root,a,_)=setup();let mut p=request(a);p.visible=Some(true);p.flags=0;
    s.apply_position(TID,p).unwrap();
    assert!(s.peek_for_thread(TID,MessageFilter {hwnd:Some(a),first:WM_CHILDACTIVATE,last:WM_CHILDACTIVATE},false).is_none());
    let mut p=request(root);p.flags=0;p.visible=Some(true);
    s.apply_position(TID,p).unwrap();assert_eq!(s.active_window(),None);
    s.set_active(Some(root)).unwrap();
    p.flags=NOACTIVATE|HIDEWINDOW;p.visible=Some(false);s.apply_position(TID,p).unwrap();assert_eq!(s.active_window(),Some(root));
}
#[test]
fn zero_statusbar_is_visible_without_empty_paint_and_client_bounds_are_owned() {
    let(mut s,_,a,_)=setup();let mut p=request(a);p.rect.right=0;p.rect.bottom=0;p.visible=Some(true);p.client=Some(p.rect);
    s.apply_position(TID,p).unwrap();assert!(s.get(a).unwrap().is_visible());
    assert_eq!(s.get(a).unwrap().client_rect,Some(p.rect));assert!(!s.dirty.iter().any(|(id,_)|*id==a));
}

#[test]
fn noredraw_updates_geometry_without_dirty_or_paint_notification() {
    let(mut s,_,a,_)=setup();let mut p=request(a);p.visible=Some(true);p.flags|=NOREDRAW;
    s.apply_position(TID,p).unwrap();assert_eq!(s.rect(a),Some(p.rect));assert!(s.get(a).unwrap().is_visible());
    assert!(!s.dirty.iter().any(|(id,_)|*id==a));
    assert!(s.peek_for_thread(TID,MessageFilter {hwnd:Some(a),first:WM_PAINT,last:WM_PAINT},false).is_none());
}
#[test]
fn zero_client_extent_does_not_fail_after_committing_nonzero_window() {
    let(mut s,_,a,_)=setup();let mut p=request(a);p.visible=Some(true);
    let client=WindowRect {left:4,top:4,right:4,bottom:4};p.client=Some(client);
    s.apply_position(TID,p).unwrap();assert_eq!(s.rect(a),Some(p.rect));assert_eq!(s.get(a).unwrap().client_rect,Some(client));
    assert_eq!(s.client_rect(a),Some(WindowRect {left:0,top:0,right:0,bottom:0}));
    assert!(!s.dirty.iter().any(|(id,_)|*id==a));
}
#[test]
fn notopmost_on_already_regular_window_preserves_order() {
    let(mut s,root,a,b)=setup();let mut p=request(a);p.order=Some(PositionOrder::NotTopmost);
    s.apply_position(TID,p).unwrap();assert_eq!(s.position_siblings(Some(root)),[a,b]);
}
#[test]
fn owner_lift_preserves_popup_order_and_popup_cannot_sink_below_owner(){
    let mut s=WindowManager::new();let root=s.create(TID,None,0).unwrap();
    let a=s.create(TID,None,0).unwrap();let b=s.create(TID,None,0).unwrap();
    s.set_popup_owner(a,Some(root)).unwrap();s.set_popup_owner(b,Some(root)).unwrap();
    let mut p=request(root);p.order=Some(PositionOrder::Top);s.apply_position(TID,p).unwrap();
    assert_eq!(s.position_siblings(None),[root,a,b]);
    p=request(a);p.order=Some(PositionOrder::Bottom);s.apply_position(TID,p).unwrap();
    let order=s.position_siblings(None);assert!(order.iter().position(|id|*id==root)<order.iter().position(|id|*id==a));
}
#[test]
fn popup_owner_cycles_are_rejected_before_mutation(){
    let(mut s,root,_,_)=setup();let popup=s.create(TID,None,0).unwrap();
    s.set_popup_owner(popup,Some(root)).unwrap();
    assert_eq!(s.set_popup_owner(root,Some(popup)),Err(WindowError::InvalidParent));assert_eq!(s.get(root).unwrap().owner,None);
}
#[test]
fn a_child_named_as_owner_stands_for_its_top_level_ancestor(){
    // A dialog created with a toolbar or panel child as its parent argument is
    // owned by the frame that child lives in, not refused.
    let(mut s,root,a,_)=setup();let grandchild=s.create(TID,Some(a),0).unwrap();s.set_window_styles(grandchild,WS_CHILD,0).unwrap();
    let popup=s.create(TID,None,0).unwrap();s.set_window_styles(popup,WS_POPUP,0).unwrap();
    assert_eq!(s.set_popup_owner(popup,Some(a)),Ok(()));assert_eq!(s.get(popup).unwrap().owner,Some(root));
    let second=s.create(TID,None,0).unwrap();
    assert_eq!(s.set_popup_owner(second,Some(grandchild)),Ok(()));assert_eq!(s.get(second).unwrap().owner,Some(root));
}
#[test]
fn the_desktop_named_as_owner_leaves_the_window_unowned_and_a_child_is_never_owned(){
    let(mut s,root,a,_)=setup();let desktop=s.create_desktop_root(crate::win32_window::WindowRect { left: 0, top: 0, right: 640, bottom: 480 }, DPI_CONTEXT_FIXTURE).unwrap();
    let popup=s.create(TID,None,0).unwrap();
    assert_eq!(s.set_popup_owner(popup,Some(desktop)),Ok(()));assert_eq!(s.get(popup).unwrap().owner,None);
    assert_eq!(s.set_popup_owner(a,Some(root)),Err(WindowError::InvalidParent));assert_eq!(s.get(a).unwrap().owner,None);
}
#[test]
fn lifting_owner_to_topmost_keeps_owned_popup_above_in_same_band(){
    let mut s=WindowManager::new();let root=s.create(TID,None,0).unwrap();let popup=s.create(TID,None,0).unwrap();
    s.set_popup_owner(popup,Some(root)).unwrap();let mut p=request(root);p.order=Some(PositionOrder::Topmost);
    s.apply_position(TID,p).unwrap();assert_eq!(s.position_siblings(None),[root,popup]);assert_ne!(s.get(popup).unwrap().ex_style&WS_EX_TOPMOST,0);
}
#[test]
fn combined_child_popup_bits_allow_top_level_ownership_for_both_ends(){
    let mut s=WindowManager::new();let owner=s.create(TID,None,0).unwrap();let popup=s.create(TID,None,0).unwrap();
    s.set_window_styles(owner,WS_CHILD|WS_POPUP,0).unwrap();s.set_window_styles(popup,WS_CHILD|WS_POPUP,0).unwrap();
    assert_eq!(s.set_popup_owner(popup,Some(owner)),Ok(()));assert_eq!(s.get(popup).unwrap().owner,Some(owner));
}
#[test]
fn the_owner_link_answers_the_previous_owner_and_refuses_a_cycle(){
    let mut s=WindowManager::new();let a=s.create(TID,None,0).unwrap();let b=s.create(TID,None,0).unwrap();
    assert_eq!(s.set_window_owner(b,Some(a)),Ok(None));
    assert_eq!(s.set_window_owner(a,Some(b)),Err(WindowError::InvalidParameter));assert_eq!(s.get(a).unwrap().owner,None);
    assert_eq!(s.set_window_owner(a,Some(a)),Err(WindowError::InvalidParameter));
    assert_eq!(s.set_window_owner(b,None),Ok(Some(a)));assert_eq!(s.get(b).unwrap().owner,None);
}
#[test]
fn created_children_walk_in_creation_order() {
    let mut s=WindowManager::new();let dlg=s.create(TID,None,0).unwrap();s.link_created(dlg).unwrap();
    let mut kids=Vec::new();
    for _ in 0..3 {let c=s.create(TID,Some(dlg),0).unwrap();s.set_window_styles(c,WS_CHILD,0).unwrap();s.link_created(c).unwrap();kids.push(c);}
    assert_eq!(s.window_relative(dlg,GW_CHILD),Some(kids[0]));
    assert_eq!(s.window_relative(kids[0],GW_HWNDNEXT),Some(kids[1]));
    assert_eq!(s.window_relative(kids[1],GW_HWNDNEXT),Some(kids[2]));
    assert_eq!(s.window_relative(kids[2],GW_HWNDNEXT),None);
}
/// DestroyWindow destroys the windows its target owns on the calling thread,
/// newest on top first, and only detaches those of other threads.
#[test]
fn destruction_takes_same_thread_owned_windows_and_detaches_the_rest(){
    const OTHER:u64=TID+1;
    let mut s=WindowManager::new();let owner=s.create(TID,None,0).unwrap();
    let a=s.create(TID,None,0).unwrap();let b=s.create(TID,None,0).unwrap();let c=s.create(OTHER,None,0).unwrap();
    let free=s.create(TID,None,0).unwrap();
    for w in [a,b,c]{s.set_window_owner(w,Some(owner)).unwrap();}
    assert_eq!(s.owned_for_destroy(owner,TID),(alloc::vec![b,a],alloc::vec![c]));
    assert_eq!(s.owned_for_destroy(free,TID),(alloc::vec![],alloc::vec![]));
}
