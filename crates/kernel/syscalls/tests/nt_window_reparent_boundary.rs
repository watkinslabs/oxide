//! Actual SetParent hook: canonical mutation precedes unlocked publication.
extern crate alloc;
use ipc::win32_window::{WindowId,WindowManager};
use std::cell::RefCell;
thread_local!{static STATE:RefCell<WindowManager>=RefCell::new(WindowManager::new());static SENT:RefCell<Vec<(u64,Option<WindowId>)>>=RefCell::new(Vec::new());}
fn valid_window(hwnd:u64)->Option<WindowId>{WindowId::from_raw(u32::try_from(hwnd).ok()?)}
mod access{
    use super::*;
    pub(crate) fn with_state<T>(f:impl FnOnce(&WindowManager)->T)->Option<T>{Some(STATE.with(|s|f(&s.borrow())))}
    pub(crate) fn with_state_mut<T>(f:impl FnOnce(&mut WindowManager)->T)->Option<T>{Some(STATE.with(|s|f(&mut s.borrow_mut())))}
}
// The desktop object's two roots and the HWND_MESSAGE pseudo-handle the
// production parent query answers with.
const DESKTOP_ROOT:u32=0x20;const MESSAGE_ROOT:u32=0x22;
mod nt_window{
pub(crate) fn user_atom_find(_: &[u16])->Option<u16>{None}
pub(crate) mod desktop{
    pub(crate) fn resolve_for_current()->Option<u32>{Some(super::super::DESKTOP_ROOT)}
    pub(crate) fn resolve_message_for_current()->Option<u32>{Some(super::super::MESSAGE_ROOT)}
    pub(crate) fn is_desktop_window_for_current(hwnd:u32)->bool{hwnd==super::super::DESKTOP_ROOT}
    pub(crate) fn existing_root_for_current()->u64{super::super::DESKTOP_ROOT as u64}}}
mod nt_wine_window{pub(crate) const HWND_MESSAGE:u64=(-3i64) as u64;}
mod bridge{
    use super::*;
    pub(crate) fn publish_reparent_current(hwnd:u64)->Result<(),()>{
        STATE.with(|s|{let state=s.try_borrow_mut().expect("GUI owner released before publication");
            let parent=state.get(valid_window(hwnd).unwrap()).unwrap().parent;
            SENT.with(|sent|sent.borrow_mut().push((hwnd,parent)));});Ok(())
    }
}
mod nt_gdi{pub(crate) fn lease_window_for_current(_:u32)->Option<u32>{None}}
#[path="nt_window_reparent_boundary/fixture.rs"]mod fixture;
#[test]
fn actual_set_parent_publishes_changed_canonical_parent_only(){
    let (parent,child)=access::with_state_mut(|s|{let parent=s.create(0,None,0).unwrap();let child=s.create(0,Some(parent),0).unwrap();(parent,child)}).unwrap();
    assert_eq!(fixture::set_parent_for_current(child.raw() as u64,0),Ok(parent.raw() as u64));
    assert_eq!(SENT.with(|s|s.borrow().clone()),vec![(child.raw() as u64,None)]);
    // A top-level window's previous parent is the desktop window.
    assert_eq!(fixture::set_parent_for_current(child.raw() as u64,0),Ok(DESKTOP_ROOT as u64));
    assert!(fixture::set_parent_for_current(child.raw() as u64,child.raw() as u64).is_err());
    assert_eq!(SENT.with(|s|s.borrow().len()),1);
    assert_eq!(fixture::set_parent_for_current(child.raw() as u64,parent.raw() as u64),Ok(DESKTOP_ROOT as u64));
    assert_eq!(SENT.with(|s|s.borrow().last().copied()),Some((child.raw() as u64,Some(parent))));
    let _ = access::with_state(|state| state.get(child).is_some()).unwrap();
    let _ = fixture::ancestor_for_current(child.raw() as u64, ipc::win32_window::GA_PARENT);
    let _ = fixture::child_from_point_for_current(parent.raw() as u64, 0, 0, 0);
    let _ = fixture::window_from_point_for_current(0, 0);
    let _ = fixture::find_window_for_current(0, 0, None, None);
    let _ = fixture::hwnd_list_for_current(ipc::win32_window::HwndListFilter {
        window: None, children: false, thread: 0,
    });
    let mut text = Vec::new();
    let _ = fixture::internal_window_text_for_current(child.raw() as u64, &mut text);
    let _ = fixture::window_from_dc_for_current(0);
    let _ = fixture::iconic_children_for_current(parent.raw() as u64);
    let _ = fixture::property_list_for_current(child.raw() as u64);
}

/// The desktop window is the root of the tree: its children are the
/// top-level windows (recursively for a child list), it lists itself and the
/// message-only root as siblings, a reparent onto it makes a top-level
/// window, FindWindowEx under it searches the top-level set, and a search with
/// no parent also reaches the message-only windows.
#[test]
fn the_desktop_window_names_the_top_level_set(){
    let (top,inner,hidden)=access::with_state_mut(|s|{
        let top=s.create(0,None,0).unwrap();let inner=s.create(0,Some(top),0).unwrap();
        let hidden=s.create(0,None,0).unwrap();s.set_message_only(hidden).unwrap();
        s.set_text(hidden,&"Sink".encode_utf16().collect::<Vec<_>>()).unwrap();(top,inner,hidden)}).unwrap();
    let desktop=WindowId::from_raw(DESKTOP_ROOT);
    let children=fixture::hwnd_list_for_current(ipc::win32_window::HwndListFilter{window:desktop,children:true,thread:0});
    assert!(children.contains(&top.raw())&&children.contains(&inner.raw())&&!children.contains(&hidden.raw()),"{children:?}");
    assert_eq!(fixture::hwnd_list_for_current(ipc::win32_window::HwndListFilter{window:desktop,children:false,thread:0}),vec![DESKTOP_ROOT,MESSAGE_ROOT]);
    assert_eq!(fixture::find_window_for_current(DESKTOP_ROOT as u64,0,None,None),fixture::find_window_for_current(0,0,None,None));
    let sink:Vec<u16>="sink".encode_utf16().collect();
    assert_eq!(fixture::find_window_for_current(0,0,None,Some(&sink)),hidden.raw() as u64,"no parent reaches message-only windows, title without case");
    assert_eq!(fixture::find_window_for_current(DESKTOP_ROOT as u64,0,None,Some(&sink)),0,"the desktop's own children exclude them");
    assert_eq!(fixture::set_parent_for_current(inner.raw() as u64,DESKTOP_ROOT as u64),Ok(top.raw() as u64));
    assert_eq!(access::with_state(|s|s.get(inner).unwrap().parent).unwrap(),None);
    assert!(fixture::set_parent_for_current(DESKTOP_ROOT as u64,top.raw() as u64).is_err(),"the desktop window has no parent to change");
}

/// A handle list naming a window or thread that does not exist is refused
/// with STATUS_INVALID_HANDLE rather than answered with an empty list.
#[test]
fn a_handle_list_of_a_missing_window_or_thread_is_an_invalid_handle(){
    const STATUS_INVALID_HANDLE:u64=0xc000_0008;
    assert_eq!(fixture::hwnd_list_refusal(true,true),None);
    assert_eq!(fixture::hwnd_list_refusal(false,true),Some(STATUS_INVALID_HANDLE));
    assert_eq!(fixture::hwnd_list_refusal(true,false),Some(STATUS_INVALID_HANDLE));
}

/// A creation parent or owner naming the desktop window, like no handle,
/// names the root: the window is top-level and unowned.
#[test]
fn the_desktop_window_as_creation_operand_names_the_root(){
    assert_eq!(fixture::tree_parent(0),Some(None));
    assert_eq!(fixture::tree_parent(DESKTOP_ROOT as u64),Some(None));
    assert_eq!(fixture::tree_parent(0x55),Some(WindowId::from_raw(0x55)));
    assert_eq!(fixture::tree_parent(u64::MAX),None);
}
