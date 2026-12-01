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
mod nt_window{pub(crate) mod desktop{
    pub(crate) fn resolve_for_current()->Option<u32>{Some(super::super::DESKTOP_ROOT)}
    pub(crate) fn resolve_message_for_current()->Option<u32>{Some(super::super::MESSAGE_ROOT)}}}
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
    assert_eq!(fixture::set_parent_for_current(child.raw() as u64,0),Ok(0));
    assert!(fixture::set_parent_for_current(child.raw() as u64,child.raw() as u64).is_err());
    assert_eq!(SENT.with(|s|s.borrow().len()),1);
    assert_eq!(fixture::set_parent_for_current(child.raw() as u64,parent.raw() as u64),Ok(0));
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
    let _ = fixture::owned_popups_for_current(child.raw() as u64, true);
    let _ = fixture::iconic_children_for_current(parent.raw() as u64);
    let _ = fixture::property_list_for_current(child.raw() as u64);
}
