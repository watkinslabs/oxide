//! Drive real notification admission through synchronous callbacks whose
//! procedure bodies edit the chain and announce again.
use super::{environment::*, families::hook_api::*};
use ipc::win32_hook::{HookRequest, HookScope, HookThread, WH_WINEVENT, WINEVENT_INCONTEXT};
use std::sync::atomic::Ordering;
fn caller() -> HookThread { HookThread { thread: 1, process: 1 } }
fn add(scope: HookScope, low: u32, high: u32, proc_address: u64) -> u32 {
    hook_install(scope, &HookRequest { id: WH_WINEVENT, process: None,
        thread: match scope { HookScope::Thread(tid) => Some(tid), _ => None }, owner: 1,
        event_min: low, event_max: high, flags: WINEVENT_INCONTEXT, proc_address,
        unicode: true, module: &[] }).unwrap()
}
/// Hook handles called so far, in order.
fn called() -> Vec<u32> {
    CALLS.lock().unwrap().iter().map(|bytes| u64::from_le_bytes(bytes[24..32].try_into().unwrap()) as u32).collect()
}
fn announce() -> u64 { hook_notify_win_event(0x800a, 0x100001, -4, 0, caller()) }
#[test]
fn every_matching_hook_runs_in_order_and_callback_results_do_not_stop_delivery() {
    let _guard = reset();
    let older = add(HookScope::Global, 1, 0xffff, 10);
    add(HookScope::Global, 0x9000, 0xffff, 20);
    let newer = add(HookScope::Global, 0x8000, 0x8010, 30);
    assert_eq!(announce(), 0);
    assert_eq!(called(), [newer, older]);
}
#[test]
fn self_removal_and_deleted_successor_do_not_truncate_chain() {
    let _guard = reset();
    let last_hook = add(HookScope::Global, 1, 0xffff, 10);
    let deleted = add(HookScope::Global, 1, 0xffff, 20);
    let first = add(HookScope::Global, 1, 0xffff, 30);
    during_callbacks(move |handle| if handle == first { hook_remove(first).unwrap(); hook_remove(deleted).unwrap(); });
    assert_eq!(announce(), 0);
    assert_eq!(called(), [first, last_hook]);
    assert!(hook_remove(first).is_err());
}
#[test]
fn local_callback_can_insert_a_global_hook_seen_at_scope_transition() {
    let _guard = reset();
    let older = add(HookScope::Global, 1, 0xffff, 10);
    let local = add(HookScope::Thread(1), 1, 0xffff, 20);
    let inserted = std::rc::Rc::new(std::cell::Cell::new(0));
    let seen = inserted.clone();
    during_callbacks(move |handle| if handle == local { hook_remove(local).unwrap(); seen.set(add(HookScope::Global, 1, 0xffff, 30)); });
    assert_eq!(announce(), 0);
    assert_eq!(called(), [local, inserted.get(), older]);
}
#[test]
fn nested_announcements_have_independent_cursors_and_lifetimes() {
    let _guard = reset();
    let older = add(HookScope::Global, 1, 0xffff, 10);
    let newer = add(HookScope::Global, 1, 0xffff, 20);
    // The outer walk's first procedure removes its successor's sibling and
    // announces again; the inner walk runs to completion inside it.
    during_callbacks(move |handle| if handle == newer { hook_remove(newer).unwrap(); assert_eq!(announce(), 0); });
    assert_eq!(announce(), 0);
    assert_eq!(called(), [newer, older, older], "inner walk sees only the survivor, then the outer walk resumes");
    assert!(hook_remove(newer).is_err());
}
#[test]
fn callback_admission_failure_advances_and_releases_the_walk() {
    let _guard = reset();
    let first = add(HookScope::Global, 1, 0xffff, 10);
    add(HookScope::Global, 1, 0xffff, 20);
    FAIL_CALLBACK.store(true, Ordering::Relaxed);
    assert_eq!(announce(), 0);
    assert_eq!(CALLS.lock().unwrap().len(), 2);
    hook_remove(first).unwrap(); assert!(hook_remove(first).is_err());
}
#[test]
fn exiting_announcer_retires_pending_delivery() {
    let _guard = reset();
    add(HookScope::Global, 1, 0xffff, 10);
    add(HookScope::Global, 1, 0xffff, 20);
    during_callbacks(|_| hook_forget_thread(1));
    assert_eq!(announce(), 0);
    assert_eq!(CALLS.lock().unwrap().len(), 1, "the walk ends with the thread that announced it");
    assert_eq!(hook_chain_count(WH_WINEVENT, caller()), 0);
}
#[test]
fn continuation_filters_with_announced_event_not_previous_hooks_lower_bound() {
    let _guard = reset();
    let exact = add(HookScope::Global, 0x800a, 0x800a, 10);
    let broad = add(HookScope::Global, 0x8000, 0x8010, 20);
    assert_eq!(announce(), 0);
    assert_eq!(called(), [broad, exact]);
    for record in CALLS.lock().unwrap().iter() {
        assert_eq!(u32::from_le_bytes(record[..4].try_into().unwrap()), 0x800a);
    }
}
fn add_posted(owner:u64)->u32 {
    hook_install(HookScope::Global,&HookRequest{id:WH_WINEVENT,process:None,thread:None,owner,
        event_min:1,event_max:0xffff,flags:0,proc_address:99,unicode:true,module:&[]}).unwrap()
}
#[test]
fn out_of_context_hooks_are_posted_even_when_owner_is_announcer() {
    let _guard=reset();let older=add_posted(2);let newer=add_posted(1);
    assert_eq!(announce(),0);assert!(CALLS.lock().unwrap().is_empty());
    hook_remove(older).unwrap();hook_remove(newer).unwrap();
    let posts=POSTED.lock().unwrap();assert_eq!(posts.len(),2);
    assert_eq!((posts[0].0.handle,posts[0].0.owner),(newer,1));
    assert_eq!((posts[1].0.handle,posts[1].0.owner),(older,2));
    for (_,event) in posts.iter(){assert_eq!((event.event,event.hwnd,event.thread,event.time),(0x800a,0x100001,1,123));}
}
#[test]
fn mixed_chain_posts_on_each_side_of_synchronous_callback() {
    let _guard=reset();let older=add_posted(2);
    let synchronous=add(HookScope::Global,1,0xffff,10);let newer=add_posted(2);
    let during=std::rc::Rc::new(std::cell::Cell::new(usize::MAX));let seen=during.clone();
    during_callbacks(move |_| seen.set(POSTED.lock().unwrap().len()));
    assert_eq!(announce(),0);assert_eq!(called(),[synchronous]);
    assert_eq!(during.get(),1,"the newer posted hook precedes the synchronous call");
    let posts=POSTED.lock().unwrap();assert_eq!(posts.len(),2);
    assert_eq!((posts[0].0.handle,posts[1].0.handle),(newer,older));
}
#[test]
fn call_next_continues_past_the_running_hook_whatever_handle_it_names() {
    // CallNextHookEx(NULL, ...) is the common form: the walk continues from
    // the hook whose procedure is running on the caller's thread.
    let _guard = reset();
    let older = add(HookScope::Global, 1, 0xffff, 10);
    let newer = add(HookScope::Global, 1, 0xffff, 20);
    assert!(hook_next(caller()).is_none(), "no hook running: nothing to continue");
    assert!(hook_enter(caller().thread, newer));
    assert_eq!(hook_next(caller()).map(|(hook, _)| hook.handle), Some(older));
    assert!(hook_enter(caller().thread, older));
    assert!(hook_next(caller()).is_none(), "the innermost running hook is the last");
    hook_leave(caller().thread);
    assert_eq!(hook_next(caller()).map(|(hook, _)| hook.handle), Some(older), "back in the outer hook");
    hook_leave(caller().thread);
    assert!(hook_next(HookThread { thread: 2, process: 1 }).is_none(), "another thread runs no hook");
}
