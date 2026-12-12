use super::*;
use alloc::sync::Arc;

#[test]
fn fresh_process_cursor_tables_reserve_null_and_restore_their_own_counter() {
    let mut state = WindowManager::new();
    state.enter_process(41);
    let first = state.create_cursor_icon(true).unwrap();
    assert_eq!(first, OEM_CURSOR_BASE);
    assert_eq!(state.icon_info(0), None);
    state.enter_process(42);
    assert_eq!(state.create_cursor_icon(false).unwrap(), OEM_CURSOR_BASE);
    state.enter_process(41);
    assert_eq!(state.create_cursor_icon(false).unwrap(), first + 1);
    state.exit_process(41);
    state.enter_process(43);
    assert_eq!(state.create_cursor_icon(true).unwrap(), OEM_CURSOR_BASE);
}

fn name(text: &str) -> Vec<u16> { text.encode_utf16().collect() }

fn register(state: &mut WindowManager, class: &str, wndproc: u64) -> u16 {
    state.register_class_desc(ClassRegistration { atom: MIN_STRING_ATOM + 5, module: wndproc, ..ClassRegistration::new(&name(class), wndproc) }).unwrap()
}

fn all_top_level() -> HwndListFilter { HwndListFilter { window: None, children: false, thread: 0 } }

/// One tree per desktop: a window two processes create on one desktop is in
/// both processes' enumeration, while each process registers its own class
/// of the same name and a window answers its creator's class.
#[test]
fn processes_on_one_desktop_share_the_tree_and_keep_their_classes() {
    let desktop = Arc::new(DesktopWindows::new(handle_space::FIRST_OWNER_BLOCK));
    let (doom, probe) = (WindowView::new(Arc::clone(&desktop)), WindowView::new(Arc::clone(&desktop)));
    let game = { let mut state = doom.lock(); let atom = register(&mut state, "Game", 0x1000); state.create_class_atom(7, None, atom).unwrap() };
    let mine = { let mut state = probe.lock(); let atom = register(&mut state, "Game", 0x2000); state.create_class_atom(9, None, atom).unwrap() };
    let state = probe.lock();
    let listed = state.hwnd_list(all_top_level());
    assert!(listed.contains(&game) && listed.contains(&mine), "one desktop, one top-level list: {listed:?}");
    assert_eq!(state.get(game).unwrap().process, doom.process());
    // The other process's window names its creator's registration.
    assert_eq!(state.class_name(game), Some(name("Game").as_slice()));
    assert_eq!((state.window_class(game).unwrap().module, state.window_class(mine).unwrap().module), (0x1000, 0x2000));
}

/// A process's classes leave with it; the desktop's other windows stay.
#[test]
fn a_departing_process_takes_its_classes_not_the_tree() {
    let desktop = Arc::new(DesktopWindows::new(handle_space::FIRST_OWNER_BLOCK));
    let stays = WindowView::new(Arc::clone(&desktop));
    let window = { let mut state = stays.lock(); let atom = register(&mut state, "Stay", 1); state.create_class_atom(3, None, atom).unwrap() };
    {
        let leaves = WindowView::new(Arc::clone(&desktop));
        let mut state = leaves.lock();
        register(&mut state, "Gone", 2);
        assert!(state.find_class(&name("Gone"), 0).is_some());
        assert!(state.find_class(&name("Stay"), 0).is_none(), "another process's class is not the caller's");
    }
    let mut state = stays.lock();
    assert!(state.get(window).is_some());
    assert!(state.find_class(&name("Stay"), 0).is_some());
    let returning = state.process_key() + 1000;
    state.enter_process(returning);
    assert!(state.find_class(&name("Gone"), 0).is_none());
}

/// Focus set by one process's thread is not another process's thread's
/// focus, and a window's destruction clears it from the parked input that
/// held it.
#[test]
fn per_thread_input_focus_survives_switching_and_destruction_clears_parked_focus() {
    let desktop = Arc::new(DesktopWindows::new(handle_space::FIRST_OWNER_BLOCK));
    let (first, second) = (WindowView::new(Arc::clone(&desktop)), WindowView::new(Arc::clone(&desktop)));
    let window = { let mut state = first.lock(); state.enter_thread(Some(7)); let window = state.create(7, None, 0).unwrap(); state.set_focus(7, Some(window)).unwrap(); window };
    { let mut state = second.lock(); state.enter_thread(Some(9)); assert_eq!(state.focused(), None); }
    { let mut state = first.lock(); state.enter_thread(Some(7)); assert_eq!(state.focused(), Some(window)); }
    { let mut state = second.lock(); state.enter_thread(Some(9)); state.destroy(window).unwrap(); }
    let mut state = first.lock(); state.enter_thread(Some(7)); assert_eq!(state.focused(), None);
}

/// A thread owning a window is busy on its desktop; another thread is not.
#[test]
fn a_thread_with_a_window_is_busy_on_its_desktop() {
    let mut state = WindowManager::new();
    assert!(!state.thread_owns_windows(7));
    let window = state.create(7, None, 0).unwrap();
    assert!(state.thread_owns_windows(7) && !state.thread_owns_windows(8));
    state.destroy(window).unwrap();
    assert!(!state.thread_owns_windows(7));
}

/// A window timer is the window's own process's: another process on the
/// desktop can neither set nor kill one on it.
#[test]
fn a_window_timer_is_refused_to_another_process() {
    let desktop = Arc::new(DesktopWindows::new(handle_space::FIRST_OWNER_BLOCK));
    let (owner, other) = (WindowView::new(Arc::clone(&desktop)), WindowView::new(Arc::clone(&desktop)));
    let window = { let mut state = owner.lock(); let window = state.create(7, None, 0).unwrap(); state.set_timer(7, Some(window), WM_TIMER, 5, 100, 0, 0).unwrap(); window };
    let mut state = other.lock();
    assert_eq!(state.set_timer(9, Some(window), WM_TIMER, 6, 100, 0, 0), Err(WindowError::WrongThread));
    assert!(!state.kill_timer(9, Some(window), WM_TIMER, 5));
    drop(state);
    assert!(owner.lock().kill_timer(7, Some(window), WM_TIMER, 5));
}

/// SetWindowLong on another process's window is refused, not applied with
/// the caller's procedure handles.
#[test]
fn another_process_window_long_is_refused() {
    let desktop = Arc::new(DesktopWindows::new(handle_space::FIRST_OWNER_BLOCK));
    let (owner, other) = (WindowView::new(Arc::clone(&desktop)), WindowView::new(Arc::clone(&desktop)));
    let window = owner.lock().create(7, None, 0).unwrap();
    assert_eq!(other.lock().set_window_long_with_encoding(window, GWLP_WNDPROC, 8, 0x1234, true), Err(LongPtrError::AccessDenied));
    assert!(owner.lock().set_window_long_with_encoding(window, GWLP_WNDPROC, 8, 0x1234, true).is_ok());
}
