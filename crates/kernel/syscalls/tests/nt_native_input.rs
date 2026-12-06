//! Run native hook admission, reserved work placement and GUI delivery together.
extern crate alloc;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use ipc::win32_window::WindowError;

#[path = "../src/nt_window/native_input.rs"]
mod native_input;

struct Gui(Mutex<Vec<Entry>>);
impl Gui {
    fn lock(&self) -> MutexGuard<'_, Vec<Entry>> {
        self.0.try_lock().expect("hardware producer reentered GUI")
    }
}
static GUI: Gui = Gui(Mutex::new(Vec::new()));

struct Entry { foreground: bool, native: bool, group: Weak<()>, windows: Windows, wait: Arc<Wait> }
/// The desktop window state the entry reaches, locked per request.
struct Windows(Mutex<State>);
impl Windows { fn lock(&self) -> MutexGuard<'_, State> { self.0.try_lock().expect("desktop window state locked twice") } }
type GuiEntry = Entry;
struct Wait;
impl Wait { fn wake_all(&self) { assert!(GUI.0.try_lock().is_ok()); } }
#[derive(Debug, PartialEq, Eq)]
enum Delivered { Key(u16, bool, bool), Mouse(u16, u16, i32) }
struct State(Vec<Delivered>, Option<u32>);
impl State {
    fn focused(&self) -> Option<u32> { self.1 }
    fn post_focused_key(&mut self, code: u16, pressed: bool, repeat: bool) -> Result<(), WindowError> {
        self.0.push(Delivered::Key(code, pressed, repeat)); Ok(())
    }
    fn post_hardware_mouse(&mut self, ty: u16, code: u16, value: i32) -> Result<Option<ipc::win32_window::rawinput::RawMouse>, WindowError> {
        self.0.push(Delivered::Mouse(ty, code, value));
        Ok(Some(ipc::win32_window::rawinput::RawMouse { last_x: value, ..Default::default() }))
    }
}

/// The desktop raw dispatch the native path hands each pointer record to.
mod raw_dispatch {
    use super::*;
    pub(crate) static RAW: Mutex<Vec<(usize, i32)>> = Mutex::new(Vec::new());
    pub(crate) fn mouse(entries: &mut [GuiEntry], holder: usize, mouse: ipc::win32_window::rawinput::RawMouse) -> Vec<Arc<Wait>> {
        RAW.lock().unwrap().push((holder, mouse.last_x));
        vec![Arc::clone(&entries[holder].wait)]
    }
}

fn drain() {
    // SAFETY: this single-test binary owns hosted CPU 0 and invokes its worker outside GUI.
    unsafe { sched::live::workqueue::drain_hosted(0); }
}

#[test]
fn native_irq_producer_orders_input_and_preserves_release_under_pressure() {
    let group = Arc::new(());
    let entry = Entry { foreground: true, native: true, group: Arc::downgrade(&group), windows: Windows(Mutex::new(State(Vec::new(), Some(1)))), wait: Arc::new(Wait) };
    GUI.lock().push(entry);
    native_input::install();
    native_input::publish(&GUI.lock());
    let code = input::KEY_POWER;
    {
        let gui = GUI.lock();
        assert!(input::dispatch_native_key_event(code, true, false));
        assert!(!input::dispatch_native_rel_event(input::REL_X, 2));
        assert!(input::dispatch_native_mouse_event(input::EV_REL, input::REL_X, 2));
        assert!(input::dispatch_native_key_event(code, true, true));
        assert!(input::dispatch_native_key_event(code, false, false));
        assert!(gui[0].windows.lock().0.is_empty());
    }
    drain();
    assert_eq!(GUI.lock()[0].windows.lock().0, [
        Delivered::Key(code, true, false), Delivered::Mouse(input::EV_REL, input::REL_X, 2),
        Delivered::Key(code, true, true), Delivered::Key(code, false, false),
    ]);
    assert_eq!(*raw_dispatch::RAW.lock().unwrap(), [(0, 2)], "the pointer record reaches the desktop raw dispatch from the foreground process");
    GUI.lock()[0].windows.lock().0.clear();
    assert!(input::dispatch_native_key_event(code, true, false));
    let mut accepted = 0;
    while input::dispatch_native_key_event(code, true, true) { accepted += 1; }
    assert!(accepted > 0);
    assert!(input::dispatch_native_key_event(code, false, false), "an admitted down reserves its up");
    drain();
    let gui = GUI.lock();
    let windows = gui[0].windows.lock();
    let events = &windows.0;
    assert_eq!(events.len(), accepted + 2);
    assert_eq!(events.first(), Some(&Delivered::Key(code, true, false)));
    assert!(events[1..events.len() - 1].iter().all(|ev| *ev == Delivered::Key(code, true, true)));
    assert_eq!(events.last(), Some(&Delivered::Key(code, false, false)));
    drop(windows);
    drop(gui);
    // Focus leaves the native process: presses belong to the Linux keyboard
    // again, while a release still follows the press NT already took.
    GUI.lock()[0].windows.lock().1 = None;
    native_input::publish(&GUI.lock());
    assert!(!input::native_key_focus());
    assert!(!input::dispatch_native_key_event(code, true, false), "no focused owner: press not consumed");
    assert!(input::dispatch_native_key_event(code, false, false));
    GUI.lock()[0].windows.lock().1 = Some(1);
    native_input::publish(&GUI.lock());
    assert!(input::native_key_focus());
}

fn entry(foreground: bool, native: bool, group: &Arc<()>, focus: Option<u32>) -> Entry {
    Entry { foreground, native, group: Arc::downgrade(group), windows: Windows(Mutex::new(State(Vec::new(), focus))), wait: Arc::new(Wait) }
}

#[test]
fn key_owner_is_the_focused_foreground_native_process_only() {
    let live = Arc::new(());
    let dead = Arc::downgrade(&Arc::new(()));
    assert_eq!(native_input::key_owner(&[entry(true, true, &live, Some(1))]), Some(0));
    assert_eq!(native_input::key_owner(&[entry(false, true, &live, Some(1)), entry(true, true, &live, Some(2))]), Some(1));
    assert_eq!(native_input::key_owner(&[entry(true, true, &live, None)]), None, "no focused window");
    assert_eq!(native_input::key_owner(&[entry(false, true, &live, Some(1))]), None, "no foreground process");
    assert_eq!(native_input::key_owner(&[entry(true, false, &live, Some(1))]), None, "compositor-bound process");
    let mut gone = entry(true, true, &live, Some(1));
    gone.group = dead;
    assert_eq!(native_input::key_owner(&[gone]), None, "exited process");
    assert_eq!(native_input::key_owner(&[]), None);
}
