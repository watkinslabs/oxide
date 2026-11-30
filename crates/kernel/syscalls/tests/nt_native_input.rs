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

struct Entry { foreground: bool, group: Weak<()>, state: State, wait: Arc<Wait> }
struct Wait;
impl Wait { fn wake_all(&self) { assert!(GUI.0.try_lock().is_ok()); } }
#[derive(Debug, PartialEq, Eq)]
enum Delivered { Key(u16, bool, bool), Mouse(u16, u16, i32) }
struct State(Vec<Delivered>);
impl State {
    fn post_focused_key(&mut self, code: u16, pressed: bool, repeat: bool) -> Result<(), WindowError> {
        self.0.push(Delivered::Key(code, pressed, repeat)); Ok(())
    }
    fn post_hardware_mouse(&mut self, ty: u16, code: u16, value: i32) -> Result<(), WindowError> {
        self.0.push(Delivered::Mouse(ty, code, value)); Ok(())
    }
}
mod nt_compositor {
    pub fn monitors(_: &super::Arc<()>) -> Option<()> { None }
}

fn drain() {
    // SAFETY: this single-test binary owns hosted CPU 0 and invokes its worker outside GUI.
    unsafe { sched::live::workqueue::drain_hosted(0); }
}

#[test]
fn native_irq_producer_orders_input_and_preserves_release_under_pressure() {
    let group = Arc::new(());
    let entry = Entry { foreground: true, group: Arc::downgrade(&group), state: State(Vec::new()), wait: Arc::new(Wait) };
    GUI.lock().push(entry);
    native_input::install();
    let code = input::KEY_POWER;
    {
        let gui = GUI.lock();
        assert!(input::dispatch_native_key_event(code, true, false));
        assert!(!input::dispatch_native_rel_event(input::REL_X, 2));
        assert!(input::dispatch_native_mouse_event(input::EV_REL, input::REL_X, 2));
        assert!(input::dispatch_native_key_event(code, true, true));
        assert!(input::dispatch_native_key_event(code, false, false));
        assert!(gui[0].state.0.is_empty());
    }
    drain();
    assert_eq!(GUI.lock()[0].state.0, [
        Delivered::Key(code, true, false), Delivered::Mouse(input::EV_REL, input::REL_X, 2),
        Delivered::Key(code, true, true), Delivered::Key(code, false, false),
    ]);
    GUI.lock()[0].state.0.clear();
    assert!(input::dispatch_native_key_event(code, true, false));
    let mut accepted = 0;
    while input::dispatch_native_key_event(code, true, true) { accepted += 1; }
    assert!(accepted > 0);
    assert!(input::dispatch_native_key_event(code, false, false), "an admitted down reserves its up");
    drain();
    let gui = GUI.lock();
    let events = &gui[0].state.0;
    assert_eq!(events.len(), accepted + 2);
    assert_eq!(events.first(), Some(&Delivered::Key(code, true, false)));
    assert!(events[1..events.len() - 1].iter().all(|ev| *ev == Delivered::Key(code, true, true)));
    assert_eq!(events.last(), Some(&Delivered::Key(code, false, false)));
}
