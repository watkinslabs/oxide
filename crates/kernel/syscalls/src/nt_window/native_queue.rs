use sched::live::workqueue::StaticWork;
use sync::{Spinlock, TaskList};

#[cfg(target_arch = "x86_64")]
type Gate = hal_x86_64::X86IrqGate;
#[cfg(target_arch = "aarch64")]
type Gate = hal_aarch64::ArmIrqGate;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Event {
    Key { code: u16, pressed: bool, repeat: bool },
    Mouse { ty: u16, code: u16, value: i32 },
}

impl Event {
    fn key_state(self) -> Option<(usize, bool)> {
        match self {
            Self::Key { code, pressed, .. } => Some((usize::from(code), pressed)),
            Self::Mouse { ty: input::EV_KEY, code, value } => Some((usize::from(code), value != 0)),
            _ => None,
        }
    }
}

// One release credit per down key/button, with room for ordinary input bursts.
const CAPACITY: usize = input::KEY_CNT * 2;
const DRAIN_BATCH: usize = 64;

struct Queue {
    events: [Option<Event>; CAPACITY],
    head: usize,
    len: usize,
    down: [bool; input::KEY_CNT],
    releases: usize,
    overflow: bool,
}

impl Queue {
    const fn new() -> Self {
        Self { events: [None; CAPACITY], head: 0, len: 0, down: [false; input::KEY_CNT], releases: 0, overflow: false }
    }

    fn push(&mut self, event: Event) -> bool {
        let transition = event.key_state().filter(|(code, _)| *code < self.down.len());
        let mut releases = self.releases;
        if let Some((code, pressed)) = transition {
            if pressed && !self.down[code] { releases += 1; }
            if !pressed && self.down[code] { releases -= 1; }
        }
        if self.len + releases >= CAPACITY {
            self.overflow = true;
            return false;
        }
        if let Some((code, pressed)) = transition { self.down[code] = pressed; }
        self.releases = releases;
        self.events[(self.head + self.len) % CAPACITY] = Some(event);
        self.len += 1;
        true
    }

    fn pop(&mut self) -> Option<Event> {
        if self.len == 0 { return None; }
        let event = self.events[self.head].take();
        self.head = (self.head + 1) % CAPACITY;
        self.len -= 1;
        event
    }
}

static EVENTS: Spinlock<Queue, TaskList> = Spinlock::new(Queue::new());
static DRAIN: StaticWork = StaticWork::new(drain, 0);

fn submit(event: Event) -> bool {
    let admitted = EVENTS.lock_irqsave::<Gate>().push(event);
    DRAIN.schedule();
    admitted
}

/// A press is admitted only while a focused native owner holds the keyboard, so
/// the VT and NT never both take it; a release always follows its press.
pub(super) fn key(code: u16, pressed: bool, repeat: bool) -> bool {
    if pressed && !input::native_key_focus() { return false; }
    submit(Event::Key { code, pressed, repeat })
}
pub(super) fn mouse(ty: u16, code: u16, value: i32) -> bool { submit(Event::Mouse { ty, code, value }) }

fn drain(_: usize) {
    let overflow = core::mem::take(&mut EVENTS.lock_irqsave::<Gate>().overflow);
    if overflow { klog::kwarn!("nt input: hardware input queue full"); }
    for _ in 0..DRAIN_BATCH {
        let next = EVENTS.lock_irqsave::<Gate>().pop();
        let Some(event) = next else { return; };
        super::deliver(event);
    }
    if EVENTS.lock_irqsave::<Gate>().len != 0 { DRAIN.schedule(); }
}
