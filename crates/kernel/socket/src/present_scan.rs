// `[PL]` present-latency stream scan (`debug-present-lat`): finds the input
// and present messages of the key -> screen chain inside AF_UNIX stream
// payloads, so the trace can time each hop (compositor -> X server -> client
// -> X server -> compositor) at both the sending and the receiving task.
//
// A buffer is walked three ways and a walk counts only when its message
// lengths chain exactly to the end of the buffer:
// - Wayland wire: `[object u32][size << 16 | opcode u32]`, size >= 8, 4-aligned.
//   Hits: `wl_keyboard.key` (24 bytes, opcode 3, key < 0x100, state <= 1) and
//   `wl_surface.commit` (8 bytes, opcode 6).
// - X server -> client: errors and events are 32 bytes, replies and generic
//   events 32 + 4 * length. Hits: core KeyPress/KeyRelease, every generic
//   event (extension major + event type; XI2 key events carry the keycode).
// - X client -> server: `[major][minor][length u16]`, BIG-REQUESTS length 0
//   followed by a u32. Hits: core PutImage and extension minors 1 and 3
//   (PresentPixmap, ShmPutImage).
//
// Compiled for hosted tests and the trace build only.

/// One matched message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hit {
    /// `wl_keyboard.key(key, state)`.
    WlKey { key: u32, state: u32 },
    /// `wl_surface.commit` on `obj`.
    WlCommit { obj: u32 },
    /// Core KeyPress (2) / KeyRelease (3) with its X keycode.
    XKey { code: u8, kind: u8 },
    /// Generic event of extension `ext`, event type `evtype`; `detail` is the
    /// XI2 device-event detail (the keycode of a key event).
    XGeneric { ext: u8, evtype: u16, detail: u32 },
    /// Request `major`/`minor` of `len` bytes.
    XReq { major: u8, minor: u8, len: u32 },
}

const WL_HDR: usize = 8;
const WL_KEY_SIZE: usize = 24;
const WL_KEY_OPCODE: u16 = 3;
const WL_COMMIT_SIZE: usize = 8;
const WL_COMMIT_OPCODE: u16 = 6;
const WL_MAX_KEY: u32 = 0x100;
const X_UNIT: usize = 4;
const X_EVENT: usize = 32;
const X_ERROR: u8 = 0;
const X_REPLY: u8 = 1;
const X_KEY_PRESS: u8 = 2;
const X_KEY_RELEASE: u8 = 3;
const X_GENERIC: u8 = 35;
const X_SEND_EVENT_BIT: u8 = 0x80;
const X_PUT_IMAGE: u8 = 72;
const X_FIRST_EXTENSION: u8 = 128;
const X_PRESENT_PIXMAP_MINOR: u8 = 1;
const X_SHM_PUT_IMAGE_MINOR: u8 = 3;
const XI_DETAIL_OFF: usize = 16;

fn u16_at(b: &[u8], o: usize) -> u16 { u16::from_le_bytes([b[o], b[o + 1]]) }
fn u32_at(b: &[u8], o: usize) -> u32 { u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) }

/// Walk consecutive messages, calling `f(offset, len)` for each, only when
/// their lengths cover `b` exactly (validated first, so a partial walk reports
/// nothing). No allocation: the receive side scans under the queue lock.
fn walk(b: &[u8], len_at: impl Fn(&[u8], usize) -> Option<usize>, mut f: impl FnMut(usize, usize)) {
    let ok = |b: &[u8]| {
        let mut o = 0usize;
        while o < b.len() {
            match len_at(b, o) { Some(n) if n != 0 && o + n <= b.len() => o += n, _ => return false }
        }
        o != 0
    };
    if !ok(b) { return; }
    let mut o = 0usize;
    while o < b.len() { let n = len_at(b, o).unwrap_or(b.len()); f(o, n); o += n; }
}

fn wayland_len(b: &[u8], o: usize) -> Option<usize> {
    if o + WL_HDR > b.len() { return None; }
    let n = (u32_at(b, o + 4) >> 16) as usize;
    (n >= WL_HDR && n % X_UNIT == 0).then_some(n)
}

fn x_event_len(b: &[u8], o: usize) -> Option<usize> {
    if o + X_EVENT > b.len() { return None; }
    match b[o] & !X_SEND_EVENT_BIT {
        X_REPLY | X_GENERIC => Some(X_EVENT + X_UNIT * u32_at(b, o + 4) as usize),
        _ => Some(X_EVENT),
    }
}

fn x_request_len(b: &[u8], o: usize) -> Option<usize> {
    if o + X_UNIT > b.len() { return None; }
    match u16_at(b, o + 2) as usize {
        0 if o + 2 * X_UNIT <= b.len() => Some(X_UNIT * u32_at(b, o + 4) as usize),
        0 => None,
        n => Some(X_UNIT * n),
    }
}

/// Report every hit in `b`. # C: O(b.len() / 4)
pub fn scan(b: &[u8], mut hit: impl FnMut(Hit)) {
    walk(b, wayland_len, |o, n| {
            let op = (u32_at(b, o + 4) & 0xffff) as u16;
            if n == WL_KEY_SIZE && op == WL_KEY_OPCODE {
                let (key, state) = (u32_at(b, o + 16), u32_at(b, o + 20));
                if key < WL_MAX_KEY && state <= 1 { hit(Hit::WlKey { key, state }); }
            } else if n == WL_COMMIT_SIZE && op == WL_COMMIT_OPCODE {
                hit(Hit::WlCommit { obj: u32_at(b, o) });
            }
    });
    if b.len() % X_EVENT == 0 {
        walk(b, x_event_len, |o, n| {
                match b[o] & !X_SEND_EVENT_BIT {
                    X_KEY_PRESS | X_KEY_RELEASE => hit(Hit::XKey { code: b[o + 1], kind: b[o] & !X_SEND_EVENT_BIT }),
                    X_GENERIC => {
                        let detail = if n >= XI_DETAIL_OFF + X_UNIT { u32_at(b, o + XI_DETAIL_OFF) } else { 0 };
                        hit(Hit::XGeneric { ext: b[o + 1], evtype: u16_at(b, o + 8), detail });
                    }
                    X_ERROR | X_REPLY | _ => {}
                }
        });
    }
    walk(b, x_request_len, |o, n| {
            let (major, minor) = (b[o], b[o + 1]);
            if major == X_PUT_IMAGE
                || (major >= X_FIRST_EXTENSION && (minor == X_PRESENT_PIXMAP_MINOR || minor == X_SHM_PUT_IMAGE_MINOR)) {
                hit(Hit::XReq { major, minor, len: n as u32 });
            }
    });
}

/// Hits kept from one receive; scanned under the queue lock, emitted after it.
pub const MAX_HELD_HITS: usize = 8;

/// Fixed-capacity hit list: no allocation, so it can be filled while the
/// receiver holds the stream queue lock.
#[derive(Default)]
pub struct Held { hits: [Option<Hit>; MAX_HELD_HITS], n: usize }

impl Held {
    /// Scan `b` into the list; hits past capacity are dropped. # C: O(b.len() / 4)
    pub fn scan(&mut self, b: &[u8]) {
        scan(b, |h| if self.n < MAX_HELD_HITS { self.hits[self.n] = Some(h); self.n += 1; });
    }
    /// The kept hits. # C: O(1)
    pub fn hits(&self) -> impl Iterator<Item = Hit> + '_ { self.hits[..self.n].iter().flatten().copied() }
}

/// Generic events emitted: key events whose detail is an X keycode (XI2 key
/// and raw key events); other generic events (Present notifies) are not.
fn keyish_generic(evtype: u16, detail: u32) -> bool {
    const XI_KEY_EVENTS: [u16; 4] = [2, 3, 13, 14];
    const X_MAX_KEYCODE: u32 = 0xff;
    XI_KEY_EVENTS.contains(&evtype) && detail <= X_MAX_KEYCODE
}

/// Emit one `[PL]` line per hit for the current task, `send` choosing the
/// `>` (sender) or `<` (receiver) tag. Call with no lock held.
/// # C: O(hits)
#[cfg(feature = "debug-present-lat")]
pub fn emit(hits: impl Iterator<Item = Hit>, send: bool) {
    if klog::latwin::active().is_none() { return; }
    let comm = sched::live::current().map(|t| t.comm_bytes()).unwrap_or([0; 16]);
    for h in hits {
        let (tag, a, c): (&[u8; 3], u64, u64) = match h {
            Hit::WlKey { key, state } => (if send { b"WK>" } else { b"WK<" }, key as u64, state as u64),
            Hit::WlCommit { obj } => (if send { b"WC>" } else { b"WC<" }, obj as u64, 0),
            Hit::XKey { code, kind } => (if send { b"XK>" } else { b"XK<" }, code as u64, kind as u64),
            Hit::XGeneric { ext, evtype, detail } if keyish_generic(evtype, detail) =>
                (if send { b"XG>" } else { b"XG<" }, ((ext as u64) << 16) | evtype as u64, detail as u64),
            Hit::XGeneric { .. } => continue,
            Hit::XReq { major, minor, len } =>
                (if send { b"XR>" } else { b"XR<" }, ((major as u64) << 8) | minor as u64, len as u64),
        };
        klog::latwin::emit(tag, &comm, a, c);
    }
}

/// Scan an owned send payload and emit its hits. # C: O(b.len() / 4)
#[cfg(feature = "debug-present-lat")]
pub fn trace_send(b: &[u8]) {
    if klog::latwin::active().is_none() { return; }
    let mut held = Held::default();
    held.scan(b);
    emit(held.hits(), true);
}

#[cfg(test)]
#[path = "tests/present_scan.rs"]
mod tests;
