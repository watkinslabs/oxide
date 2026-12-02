use super::*;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Error { Inval, Busy, Perm }

pub type KResult<T> = core::result::Result<T, Error>;

#[derive(Copy, Clone)]
pub struct VtSlot {
    pub kd_mode: u32,
    pub vt_mode: VtMode,
    pub owner_vpid: u32,
    pub owner_tid: u32,
    pub leds: u32,
    pub cols: u16,
    pub rows: u16,
    pub locked: bool,
    pub allocated: bool,
}

impl Default for VtSlot {
    fn default() -> Self {
        Self {
            kd_mode: KD_TEXT,
            vt_mode: VtMode { mode: VT_AUTO, waitv: 0, relsig: 0, acqsig: 0, frsig: 0 },
            owner_vpid: 0,
            owner_tid: 0,
            leds: 0,
            cols: 80,
            rows: 25,
            locked: false,
            allocated: false,
        }
    }
}

/// Linux `kbd_table[].kbdmode`, per VT. Atomic, not under `SLOTS`: the
/// keyboard handler reads it from the input core's IRQ-context fan-out, where
/// the process-context `SLOTS` lock must never be taken. Default follows the
/// reference's UTF-8 console default (`K_UNICODE`).
pub static KB_MODE: [AtomicU32; MAX_NR_CONSOLES] =
    [const { AtomicU32::new(K_UNICODE) }; MAX_NR_CONSOLES];
pub static PENDING_SWITCH: AtomicU8 = AtomicU8::new(0);
pub static SIGNAL_HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
pub static OWNER_ALIVE: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
pub static ON_SWITCH: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
pub static ACTIVE_VT: AtomicU8 = AtomicU8::new(0);
pub static SLOTS: Spinlock<[VtSlot; MAX_NR_CONSOLES], DriverLockClass> = Spinlock::new([
    VtSlot {
        kd_mode: KD_TEXT,
        vt_mode: VtMode { mode: VT_AUTO, waitv: 0, relsig: 0, acqsig: 0, frsig: 0 },
        owner_vpid: 0,
        owner_tid: 0,
        leds: 0,
        cols: 80,
        rows: 25,
        locked: false,
        allocated: false,
    };
    MAX_NR_CONSOLES
]);

pub fn set_signal_hook(f: fn(pid: u32, signo: u16)) {
    SIGNAL_HOOK.store(f as *mut (), Ordering::Release);
}

pub(super) fn fire_signal(pid: u32, signo: u16) {
    if pid == 0 || signo == 0 { return; }
    let raw = SIGNAL_HOOK.load(Ordering::Acquire);
    if raw.is_null() { return; }
    // SAFETY: `SIGNAL_HOOK` is only ever stored by `set_signal_hook`, whose
    // typed parameter forces the value to be exactly a `fn(u32, u16)` cast to
    // `*mut ()`. The null case returned above, so `raw` here is a live
    // `'static` code address of that signature.
    let f: fn(u32, u16) = unsafe { core::mem::transmute::<*mut (), fn(u32, u16)>(raw) };
    f(pid, signo);
}

pub fn set_owner_alive_hook(f: fn(vpid: u32, tid: u32) -> bool) {
    OWNER_ALIVE.store(f as *mut (), Ordering::Release);
}

pub(super) fn owner_alive(vpid: u32, tid: u32) -> bool {
    if vpid == 0 && tid == 0 { return false; }
    let raw = OWNER_ALIVE.load(Ordering::Acquire);
    if raw.is_null() { return true; }
    type AliveFn = fn(u32, u32) -> bool;
    // SAFETY: the only non-null store to `OWNER_ALIVE` is `set_owner_alive_hook`,
    // whose typed parameter forces exactly this signature; the test reset stores
    // null and the null case returned above.
    let f: AliveFn = unsafe { core::mem::transmute::<*mut (), AliveFn>(raw) };
    f(vpid, tid)
}

pub fn set_switch_hook(f: fn(n: u8)) {
    ON_SWITCH.store(f as *mut (), Ordering::Release);
}

pub(super) fn fire_switch(n: u8) {
    let raw = ON_SWITCH.load(Ordering::Acquire);
    if raw.is_null() { return; }
    // SAFETY: the only non-null store to `ON_SWITCH` is `set_switch_hook`, whose
    // typed parameter forces exactly `fn(u8)`; the test reset stores null and
    // the null case returned above.
    let f: fn(u8) = unsafe { core::mem::transmute::<*mut (), fn(u8)>(raw) };
    f(n);
}

#[derive(Copy, Clone, Debug)]
pub struct VtSlotSnap {
    pub kd_mode: u32,
    pub kb_mode: u32,
    pub vt_mode: VtMode,
    pub owner_vpid: u32,
    pub owner_tid: u32,
    pub leds: u32,
    pub cols: u16,
    pub rows: u16,
    pub locked: bool,
    pub allocated: bool,
}
