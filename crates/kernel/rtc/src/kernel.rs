//! Kernel platform: the character region and its file operations, the
//! device wait queues, and deferred work on the workqueue and timer thread.

extern crate alloc;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use sched::live::wait_list::WaitList;
use sync::{Spinlock, TaskList};
use syscall::Errno;
use timekeeper::rtc::{RtcDevice, RTC_MAX};
use vfs::{CharDevOps, Devt, File, KResult, PollSubscribers, VfsError};

use crate::class;
use crate::state::Env;
use crate::uapi::{CLASS_NAME, RTC_DEV_MAX};

/// Platform services singleton.
pub struct Platform;
/// # C: O(1)
pub static ENV: Platform = Platform;

static WAITS: [WaitList; RTC_MAX] = [const { WaitList::new() }; RTC_MAX];
static POLLS: Spinlock<[Option<Arc<PollSubscribers>>; RTC_MAX], TaskList> = Spinlock::new([const { None }; RTC_MAX]);
static IRQWORK_PENDING: [AtomicBool; RTC_MAX] = [const { AtomicBool::new(false) }; RTC_MAX];
/// Armed timer ids (0 = none).
static UIE_TIMER: [AtomicU64; RTC_MAX] = [const { AtomicU64::new(0) }; RTC_MAX];
static PIE_TIMER: [AtomicU64; RTC_MAX] = [const { AtomicU64::new(0) }; RTC_MAX];
/// Model devices backing the `/dev` nodes, retained for kernel life.
static MODEL: Spinlock<[Option<Arc<drv::Device>>; RTC_MAX], TaskList> = Spinlock::new([const { None }; RTC_MAX]);

/// Generation travels with the id in one work/timer argument.
const GEN_SHIFT: u32 = 8;
const ID_MASK: usize = (1 << GEN_SHIFT) - 1;
fn pack(id: usize, gen: u32) -> usize { id | ((gen as usize) << GEN_SHIFT) }
fn unpack(arg: usize) -> (usize, u32) { (arg & ID_MASK, (arg >> GEN_SHIFT) as u32) }

fn poll_subs(id: usize) -> Option<Arc<PollSubscribers>> {
    let mut g = POLLS.lock();
    let slot = g.get_mut(id)?;
    Some(Arc::clone(slot.get_or_insert_with(|| Arc::new(PollSubscribers::new()))))
}

fn cancel(slot: &AtomicU64) {
    if let Some(t) = timer::TimerId::from_raw(slot.swap(0, Ordering::AcqRel)) { let _ = timer::unregister_oneshot(t); }
}

fn irqwork_fn(id: usize) {
    if let Some(p) = IRQWORK_PENDING.get(id) { p.store(false, Ordering::Release); }
    class::run_irqwork(id);
}
fn uie_task_fn(arg: usize) { let (id, gen) = unpack(arg); class::run_uie_task(id, gen); }
fn uie_timer_fn(arg: usize) {
    let (id, gen) = unpack(arg);
    if let Some(s) = UIE_TIMER.get(id) { s.store(0, Ordering::Release); }
    class::run_uie_timer(id, gen);
}
fn pie_fn(arg: usize) {
    let (id, gen) = unpack(arg);
    if let Some(next) = class::run_pie(id, gen, timekeeper::raw_monotonic_ns()) {
        PIE_TIMER[id].store(timer::register_oneshot(next, arg, pie_fn).raw(), Ordering::Release);
    }
}

impl Env for Platform {
    fn wake(&self, id: usize) {
        if let Some(w) = WAITS.get(id) { w.wake_all(); }
        if let Some(p) = poll_subs(id) {
            p.notify_mask(vfs::POLL_IN | vfs::POLL_RDNORM);
            p.kill_fasync(vfs::file::SIGIO, vfs::file::reason::POLL_IN);
        }
    }
    fn schedule_irqwork(&self, id: usize) {
        let Some(p) = IRQWORK_PENDING.get(id) else { return; };
        if !p.swap(true, Ordering::AcqRel) && !sched::live::workqueue::queue_work(irqwork_fn, id) { p.store(false, Ordering::Release); }
    }
    fn schedule_uie_task(&self, id: usize, gen: u32) { let _ = sched::live::workqueue::queue_work(uie_task_fn, pack(id, gen)); }
    fn arm_uie_timer(&self, id: usize, gen: u32, delay_ns: u64) {
        let t = timer::register_oneshot(timekeeper::raw_monotonic_ns() + delay_ns, pack(id, gen), uie_timer_fn);
        UIE_TIMER[id].store(t.raw(), Ordering::Release);
    }
    fn cancel_uie_timer(&self, id: usize) { if let Some(s) = UIE_TIMER.get(id) { cancel(s); } }
    fn arm_pie(&self, id: usize, gen: u32, deadline_ns: u64) {
        let t = timer::register_oneshot(deadline_ns, pack(id, gen), pie_fn);
        PIE_TIMER[id].store(t.raw(), Ordering::Release);
    }
    fn cancel_pie(&self, id: usize) { if let Some(s) = PIE_TIMER.get(id) { cancel(s); } }
    fn monotonic_ns(&self) -> u64 { timekeeper::raw_monotonic_ns() }
}

/// Device interrupt (`rtc_update_irq`): expire timers in process context.
/// # C: O(1)
/// # Ctx: hard IRQ
pub fn irq(id: usize) { ENV.schedule_irqwork(id); }

struct UserMem;
impl crate::dev::UserIo for UserMem {
    fn copy_in(&mut self, addr: usize, buf: &mut [u8]) -> Result<(), Errno> { uaccess::copy_from_user(buf, addr as u64) }
    fn copy_out(&mut self, addr: usize, buf: &[u8]) -> Result<(), Errno> { uaccess::copy_to_user(addr as u64, buf) }
}

fn verr(e: Errno) -> VfsError { VfsError::from_errno(e.as_i32()) }

fn id_of(devt: Devt) -> usize { devt.minor() as usize }

fn events(id: usize) -> Option<u64> { class::with(id, |st, _| Ok(crate::dev::take_events(st))).ok().flatten() }

fn pending(id: usize) -> bool { class::with(id, |st, _| Ok(st.irq_data != 0)).unwrap_or(false) }

fn put_events(word: u64, len: usize, buf: &mut [u8]) -> usize {
    if len == crate::uapi::UINT_SIZE { buf[..len].copy_from_slice(&(word as u32).to_ne_bytes()); }
    else { buf[..len].copy_from_slice(&word.to_ne_bytes()); }
    len
}

/// `rtc_dev_fops`.
struct RtcChar;

impl CharDevOps for RtcChar {
    fn open_file(&self, devt: Devt, _file: &File) -> KResult<()> {
        class::with(id_of(devt), |st, _| crate::dev::open(st)).map_err(verr)
    }
    fn read_file(&self, devt: Devt, _file: &File, _off: u64, buf: &mut [u8]) -> KResult<usize> {
        let id = id_of(devt);
        let len = crate::dev::read_len(buf.len()).map_err(verr)?;
        loop {
            if let Some(w) = events(id) { return Ok(put_events(w, len, buf)); }
            // SAFETY: `pending` is a pure predicate over class state; every
            // transition to pending events wakes this list (`Env::wake`).
            if unsafe { sched::live::wait_event_interruptible(&WAITS[id], || pending(id)) } == sched::WaitOutcome::Interrupted {
                return Err(VfsError::Erestartsys);
            }
        }
    }
    fn read_nonblock_file(&self, devt: Devt, _file: &File, _off: u64, buf: &mut [u8]) -> KResult<usize> {
        let len = crate::dev::read_len(buf.len()).map_err(verr)?;
        events(id_of(devt)).map(|w| put_events(w, len, buf)).ok_or(VfsError::Eagain)
    }
    fn can_poll(&self, _devt: Devt) -> bool { true }
    fn poll_file(&self, devt: Devt, _file: &File) -> KResult<u32> {
        Ok(if pending(id_of(devt)) { vfs::POLL_IN | vfs::POLL_RDNORM } else { 0 })
    }
    fn poll_subscribers_file(&self, devt: Devt, _file: &File) -> Option<Arc<PollSubscribers>> { poll_subs(id_of(devt)) }
    fn ioctl_file(&self, devt: Devt, _file: &File, cmd: u32, arg: usize) -> KResult<usize> {
        let caps = sched::live::current().map_or(crate::dev::Caps::default(), |t| crate::dev::Caps {
            sys_time: t.has_cap(sched::cap::SYS_TIME), sys_resource: t.has_cap(sched::cap::SYS_RESOURCE),
        });
        class::with(id_of(devt), |st, dev| crate::dev::ioctl(st, dev, &ENV, &mut UserMem, cmd, arg, caps)).map_err(verr)
    }
    fn release_file(&self, devt: Devt, _file: &File) {
        let _ = class::with(id_of(devt), |st, dev| { crate::dev::release(st, dev, &ENV); Ok(()) });
    }
}

/// `rtc_dev_init`: claim the class's minors on a dynamic major.
/// # C: O(dynamic range)
pub fn init() {
    match vfs::alloc_chrdev_region(0, RTC_DEV_MAX, Arc::new(RtcChar)) {
        Ok(major) => class::set_major(major),
        Err(_) => klog::kwarn!("rtc: failed to allocate char dev region"),
    }
}

/// Publish `rtcN`'s model device: `/dev/rtcN`, the class uevent and its
/// `/proc/devices` major. # C: O(1)
pub fn publish(id: usize, _dev: &RtcDevice) {
    let Some(devt) = class::devt(id) else { return; };
    let name = alloc::format!("{CLASS_NAME}{id}");
    let model = Arc::new(drv::Device::new(CLASS_NAME, String::from(&name), 0, 0, 0)
        .with_devnode(CLASS_NAME, name, Some(devt)));
    if drv::try_device_add(Arc::clone(&model)).is_ok() {
        if let Some(slot) = MODEL.lock().get_mut(id) { *slot = Some(model); }
    }
    klog::kinfo!("rtc: registered class device");
}
