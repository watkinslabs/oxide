// `/dev/rtcN` ioctl contract: permission ladder ahead of user copies, errno
// per command, record layouts, and what an alarm-less device reports.

use super::*;
use crate::dev::{ioctl, open, read_len, release, take_events, Caps};
use crate::uapi::*;
use timekeeper::rtc::FEATURE_UPDATE_INTERRUPT;

const ROOT: Caps = Caps { sys_time: true, sys_resource: true };
const USER: Caps = Caps { sys_time: false, sys_resource: false };

fn run(st: &mut ClassState, dev: &RtcDevice, env: &Rec, mem: &mut Mem, cmd: u32, arg: usize, caps: Caps) -> Result<usize, Errno> {
    ioctl(st, dev, env, mem, cmd, arg, caps)
}

#[test]
fn ioctl_numbers_match_the_abi() {
    assert_eq!(RTC_RD_TIME, 0x8024_7009);
    assert_eq!(RTC_SET_TIME, 0x4024_700a);
    assert_eq!(RTC_WKALM_SET, 0x4028_700f);
    assert_eq!(RTC_WKALM_RD, 0x8028_7010);
    assert_eq!(RTC_IRQP_READ, 0x8008_700b);
    assert_eq!(RTC_PARAM_GET, 0x4018_7013);
    assert_eq!(RTC_UIE_ON, 0x7003);
    assert_eq!(RTC_VL_READ, 0x8004_7013);
}

#[test]
fn rd_time_copies_the_reading_or_reports_its_error() {
    let (dev, env) = (plain_dev(), Rec::default());
    let mut st = state(&dev);
    let mut mem = Mem::new(RTC_TIME_SIZE);
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_RD_TIME, BASE, USER), Ok(0));
    let tm = tm_from(mem.buf[..RTC_TIME_SIZE].try_into().unwrap());
    assert_eq!(tm_to_time64(&tm), NOW);
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_RD_TIME, 0, USER), Err(Errno::Efault));
    HW.with(|h| h.fail_read.set(true));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_RD_TIME, 0, USER), Err(Errno::Eio), "read error before copy");
    HW.with(|h| h.fail_read.set(false));
}

#[test]
fn set_time_checks_capability_before_copy_then_validity() {
    let (dev, env) = (plain_dev(), Rec::default());
    let mut st = state(&dev);
    let mut mem = Mem::new(RTC_TIME_SIZE);
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_SET_TIME, 0, USER), Err(Errno::Eacces), "EACCES before EFAULT");
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_SET_TIME, 0, ROOT), Err(Errno::Efault));
    let mut bad = time64_to_tm(NOW + 60);
    bad.mon = 12;
    mem.buf.copy_from_slice(&tm_bytes(&bad));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_SET_TIME, BASE, ROOT), Err(Errno::Einval));
    mem.buf.copy_from_slice(&tm_bytes(&time64_to_tm(NOW + 60)));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_SET_TIME, BASE, ROOT), Ok(0));
    assert_eq!(HW.with(|h| h.now.get()), NOW + 60);
    HW.with(|h| h.now.set(NOW));
}

#[test]
fn set_time_outside_a_declared_range_is_erange() {
    let (dev, env) = (plain_dev().with_range(0, u32::MAX as u64), Rec::default());
    let mut st = state(&dev);
    let mut mem = Mem::new(RTC_TIME_SIZE);
    mem.buf.copy_from_slice(&tm_bytes(&time64_to_tm(u32::MAX as i64 + 1)));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_SET_TIME, BASE, ROOT), Err(Errno::Erange));
}

#[test]
fn alarm_commands_on_an_alarmless_device_are_einval() {
    let (dev, env) = (plain_dev(), Rec::default());
    let mut st = state(&dev);
    let mut mem = Mem::new(RTC_WKALRM_SIZE);
    for cmd in [RTC_ALM_READ, RTC_WKALM_RD] {
        assert_eq!(run(&mut st, &dev, &env, &mut mem, cmd, BASE, USER), Err(Errno::Einval));
    }
    mem.buf[..RTC_TIME_SIZE].copy_from_slice(&tm_bytes(&time64_to_tm(NOW + 10)));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_ALM_SET, BASE, USER), Err(Errno::Einval));
    mem.buf.copy_from_slice(&wkalrm_bytes(&RtcWkalrm { enabled: 1, pending: 0, time: time64_to_tm(NOW + 10) }));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_WKALM_SET, BASE, USER), Err(Errno::Einval));
}

#[test]
fn aie_on_without_alarm_is_einval_but_queues_the_expired_alarm_timer() {
    let (dev, env) = (plain_dev(), Rec::default());
    let mut st = state(&dev);
    let mut mem = Mem::new(0);
    // The alarm timer starts at the epoch: queuing it finds it already past
    // and schedules expiry before the driver check refuses.
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_AIE_ON, 0, USER), Err(Errno::Einval));
    assert_eq!(env.take(), [Ev::IrqWork]);
    crate::interface::do_work(&mut st, &dev, &env);
    assert_eq!(take_events(&mut st), Some(u64::from(RTC_IRQF | RTC_AF) | (1 << RTC_COUNT_SHIFT)));
}

#[test]
fn wkalm_set_programs_the_hardware_and_reads_back() {
    let (dev, env) = (alarm_dev(), Rec::default());
    let mut st = state(&dev);
    let mut mem = Mem::new(RTC_WKALRM_SIZE);
    mem.buf.copy_from_slice(&wkalrm_bytes(&RtcWkalrm { enabled: 1, pending: 0, time: time64_to_tm(NOW + 100) }));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_WKALM_SET, BASE, USER), Ok(0));
    assert_eq!(HW.with(|h| h.alarm.get()).map(|a| tm_to_time64(&a.time)), Some(NOW + 100));
    assert!(HW.with(|h| h.irq_en.get()));
    mem.buf.fill(0xa5);
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_WKALM_RD, BASE, USER), Ok(0));
    let a = wkalrm_from(mem.buf[..RTC_WKALRM_SIZE].try_into().unwrap());
    assert_eq!((a.enabled, a.pending, tm_to_time64(&a.time)), (1, 0, NOW + 100));
    assert_eq!(&mem.buf[2..4], &[0, 0], "padding cleared");
}

#[test]
fn wkalm_set_in_the_past_is_accepted_and_expires_at_once() {
    let (dev, env) = (alarm_dev(), Rec::default());
    let mut st = state(&dev);
    let mut mem = Mem::new(RTC_WKALRM_SIZE);
    mem.buf.copy_from_slice(&wkalrm_bytes(&RtcWkalrm { enabled: 1, pending: 0, time: time64_to_tm(NOW - 5) }));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_WKALM_SET, BASE, USER), Ok(0));
    assert_eq!(env.take(), [Ev::IrqWork]);
}

#[test]
fn alm_set_is_time_of_day_and_wraps_to_tomorrow() {
    let (dev, env) = (alarm_dev(), Rec::default());
    let mut st = state(&dev);
    let mut mem = Mem::new(RTC_TIME_SIZE);
    let earlier = RtcTime { hour: 1, min: 2, sec: 3, mday: 1, mon: 0, year: 0, ..RtcTime::default() };
    mem.buf.copy_from_slice(&tm_bytes(&earlier));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_ALM_SET, BASE, USER), Ok(0));
    let a = crate::interface::read_alarm(&st, &dev).unwrap();
    assert_eq!((a.time.year, a.time.mon, a.time.mday, a.time.hour, a.enabled), (126, 11, 10, 1, 0), "next day, disabled");
    assert_eq!(HW.with(|h| h.alarm.get()), None, "a disabled alarm is not programmed");
    let bad = RtcTime { hour: 24, ..earlier };
    mem.buf.copy_from_slice(&tm_bytes(&bad));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_ALM_SET, BASE, USER), Err(Errno::Einval));
}

#[test]
fn periodic_rate_ladder() {
    let (dev, env) = (plain_dev(), Rec::default());
    let mut st = state(&dev);
    let mut mem = Mem::new(ULONG_SIZE);
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_IRQP_SET, 65, USER), Err(Errno::Eacces));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_IRQP_SET, 0, USER), Err(Errno::Einval));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_IRQP_SET, 8193, ROOT), Err(Errno::Einval));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_IRQP_SET, 1024, ROOT), Ok(0));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_IRQP_READ, BASE, USER), Ok(0));
    assert_eq!(u64::from_ne_bytes(mem.buf[..8].try_into().unwrap()), 1024);
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_PIE_ON, 0, USER), Err(Errno::Eacces), "rate above max_user_freq");
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_PIE_ON, 0, ROOT), Ok(0));
    assert!(st.pie_enabled);
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_PIE_OFF, 0, USER), Ok(0));
    assert!(!st.pie_enabled);
}

#[test]
fn param_get_reports_features_and_param_set_is_refused() {
    let (dev, env) = (plain_dev(), Rec::default());
    let mut st = state(&dev);
    let mut mem = Mem::new(RTC_PARAM_SIZE);
    mem.buf.copy_from_slice(&RtcParam { param: RTC_PARAM_FEATURES, value: 0, index: 0 }.to_bytes());
    mem.buf[20] = 0x77;
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_PARAM_GET, BASE, USER), Ok(0));
    let p = RtcParam::from_bytes(mem.buf[..RTC_PARAM_SIZE].try_into().unwrap());
    assert_eq!(p.value, 1 << FEATURE_UPDATE_INTERRUPT, "alarm cleared, update kept");
    assert_eq!(mem.buf[20], 0x77, "padding round-trips");
    mem.buf.copy_from_slice(&RtcParam { param: RTC_PARAM_FEATURES, value: 0, index: 1 }.to_bytes());
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_PARAM_GET, BASE, USER), Err(Errno::Einval));
    mem.buf.copy_from_slice(&RtcParam { param: RTC_PARAM_CORRECTION, value: 0, index: 0 }.to_bytes());
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_PARAM_GET, BASE, USER), Err(Errno::Einval));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_PARAM_GET, 0, USER), Err(Errno::Efault));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_PARAM_SET, 0, USER), Err(Errno::Eacces));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_PARAM_SET, BASE, ROOT), Err(Errno::Einval));
}

#[test]
fn commands_without_a_handler_are_enotty() {
    let (dev, env) = (plain_dev(), Rec::default());
    let mut st = state(&dev);
    let mut mem = Mem::new(ULONG_SIZE);
    for cmd in [RTC_EPOCH_READ, RTC_VL_READ, RTC_VL_CLR, RTC_PLL_GET, RTC_WIE_ON, 0x1234] {
        assert_eq!(run(&mut st, &dev, &env, &mut mem, cmd, BASE, ROOT), Err(Errno::Enotty), "{cmd:#x}");
    }
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_EPOCH_SET, 0, USER), Err(Errno::Eacces));
    assert_eq!(run(&mut st, &dev, &env, &mut mem, RTC_EPOCH_SET, 0, ROOT), Err(Errno::Enotty));
}

#[test]
fn open_is_exclusive_and_release_stops_repeating_events() {
    let (dev, env) = (plain_dev(), Rec::default());
    let mut st = state(&dev);
    assert_eq!(open(&mut st), Ok(()));
    assert_eq!(open(&mut st), Err(Errno::Ebusy));
    crate::interface::update_irq_enable(&mut st, &dev, &env, true).unwrap();
    crate::interface::irq_set_state(&mut st, &env, true);
    release(&mut st, &dev, &env);
    assert!(!st.busy && !st.uie_irq_active && !st.pie_enabled);
    assert_eq!(open(&mut st), Ok(()));
}

#[test]
fn read_accepts_an_int_or_at_least_a_long() {
    assert_eq!(read_len(4), Ok(4));
    assert_eq!(read_len(8), Ok(8));
    assert_eq!(read_len(64), Ok(8));
    for n in [0, 1, 5, 7] { assert_eq!(read_len(n), Err(Errno::Einval)); }
}

#[test]
fn every_class_errno_survives_the_vfs_boundary() {
    for e in [Errno::Eacces, Errno::Ebusy, Errno::Efault, Errno::Einval, Errno::Eio, Errno::Enodev,
              Errno::Enotty, Errno::Erange, Errno::Etimedout, Errno::Eagain, Errno::Enoent] {
        assert_eq!(crate::dev::to_vfs(e) as i32, e.as_i32(), "{e:?}");
    }
}

#[test]
fn opening_a_minor_without_a_class_device_is_enxio() {
    assert_eq!(crate::class::open(3), Err(Errno::Enxio));
    assert_eq!(crate::class::open(99), Err(Errno::Enxio));
}
