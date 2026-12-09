// Alarm and alarm-driven update events sharing one hardware alarm.

use super::*;
use crate::interface::{alarm_irq_enable, do_work, set_alarm, set_time, update_irq_enable};
use crate::state::Which;
use crate::uapi::*;

fn wk(t: i64, enabled: u8) -> RtcWkalrm { RtcWkalrm { enabled, pending: 0, time: time64_to_tm(t) } }
fn hw_alarm() -> Option<i64> { HW.with(|h| h.alarm.get()).map(|a| tm_to_time64(&a.time)) }

#[test]
fn update_events_ride_the_alarm_one_second_apart() {
    let (dev, env) = (alarm_dev(), Rec::default());
    let mut st = state(&dev);
    update_irq_enable(&mut st, &dev, &env, true).unwrap();
    assert!(st.uie_rt.enabled && !st.uie_irq_active, "alarm-capable device does not emulate");
    assert_eq!(hw_alarm(), Some(NOW + 1));
    assert!(HW.with(|h| h.irq_en.get()));
    HW.with(|h| h.now.set(NOW + 1));
    do_work(&mut st, &dev, &env);
    assert_eq!(st.irq_data, u64::from(RTC_IRQF | RTC_UF) | (1 << RTC_COUNT_SHIFT));
    assert_eq!(hw_alarm(), Some(NOW + 2), "periodic timer re-armed");
    update_irq_enable(&mut st, &dev, &env, false).unwrap();
    assert!(!HW.with(|h| h.irq_en.get()), "last timer gone: alarm disabled");
    HW.with(|h| h.now.set(NOW));
}

#[test]
fn earlier_alarm_takes_the_hardware_and_later_one_follows() {
    let (dev, env) = (alarm_dev(), Rec::default());
    let mut st = state(&dev);
    update_irq_enable(&mut st, &dev, &env, true).unwrap();
    set_alarm(&mut st, &dev, &env, &wk(NOW + 30, 1)).unwrap();
    assert_eq!(hw_alarm(), Some(NOW + 1), "update timer is earlier");
    update_irq_enable(&mut st, &dev, &env, false).unwrap();
    assert_eq!(hw_alarm(), Some(NOW + 30), "alarm reprogrammed when the head leaves");
    HW.with(|h| h.now.set(NOW + 30));
    do_work(&mut st, &dev, &env);
    assert_eq!(st.irq_data, u64::from(RTC_IRQF | RTC_AF) | (1 << RTC_COUNT_SHIFT));
    assert!(!st.aie.enabled, "alarm is one-shot");
    HW.with(|h| h.now.set(NOW));
}

#[test]
fn aie_toggles_the_queued_alarm() {
    let (dev, env) = (alarm_dev(), Rec::default());
    let mut st = state(&dev);
    set_alarm(&mut st, &dev, &env, &wk(NOW + 50, 0)).unwrap();
    assert!(!st.aie.enabled);
    alarm_irq_enable(&mut st, &dev, &env, true).unwrap();
    assert!(st.aie.enabled);
    assert_eq!(hw_alarm(), Some(NOW + 50));
    alarm_irq_enable(&mut st, &dev, &env, false).unwrap();
    assert!(!st.aie.enabled && st.next().is_none());
    assert_eq!(st.next(), None);
    let _ = Which::Aie;
}

#[test]
fn set_time_pauses_update_events_across_the_write() {
    let (dev, env) = (alarm_dev(), Rec::default());
    let mut st = state(&dev);
    update_irq_enable(&mut st, &dev, &env, true).unwrap();
    set_time(&mut st, &dev, &env, &time64_to_tm(NOW + 3600)).unwrap();
    assert!(st.uie_rt.enabled);
    assert_eq!(hw_alarm(), Some(NOW + 3601), "update timer restarted from the new time");
    assert!(env.take().contains(&Ev::IrqWork));
    HW.with(|h| h.now.set(NOW));
}

#[test]
fn set_alarm_needs_valid_time_and_alarm_feature() {
    let (dev, env) = (alarm_dev(), Rec::default());
    let mut st = state(&dev);
    let mut bad = wk(NOW + 5, 1);
    bad.time.min = 60;
    assert_eq!(set_alarm(&mut st, &dev, &env, &bad), Err(Errno::Einval));
    let plain = plain_dev();
    assert_eq!(set_alarm(&mut st, &plain, &env, &wk(NOW + 5, 1)), Err(Errno::Einval));
}
