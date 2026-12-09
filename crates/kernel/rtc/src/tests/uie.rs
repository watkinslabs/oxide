// Polled update emulation (no alarm-driven updates) and periodic overruns.

use super::*;
use crate::interface::{irq_set_freq, irq_set_state, pie_fire, update_irq_enable};
use crate::uapi::*;
use crate::uie::{task, timer, UIE_REPOLL_NS};

#[test]
fn uie_emulation_polls_until_the_second_changes_then_sleeps() {
    let (dev, env) = (plain_dev(), Rec::default());
    let mut st = state(&dev);
    st.irq_data = 99;
    update_irq_enable(&mut st, &dev, &env, true).unwrap();
    assert!(st.uie_irq_active);
    assert_eq!(st.irq_data, 0, "enable discards pending events");
    assert_eq!(env.take(), [Ev::UieTask(0)]);
    task(&mut st, &dev, &env, 0);
    assert_eq!(env.take(), [Ev::UieTask(0)], "same second: poll again");
    HW.with(|h| h.now.set(NOW + 1));
    task(&mut st, &dev, &env, 0);
    assert_eq!(env.take(), [Ev::UieTimer(0, UIE_REPOLL_NS), Ev::Wake]);
    assert_eq!(st.irq_data, u64::from(RTC_IRQF | RTC_UF) | (1 << RTC_COUNT_SHIFT));
    timer(&mut st, &env, 0);
    assert_eq!(env.take(), [Ev::UieTask(0)]);
    HW.with(|h| h.now.set(NOW + 4));
    task(&mut st, &dev, &env, 0);
    assert_eq!(st.irq_data >> RTC_COUNT_SHIFT, 4, "three missed seconds count");
    HW.with(|h| h.now.set(NOW));
}

#[test]
fn uie_disable_retires_queued_work_from_the_old_generation() {
    let (dev, env) = (plain_dev(), Rec::default());
    let mut st = state(&dev);
    update_irq_enable(&mut st, &dev, &env, true).unwrap();
    HW.with(|h| h.now.set(NOW + 1));
    task(&mut st, &dev, &env, 0);
    env.take();
    update_irq_enable(&mut st, &dev, &env, false).unwrap();
    assert_eq!(env.take(), [Ev::UieCancel]);
    assert!(!st.uie_irq_active);
    update_irq_enable(&mut st, &dev, &env, true).unwrap();
    assert_eq!(env.take(), [Ev::UieTask(1)]);
    task(&mut st, &dev, &env, 0);
    timer(&mut st, &env, 0);
    assert!(env.take().is_empty(), "stale generation does nothing");
    HW.with(|h| h.now.set(NOW));
}

#[test]
fn uie_enable_reports_a_read_failure() {
    let (dev, env) = (plain_dev(), Rec::default());
    let mut st = state(&dev);
    HW.with(|h| h.fail_read.set(true));
    assert_eq!(update_irq_enable(&mut st, &dev, &env, true), Err(Errno::Eio));
    assert!(!st.uie_irq_active);
    HW.with(|h| h.fail_read.set(false));
}

#[test]
fn periodic_emulation_counts_overruns_and_follows_rate_changes() {
    let (dev, env) = (plain_dev(), Rec::default());
    let mut st = state(&dev);
    irq_set_freq(&mut st, &env, 4).unwrap();
    env.mono.set(1_000);
    irq_set_state(&mut st, &env, true);
    assert_eq!(env.take(), [Ev::PieCancel, Ev::Pie(1, 250_001_000)]);
    assert_eq!(pie_fire(&mut st, &env, 1, 250_001_000), Some(500_001_000));
    assert_eq!(st.irq_data, u64::from(RTC_IRQF | RTC_PF) | (1 << RTC_COUNT_SHIFT));
    st.irq_data = 0;
    assert_eq!(pie_fire(&mut st, &env, 1, 1_250_001_000), Some(1_500_001_000));
    assert_eq!(st.irq_data >> RTC_COUNT_SHIFT, 4, "late expiry reports every missed period");
    irq_set_freq(&mut st, &env, 8).unwrap();
    assert_eq!(pie_fire(&mut st, &env, 1, 2_000_000_000), None, "re-armed: old generation stops");
    irq_set_state(&mut st, &env, false);
    let gen = st.pie_gen;
    assert_eq!(pie_fire(&mut st, &env, gen, 3_000_000_000), None);
}
