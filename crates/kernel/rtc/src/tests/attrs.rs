// sysfs attribute contract and the `/proc/driver/rtc` layout.

use super::*;
use crate::attrs::{list, show, store};
use std::string::String;

fn s(st: &ClassState, dev: &RtcDevice, attr: &str) -> String {
    String::from_utf8(show(st, dev, attr, true, Some((254, 0))).unwrap()).unwrap()
}

#[test]
fn attribute_set_follows_device_capabilities() {
    let names = |d: &RtcDevice| list(d).into_iter().map(|(n, _)| n).collect::<Vec<_>>();
    assert_eq!(names(&plain_dev()), ["name", "date", "time", "since_epoch", "max_user_freq", "hctosys", "dev"]);
    assert_eq!(names(&alarm_dev()), ["name", "date", "time", "since_epoch", "max_user_freq", "hctosys", "wakealarm", "dev"]);
    assert!(names(&plain_dev().with_range(0, u32::MAX as u64)).contains(&"range"));
    assert!(list(&alarm_dev()).contains(&("wakealarm", 0o644)));
    assert!(list(&alarm_dev()).contains(&("max_user_freq", 0o644)));
}

#[test]
fn attributes_render_like_the_reference_class() {
    let dev = alarm_dev();
    let mut st = state(&dev);
    assert_eq!(s(&st, &dev, "name"), "rtc_cmos rtc_cmos\n");
    assert_eq!(s(&st, &dev, "date"), "2026-12-09\n");
    assert_eq!(s(&st, &dev, "time"), "12:34:56\n");
    assert_eq!(s(&st, &dev, "since_epoch"), "1796819696\n");
    assert_eq!(s(&st, &dev, "max_user_freq"), "64\n");
    assert_eq!(s(&st, &dev, "hctosys"), "1\n");
    assert_eq!(s(&st, &dev, "dev"), "254:0\n");
    assert_eq!(s(&st, &dev, "wakealarm"), "", "disabled alarm shows nothing");
    assert_eq!(s(&st, &plain_dev().with_range(0, u32::MAX as u64), "range"), "[0,4294967295]\n");
    st.id = 1;
    assert_eq!(s(&st, &dev, "hctosys"), "0\n", "only rtc0 sets the clock");
}

#[test]
fn max_user_freq_store_bounds() {
    let (dev, env) = (plain_dev(), Rec::default());
    let mut st = state(&dev);
    assert_eq!(store(&mut st, &dev, &env, "max_user_freq", b"0x100\n"), Ok(6));
    assert_eq!(st.max_user_freq, 256);
    assert_eq!(store(&mut st, &dev, &env, "max_user_freq", b"4096"), Err(Errno::Einval));
    assert_eq!(store(&mut st, &dev, &env, "max_user_freq", b"0"), Err(Errno::Einval));
    assert_eq!(store(&mut st, &dev, &env, "max_user_freq", b"x"), Err(Errno::Einval));
}

#[test]
fn wakealarm_write_arms_extends_refuses_and_disarms() {
    let (dev, env) = (alarm_dev(), Rec::default());
    let mut st = state(&dev);
    assert_eq!(store(&mut st, &dev, &env, "wakealarm", b"+60\n"), Ok(4));
    assert_eq!(s(&st, &dev, "wakealarm"), "1796819756\n");
    assert_eq!(store(&mut st, &dev, &env, "wakealarm", b"+30"), Err(Errno::Ebusy), "armed alarm not clobbered");
    assert_eq!(store(&mut st, &dev, &env, "wakealarm", b"+=10"), Ok(4));
    assert_eq!(s(&st, &dev, "wakealarm"), "1796819766\n");
    assert_eq!(store(&mut st, &dev, &env, "wakealarm", b"0"), Ok(1));
    assert_eq!(s(&st, &dev, "wakealarm"), "", "past time disarms");
    assert_eq!(store(&mut st, &dev, &env, "wakealarm", b"+=10"), Err(Errno::Einval), "nothing to extend");
    assert_eq!(store(&mut st, &plain_dev(), &env, "wakealarm", b"+60"), Err(Errno::Eacces), "no alarm: not writable");
}

#[test]
fn proc_body_layout() {
    let dev = alarm_dev();
    let st = state(&dev);
    let body = String::from_utf8(crate::proc::render(&st, &dev)).unwrap();
    assert_eq!(body, "rtc_time\t: 12:34:56\nrtc_date\t: 2026-12-09\nalrm_time\t: 00:00:00\nalrm_date\t: 1970-01-01\n\
alarm_IRQ\t: no\nalrm_pending\t: no\nupdate IRQ enabled\t: no\nperiodic IRQ enabled\t: no\n\
periodic IRQ frequency\t: 1\nmax user IRQ frequency\t: 64\n24hr\t\t: yes\ndriver\t: line\n");
    let plain = String::from_utf8(crate::proc::render(&state(&plain_dev()), &plain_dev())).unwrap();
    assert_eq!(plain, "rtc_time\t: 12:34:56\nrtc_date\t: 2026-12-09\n24hr\t\t: yes\n");
}
