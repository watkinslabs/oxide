//! Update-event emulation for a device with no alarm-driven update events:
//! poll the seconds field until it changes, post the elapsed seconds, then
//! sleep 0.9 s before polling again.

use crate::state::{ClassState, Env};
use crate::uapi::RTC_UF;
use syscall::Errno;
use timekeeper::rtc::{read_device_time, RtcDevice};

/// Re-poll delay after a seconds change: `HZ - HZ / 10`.
pub const UIE_REPOLL_NS: u64 = 900_000_000;
const SECS_PER_MIN: i32 = 60;

/// `set_uie`: start polling (once) and discard pending events.
/// # C: O(device read)
pub fn set<E: Env>(st: &mut ClassState, dev: &RtcDevice, env: &E) -> Result<(), Errno> {
    let tm = read_device_time(dev)?;
    if !st.uie_irq_active {
        st.uie_irq_active = true;
        st.stop_uie_polling = false;
        st.oldsecs = tm.sec;
        st.uie_task_active = true;
        env.schedule_uie_task(st.id, st.uie_gen);
    }
    st.irq_data = 0;
    Ok(())
}

/// `clear_uie`: stop polling; a queued poll or timer from this generation
/// finds the generation moved on and exits. # C: O(1)
pub fn clear<E: Env>(st: &mut ClassState, env: &E) {
    if !st.uie_irq_active { return; }
    st.stop_uie_polling = true;
    if st.uie_timer_active { env.cancel_uie_timer(st.id); st.uie_timer_active = false; }
    st.uie_task_active = false;
    st.uie_gen = st.uie_gen.wrapping_add(1);
    st.uie_irq_active = false;
}

/// `rtc_uie_task`: one poll. # C: O(device read)
pub fn task<E: Env>(st: &mut ClassState, dev: &RtcDevice, env: &E, gen: u32) {
    if gen != st.uie_gen { return; }
    let r = read_device_time(dev);
    match r {
        Ok(tm) if !st.stop_uie_polling => {
            if st.oldsecs != tm.sec {
                let num = (tm.sec + SECS_PER_MIN - st.oldsecs) % SECS_PER_MIN;
                st.oldsecs = tm.sec;
                st.uie_timer_active = true;
                st.uie_task_active = false;
                env.arm_uie_timer(st.id, gen, UIE_REPOLL_NS);
                if num != 0 { st.post(num as u64, RTC_UF); env.wake(st.id); }
            } else {
                env.schedule_uie_task(st.id, gen);
            }
        }
        _ => st.uie_task_active = false,
    }
}

/// `rtc_uie_timer`: the 0.9 s sleep ended; poll again. # C: O(1)
pub fn timer<E: Env>(st: &mut ClassState, env: &E, gen: u32) {
    if gen != st.uie_gen { return; }
    st.uie_timer_active = false;
    st.uie_task_active = true;
    env.schedule_uie_task(st.id, gen);
}
