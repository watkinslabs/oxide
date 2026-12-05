// Kernel-side effects for `clock_policy::ClockOps`: real user memory, the real
// timekeeper, the real capability set. All sequencing lives in `clock_policy`.
#![cfg(target_os = "oxide-kernel")]

use sched::posix_clock::ClockSpec;
use syscall::errno::Errno;

use crate::clock_policy::ClockOps;
use crate::time_common::current_ns_for_clock;

const TIMESPEC_SIZE: usize = 16;

pub struct KernelClockOps;

impl ClockOps for KernelClockOps {
    fn read_timespec(&mut self, ptr: u64) -> Result<(i64, i64), Errno> {
        let mut raw = [0u8; TIMESPEC_SIZE];
        // Match Linux get_timespec64(): import the complete ABI object with
        // one fault-recoverable usercopy, without a separate VMA walk.
        uaccess::copy_from_user(&mut raw, ptr).map_err(|_| Errno::Efault)?;
        let sec = i64::from_ne_bytes(raw[..8].try_into().unwrap());
        let nsec = i64::from_ne_bytes(raw[8..].try_into().unwrap());
        Ok((sec, nsec))
    }

    fn write_timespec(&mut self, ptr: u64, sec: u64, nsec: u64) -> Result<(), Errno> {
        let mut out = [0u8; TIMESPEC_SIZE];
        out[..8].copy_from_slice(&sec.to_ne_bytes());
        out[8..].copy_from_slice(&nsec.to_ne_bytes());
        // Match Linux put_timespec64(): one fault-recoverable copy of the
        // complete ABI object, without a separate writable-VMA walk.
        uaccess::copy_to_user(ptr, &out).map_err(|_| Errno::Efault)
    }

    fn sample_ns(&mut self, clk_id: u64, _clock: ClockSpec) -> Result<u64, Errno> {
        current_ns_for_clock(clk_id)
    }

    fn cpu_clock_valid(&mut self, clock: ClockSpec) -> bool {
        match sched::live::current() {
            Some(current) => sched::timers::cpu_clock_valid(current, clock),
            None => false,
        }
    }

    fn may_set_time(&mut self) -> bool {
        sched::live::current().map(|c| c.has_cap(sched::cap::SYS_TIME)).unwrap_or(false)
    }

    fn set_realtime(&mut self, ns: u64) {
        let step_mono_ns = timekeeper::set_realtime(ns);
        // Absolute CLOCK_REALTIME/TAI deadlines are stored against the wall
        // clock, so they must be reprojected the moment it moves.
        sched::timers::clock_was_set(step_mono_ns);
    }
}
