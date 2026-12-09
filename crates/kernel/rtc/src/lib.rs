// RTC class: the interface every registered real-time clock presents to
// userspace — `/dev/rtcN`, `/sys/class/rtc/rtcN`, `/proc/driver/rtc` — over
// the device owner `timekeeper::rtc`, which holds identity, driver
// operations and the hctosys device.
//
// Module manifest:
// - `uapi`: ioctl numbers, record layouts, event flags, class limits.
// - `state`: per-device class state, the timer queue, platform services.
// - `interface`: time/alarm/update/periodic operations and timer queue.
// - `alarm_read`: the hardware alarm read at registration, with rollover.
// - `uie`: polled update-event emulation.
// - `dev`: character-device open/read/release and the ioctl ladder.
// - `attrs`: sysfs attribute contract.
// - `proc`: `/proc/driver/rtc` body.
// - `class`: the class device table and deferred-work entry points.
// - `platform`: kernel (`kernel.rs`) or hosted (`hosted.rs`) services.
// - `tests`: hosted coverage of every decision above.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod alarm_read;
pub mod attrs;
pub mod class;
pub mod dev;
pub mod interface;
pub mod proc;
pub mod state;
pub mod uapi;
pub mod uie;

#[cfg(target_os = "oxide-kernel")]
#[path = "kernel.rs"]
pub mod platform;
#[cfg(not(target_os = "oxide-kernel"))]
#[path = "hosted.rs"]
pub mod platform;

pub use class::{init, set_proc_publisher};
pub use uapi::CLASS_NAME;

#[cfg(test)]
#[path = "tests/mod.rs"]
mod tests;
