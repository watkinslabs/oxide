//! Vblank counter, vblank/flip/sequence events and the vblank ioctls (`47§11`).
//!
//! Module manifest:
//!   `clock`    — per-CRTC count/timestamp arithmetic from the mode's frame duration.
//!   `state`    — the one owner of counters, flip-done targets and armed events.
//!   `scanout`  — CRTC on/off and commit begin/finish hooks; due-event delivery.
//!   `ioctl`    — WAIT_VBLANK, CRTC_GET_SEQUENCE, CRTC_QUEUE_SEQUENCE.
//!   `limits`   — wait timeouts.
//!   `platform` — clock, delivery worker and blocking waits (`kernel` / `hosted`).

pub mod clock;
pub mod state;
pub mod scanout;
pub mod ioctl;
mod limits;

#[cfg(target_os = "oxide-kernel")]
#[path = "vblank/kernel.rs"]
mod platform;
#[cfg(not(target_os = "oxide-kernel"))]
#[path = "vblank/hosted.rs"]
mod platform;

#[cfg(test)]
#[path = "vblank/tests.rs"]
mod tests;

pub use ioctl::{ioctl, is_vblank_ioctl};
pub use scanout::{begin_commit, deliver_due, finish_commit, reserve_event, scanout_changed, PRIMARY_PIPE};
