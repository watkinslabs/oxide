#![no_std]
extern crate alloc;

// Module manifest:
// - `cards`: card-number reservation, publication, teardown.
// - `device`: /dev/snd and OSS inode/node routing, shared file ops.
// - `format`: ALSA sample-format/rate math shared by every card driver.
// - `windows`: bounded Windows endpoint geometry shared by compatibility adapters.
// - `identity`: driver-supplied card identity strings in ALSA field widths.
// - `elem`: driver-registered control (mixer/jack) element registry.
// - `control_user`: userspace control elements and element locks.
// - `pcm_info`: the one writer for `struct snd_pcm_info`.
// - `pcm_time`: PCM timestamp selection and ABI publication.
// - `mmap`: PCM status/control pages and shared DMA-frame mapping.
// - `runtime`: substream state/pointers, the single writer of the status and control pages.
// - `pcm_hwptr`: hw_ptr lap accounting from a driver's in-ring position.
// - `pcm_elapsed`: driver period-elapsed entry and PCM poll readiness.
// - `pcm_wait`: substream state decisions (XRUN, drain done, wake ladder, HWSYNC).
// - `pcm_sleep`: per-substream sleep a blocking transfer or drain waits on.
// - `pcm`,`capture`,`control`,`oss`,`ops`,`uapi`: ALSA/OSS functional groups.
// - `pcm_interval`: snd_mask/snd_interval arithmetic the parameter rules apply.
// - `pcm_channel`: CHANNEL_INFO areas and STATUS_EXT, shared by both stream directions.
// - `tests`: sound-crate integration tests for publication and routing.

mod cards;
mod device;
mod ids;
mod pcm_info;
mod pcm_time;
mod mmap;
mod runtime;
mod pcm_hwptr;
mod pcm_elapsed;
mod pcm_wait;
mod pcm_sleep;
pub mod uapi;
pub mod format;
pub mod windows;
pub mod beep;
pub mod identity;
pub mod elem;
mod control_user;
pub mod ops;
mod pcm;
mod pcm_channel;
mod pcm_interval;
mod capture;
pub mod control;
mod oss;

pub use cards::{cancel_card_reservation, card_number, owner, register_card, reserve_card, unregister_card, SoundOwnerKey};
pub use device::{handle_ioctl, mmap_admission};
pub use identity::CardIdentity;
pub use pcm_elapsed::period_elapsed;

#[cfg(test)]
mod tests;
