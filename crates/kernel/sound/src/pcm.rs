// Module manifest:
// - `pcm_state`: owner-keyed playback runtime registry.
// - `pcm_refine`: hw_params constraints, rule refinement and the HW_PARAMS choice.
// - `pcm_ioctl`: playback ioctl/data-path handling built on the shared state.

#[path = "pcm_state.rs"] mod pcm_state;
#[path = "pcm_refine.rs"] mod pcm_refine;
#[path = "pcm_ioctl.rs"] mod pcm_ioctl;

pub(crate) use pcm_state::{register_card, unregister_card};
#[cfg(test)] pub(crate) use pcm_state::{has_card, registered_count};
pub(crate) use pcm_refine::{limits_for, refine_params, Hw};
pub use pcm_ioctl::{handle, write_bytes};
pub(crate) use pcm_ioctl::{mmap_frame, poll_mask, read_user_pversion, update_hw_ptr};
