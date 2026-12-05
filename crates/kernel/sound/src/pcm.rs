// Module manifest:
// - `pcm_state`: owner-keyed playback runtime registry.
// - `pcm_refine`: hw_params constraints, rule refinement and the HW_PARAMS choice.
// - `pcm_xfer`: the playback data path, pointer-update state changes (XRUN,
//   drain done) and the transfer/drain sleeps.
// - `pcm_ioctl`: playback ioctl table built on the shared state.

#[path = "pcm_state.rs"] mod pcm_state;
#[path = "pcm_refine.rs"] mod pcm_refine;
#[path = "pcm_xfer.rs"] mod pcm_xfer;
#[path = "pcm_ioctl.rs"] mod pcm_ioctl;

pub(crate) use pcm_state::{register_card, unregister_card};
#[cfg(test)] pub(crate) use pcm_state::{has_card, registered_count, test_setup};
pub(crate) use pcm_refine::{limits_for, refine_params, Hw};
pub use pcm_ioctl::write_bytes;
#[cfg(test)] pub(crate) use pcm_ioctl::handle;
pub(crate) use pcm_ioctl::{ioctl, mmap_frame, poll_mask, read_user_pversion};
pub(crate) use pcm_xfer::{inject_xrun, status, update_hw_ptr};
pub(crate) use pcm_state::with;
pub(crate) use pcm_xfer::{kernel_drop, kernel_hw_params, kernel_prepare, kernel_write};
