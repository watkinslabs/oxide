// Provenance: ALSA PCM poll readiness. Prepared, running and paused streams
// are ready once avail reaches avail_min; a draining capture stays readable
// and errors when empty; a draining playback waits; every other state
// reports ready plus an error so the caller notices it cannot transfer.

use super::*;
use crate::uapi::{STATE_OPEN, STATE_SETUP, STATE_XRUN};

const OK: u32 = vfs::POLL_OUT;

#[test]
fn transfer_states_are_ready_at_avail_min() {
    for state in [STATE_PREPARED, STATE_RUNNING, STATE_PAUSED] {
        assert_eq!(ready_mask(state, 511, 512, false, OK), 0);
        assert_eq!(ready_mask(state, 512, 512, false, OK), OK);
    }
}

#[test]
fn draining_differs_by_direction() {
    assert_eq!(ready_mask(STATE_DRAINING, 4096, 1, false, OK), 0);
    assert_eq!(ready_mask(STATE_DRAINING, 3, 512, true, OK), OK);
    assert_eq!(ready_mask(STATE_DRAINING, 0, 512, true, OK), OK | vfs::POLL_ERR);
}

#[test]
fn states_that_cannot_transfer_report_an_error() {
    for state in [STATE_OPEN, STATE_SETUP, STATE_XRUN] {
        assert_eq!(ready_mask(state, 4096, 1, false, OK), OK | vfs::POLL_ERR);
    }
}
