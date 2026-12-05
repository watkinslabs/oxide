// Provenance: ALSA PCM runtime state rules. A transfer may move data only in
// PREPARED, RUNNING or PAUSED (XRUN is EPIPE, SUSPENDED ESTRPIPE, otherwise
// EBADFD). A pointer update ends a running stream in XRUN once avail reaches
// stop_threshold and completes a playback drain once the whole buffer is
// free. A sleeping transfer wakes for min(remaining, avail_min) frames, fails
// EPIPE on XRUN or a draining playback, EBADFD when unconfigured, keeps
// waiting while paused, and reports EIO when no wakeup arrives within
// max(100 ms, 1.1 x buffer duration). HWSYNC re-reads a running/draining
// pointer, is a no-op when prepared/paused, EPIPE in XRUN, EBADFD for a
// draining capture or an unconfigured stream. XRUN stops only a running
// stream. PREPARE refuses a running stream and a draining playback (EBUSY).

use super::*;

#[test]
fn only_prepared_running_and_paused_transfer() {
    for s in [STATE_PREPARED, STATE_RUNNING, STATE_PAUSED] { assert_eq!(accessible(s), Ok(())); }
    assert_eq!(accessible(STATE_XRUN), Err(Errno::Epipe));
    assert_eq!(accessible(STATE_SUSPENDED), Err(Errno::Estrpipe));
    for s in [STATE_OPEN, STATE_SETUP, STATE_DRAINING] { assert_eq!(accessible(s), Err(Errno::Ebadfd)); }
}

#[test]
fn an_underrun_past_stop_threshold_is_xrun_and_a_drained_ring_is_setup() {
    assert_eq!(update_state(STATE_RUNNING, 1023, 1024, 1024), None);
    assert_eq!(update_state(STATE_RUNNING, 1024, 1024, 1024), Some(STATE_XRUN));
    assert_eq!(update_state(STATE_RUNNING, 5000, 1024, crate::runtime::BOUNDARY), None, "stop_threshold = boundary never overruns");
    assert_eq!(update_state(STATE_DRAINING, 1023, 1024, 1), None, "a drain ends on a full ring, not stop_threshold");
    assert_eq!(update_state(STATE_DRAINING, 1024, 1024, 1), Some(STATE_SETUP));
    assert_eq!(update_state(STATE_PREPARED, 4096, 1024, 1), None);
}

#[test]
fn a_waiter_needs_avail_min_but_never_more_than_it_still_writes() {
    assert_eq!(twake(4096, 512), 512);
    assert_eq!(twake(100, 512), 100);
    assert_eq!(twake(4096, 0), 1);
}

#[test]
fn the_wait_bound_is_a_buffer_plus_a_tenth_and_at_least_100ms() {
    assert_eq!(wait_ns(48000, 48000), 1_100_000_000);
    assert_eq!(wait_ns(1024, 48000), 100_000_000);
    assert_eq!(wait_ns(1024, 0), 100_000_000);
}

#[test]
fn each_wakeup_follows_the_linux_ladder() {
    assert_eq!(after_wake(STATE_RUNNING, 512, 512, false, false), Wake::Ready(512));
    assert_eq!(after_wake(STATE_RUNNING, 100, 512, false, false), Wake::Sleep);
    assert_eq!(after_wake(STATE_RUNNING, 100, 512, false, true), Wake::Fail(Errno::Eio));
    assert_eq!(after_wake(STATE_XRUN, 4096, 512, false, false), Wake::Fail(Errno::Epipe), "XRUN beats a full ring");
    assert_eq!(after_wake(STATE_DRAINING, 4096, 512, false, false), Wake::Fail(Errno::Epipe));
    assert_eq!(after_wake(STATE_DRAINING, 7, 512, true, false), Wake::Ready(0));
    assert_eq!(after_wake(STATE_SETUP, 4096, 512, false, false), Wake::Fail(Errno::Ebadfd));
    assert_eq!(after_wake(STATE_PAUSED, 0, 512, false, true), Wake::Sleep, "a pause never times out");
    assert_eq!(after_wake(STATE_SUSPENDED, 0, 512, false, false), Wake::Fail(Errno::Estrpipe));
}

#[test]
fn hwsync_reports_the_state_error() {
    assert_eq!(hwsync(STATE_RUNNING, false), Ok(true));
    assert_eq!(hwsync(STATE_DRAINING, false), Ok(true));
    assert_eq!(hwsync(STATE_DRAINING, true), Err(Errno::Ebadfd));
    assert_eq!(hwsync(STATE_PREPARED, false), Ok(false));
    assert_eq!(hwsync(STATE_PAUSED, false), Ok(false));
    assert_eq!(hwsync(STATE_XRUN, false), Err(Errno::Epipe));
    assert_eq!(hwsync(STATE_SETUP, false), Err(Errno::Ebadfd));
}

#[test]
fn drain_entry_by_state() {
    assert_eq!(drain_init(STATE_PREPARED, 10), DrainInit::StartDraining);
    assert_eq!(drain_init(STATE_PREPARED, 0), DrainInit::Setup);
    assert_eq!(drain_init(STATE_XRUN, 10), DrainInit::Setup);
    assert_eq!(drain_init(STATE_RUNNING, 10), DrainInit::Draining);
    assert_eq!(drain_init(STATE_SETUP, 0), DrainInit::Keep);
    assert_eq!(drain_init(STATE_OPEN, 0), DrainInit::Fail(Errno::Ebadfd));
}

#[test]
fn xrun_and_prepare_admission() {
    assert_eq!(xrun(STATE_RUNNING), Ok(true));
    assert_eq!(xrun(STATE_XRUN), Ok(false));
    assert_eq!(xrun(STATE_PREPARED), Err(Errno::Ebadfd));
    assert_eq!(prepare(STATE_XRUN, false), Ok(()));
    assert_eq!(prepare(STATE_SETUP, false), Ok(()));
    assert_eq!(prepare(STATE_RUNNING, false), Err(Errno::Ebusy));
    assert_eq!(prepare(STATE_DRAINING, false), Err(Errno::Ebusy));
    assert_eq!(prepare(STATE_DRAINING, true), Ok(()));
    assert_eq!(prepare(STATE_OPEN, false), Err(Errno::Ebadfd));
}
