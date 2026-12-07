//! Scanout-side vblank hooks: CRTC enable/disable and commit completion
//! (`47§11`, `47§13`).
//!
//! A CRTC's counter runs while it scans out a framebuffer. Every commit on an
//! active CRTC completes (`flip_done`) at the next vblank and its
//! `DRM_EVENT_FLIP_COMPLETE` carries that vblank's count and timestamp. A
//! nonblocking commit issued while the previous one has not completed is
//! `EBUSY`; a blocking commit waits for the previous one, then for its own.

use syscall::errno::Errno;

use super::{clock, platform, state};

/// The only pipe a card-level scanout drives.
pub const PRIMARY_PIPE: u32 = 0;

/// Frame duration of the mode the card's primary CRTC scans out. # C: O(1)
fn primary_framedur(card_id: u32) -> u64 {
    let blob = crate::crtc::current_mode_blob(card_id);
    let mode = if blob != 0 { crate::atomic::mode_blob(blob) } else { None }
        .or_else(|| crate::card(card_id).and_then(|d| d.crtc_info(PRIMARY_PIPE as usize)).map(|c| c.mode));
    mode.map_or(0, |m| clock::framedur_ns(&m))
}

/// Primary scanout moved from `old_fb` to `new_fb`: a CRTC turning on starts
/// its counter, one turning off freezes it and flushes its armed events.
/// # C: O(pending)
pub fn scanout_changed(card_id: u32, old_fb: u32, new_fb: u32) {
    match (old_fb != 0, new_fb != 0) {
        (false, true) => state::on(card_id, PRIMARY_PIPE, primary_framedur(card_id), platform::now()),
        (true, false) => off(card_id, PRIMARY_PIPE),
        _ => {}
    }
}

fn off(card_id: u32, pipe: u32) {
    for (card, token, ev) in state::off(card_id, pipe, platform::now(), platform::user_ns) {
        crate::crtc::send_event(card, token, ev);
    }
    platform::wake_waiters();
}

/// Reserve event space for a commit's flip event: `ENOMEM` once the file's
/// queued and armed events fill it (Linux `drm_event_reserve_init`). # C: O(pending)
pub fn reserve_event(card_id: u32, token: u64) -> Result<(), Errno> {
    if state::space_for_one(card_id, token, crate::crtc::queued_len(card_id, token)) { Ok(()) } else { Err(Errno::Enomem) }
}

/// Admit a commit on the pipe before it touches the scanout: `EBUSY` for a
/// nonblocking commit while the previous one is pending, otherwise wait for
/// it (Linux `stall_checks` + `wait_for_dependencies`). # C: O(1) + wait
pub fn begin_commit(card_id: u32, pipe: u32, nonblock: bool) -> Result<(), Errno> {
    if !state::flip_busy(card_id, pipe, platform::now()) { return Ok(()); }
    if nonblock { return Err(Errno::Ebusy); }
    platform::wait_flip_done(card_id, pipe);
    Ok(())
}

/// Complete a commit that changed the pipe's scanout: arm its flip event for
/// the next vblank (or send it now while the counter is off) and, for a
/// blocking commit, wait for that vblank (Linux `atomic_flush` +
/// `wait_for_vblanks`). # C: O(1) + wait
pub fn finish_commit(card_id: u32, pipe: u32, token: u64, event: Option<state::Kind>, nonblock: bool) {
    let (target, ready) = state::commit(card_id, pipe, token, event, platform::now(), platform::user_ns);
    if let Some((card, tok, ev)) = ready { crate::crtc::send_event(card, tok, ev); }
    if target != 0 {
        if event.is_some() { platform::kick(); }
        if !nonblock { platform::wait_flip_done(card_id, pipe); }
    }
}

/// Send every armed event whose vblank has arrived by `now`; returns when the
/// next one comes due. The delivery worker's whole job. # C: O(pending)
pub fn deliver_due(now: u64) -> Option<u64> {
    let (ready, next) = state::take_due(now, platform::user_ns);
    for (card, token, ev) in ready { crate::crtc::send_event(card, token, ev); }
    next
}
