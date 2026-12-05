use super::*;
use super::ring::{Ring, MSG_BYTES};

pub(crate) const PERIOD_BYTES: usize = 2048;

pub(crate) fn pcm_ctl(ctx: &mut Ctx, code: u32, stream_id: u32) -> Option<u32> {
    let req = ctx.hhdm.wrapping_add(ctx.scratch_pa + REQ_OFF) as *mut u32;
    // SAFETY: HHDM view of the control scratch frame this Ctx owns, written
    // under the CTX lock; the two u32 stores build an 8-byte pcm header at
    // REQ_OFF, far below RESP_OFF, so they cannot touch the response half.
    unsafe {
        core::ptr::write_volatile(req.add(0), code);
        core::ptr::write_volatile(req.add(1), stream_id);
    }
    submit_ctl(ctx, 8, SND_HDR_SIZE)
}

pub(crate) fn pcm_set_params(
    ctx: &mut Ctx, stream_id: u32, buffer_bytes: u32, period_bytes: u32, channels: u8,
    format: u8, rate: u8,
) -> Option<u32> {
    let base = ctx.hhdm.wrapping_add(ctx.scratch_pa + REQ_OFF);
    let w = base as *mut u32;
    let b = base as *mut u8;
    // SAFETY: same control scratch frame under the CTX lock; the stores lay out
    // the 24-byte set_params request at REQ_OFF (five aligned u32 at 0..20,
    // then four bytes at 20..24), which stays well below RESP_OFF.
    unsafe {
        core::ptr::write_volatile(w.add(0), VIRTIO_SND_R_PCM_SET_PARAMS);
        core::ptr::write_volatile(w.add(1), stream_id);
        core::ptr::write_volatile(w.add(2), buffer_bytes);
        core::ptr::write_volatile(w.add(3), period_bytes);
        core::ptr::write_volatile(w.add(4), 0u32);
        core::ptr::write_volatile(b.add(20), channels);
        core::ptr::write_volatile(b.add(21), format);
        core::ptr::write_volatile(b.add(22), rate);
        core::ptr::write_volatile(b.add(23), 0u8);
    }
    submit_ctl(ctx, 24, SND_HDR_SIZE)
}

fn tx_period(ctx: &mut Ctx, stream_id: u32, pcm: &[u8]) -> bool {
    let Some(mut txq) = ctx.txq.take() else { return false };
    let result = tx_period_on_queue(ctx, &mut txq, stream_id, pcm);
    ctx.txq = Some(txq);
    result
}

fn tx_period_on_queue(
    ctx: &mut Ctx, txq: &mut virtio::VirtioSplitQueue, stream_id: u32, pcm: &[u8],
) -> bool {
    if ctx.tx_buf_pa == 0 || ctx.tx_scratch_pa == 0 { return false; }
    let h = ctx.hhdm;
    let n = pcm.len().min(SND_FRAME_BYTES);
    let xfer = h.wrapping_add(ctx.tx_scratch_pa) as *mut u32;
    let buf = h.wrapping_add(ctx.tx_buf_pa) as *mut u8;
    // SAFETY: HHDM views of the TX scratch and TX audio frames this Ctx owns
    // (both nonzero, checked above) under the CTX lock; the header is one
    // aligned u32 at offset 0, and `n <= SND_FRAME_BYTES` bounds the payload
    // copy to the audio frame, with `pcm[i]` bounds-checked by the slice.
    unsafe {
        core::ptr::write_volatile(xfer, stream_id);
        for i in 0..n { core::ptr::write_volatile(buf.add(i), pcm[i]); }
    }
    // Linux submits the xfer header, audio payload, and status as one SG
    // request.  The shared queue owns the descriptor chain and ring state.
    let head = txq.submit(&[
        virtio::SplitQueueSeg { dma: ctx.tx_scratch_pa, len: SND_XFER_HDR_BYTES as u32, device_writes: false },
        virtio::SplitQueueSeg { dma: ctx.tx_buf_pa, len: n as u32, device_writes: false },
        virtio::SplitQueueSeg { dma: ctx.tx_scratch_pa + SND_XFER_STATUS_OFF, len: SND_XFER_STATUS_BYTES as u32, device_writes: true },
    ]).ok();
    head.and_then(|head| super::wait_for_period_completion(txq, head, ctx.cfg_va)).is_some()
}

/// Message slots one transfer scratch frame holds.
const MAX_MSGS: u32 = (SND_FRAME_BYTES as u64 / MSG_BYTES) as u32;

/// Retire every message the device returned: each advances the hardware
/// position by one period of a configured ring (a ring released since the
/// message was queued counts nothing). Returns the periods completed.
/// # C: O(completions)
fn reap(txq: &mut virtio::VirtioSplitQueue, ring: &mut Option<Ring>) -> u32 {
    let mut periods = 0;
    while let Ok(Some(_)) = txq.pop_used() {
        if ring.as_mut().is_some_and(Ring::completed) { periods += 1; }
    }
    periods
}

/// TX-queue completion work, the only reaper of the TX queue: retire every
/// card's finished playback messages and report each card that completed a
/// period to the sound core, which re-reads the position, wakes sleeping
/// writers and pollers, and ends an underrun or a finished drain.
/// # C: O(cards + completions) plus the sound core's update
/// # Ctx: process (workqueue); takes and drops the CTX lock
pub(crate) fn tx_complete() {
    let elapsed: alloc::vec::Vec<sound::SoundOwnerKey> = {
        let mut g = CTX.lock_bh::<crate::state::SndBh>();
        g.iter_mut().filter_map(|ctx| {
            let mut txq = ctx.txq.take()?;
            let periods = reap(&mut txq, &mut ctx.tx_ring);
            ctx.txq = Some(txq);
            if periods == 0 || ctx.pcm_state != PcmState::Running { return None; }
            crate::sound_owner(ctx.device_key)
        }).collect()
    };
    for owner in elapsed { sound::period_elapsed(owner, 0, false); }
}

/// Queue every whole period the application has made available, one
/// message per period over the ring slot that holds it, then notify the
/// device once. # C: O(periods)
fn send_ready(ctx: &mut Ctx, txq: &mut virtio::VirtioSplitQueue) {
    let (Some(stream), hhdm, scratch, buf) = (ctx.out_stream, ctx.hhdm, ctx.tx_scratch_pa, ctx.tx_buf_pa) else { return };
    let Some(ring) = ctx.tx_ring.as_mut() else { return };
    if scratch == 0 || buf == 0 { return; }
    let mut sent = false;
    while let Some(slot) = ring.next_message() {
        let msg = scratch + u64::from(slot) * MSG_BYTES;
        // SAFETY: HHDM view of this Ctx's transfer scratch frame under the CTX
        // lock; `slot < periods <= MAX_MSGS` keeps the 4-byte header store in
        // the slot's MSG_BYTES area inside the frame.
        unsafe { core::ptr::write_volatile(hhdm.wrapping_add(msg) as *mut u32, stream); }
        let data = buf + u64::from(slot) * u64::from(ring.period);
        if txq.submit_no_kick(&[
            virtio::SplitQueueSeg { dma: msg, len: SND_XFER_HDR_BYTES as u32, device_writes: false },
            virtio::SplitQueueSeg { dma: data, len: ring.period, device_writes: false },
            virtio::SplitQueueSeg { dma: msg + SND_XFER_STATUS_OFF, len: SND_XFER_STATUS_BYTES as u32, device_writes: true },
        ]).is_err() { break; }
        ring.sent();
        sent = true;
    }
    if sent { txq.kick(); }
}

/// Run `f` on the playback context and its queue under the CTX lock.
/// # C: O(1) plus `f`
fn with_tx<R>(owner: sound::SoundOwnerKey, f: impl FnOnce(&mut Ctx, &mut virtio::VirtioSplitQueue) -> R) -> Option<R> {
    let mut g = CTX.lock_bh::<crate::state::SndBh>();
    let ctx = active_ctx_mut_for(&mut g, owner)?;
    let mut txq = ctx.txq.take()?;
    let r = f(ctx, &mut txq);
    ctx.txq = Some(txq);
    Some(r)
}

fn frames_of(ctx: &Ctx, bytes: u64) -> u64 {
    bytes / super::accessors::frame_bytes(ctx.cfg_format, ctx.cfg_channels) as u64
}

/// The device's playback position inside the ring in frames: the message
/// completions the TX interrupt reaped. # C: O(1)
pub(crate) fn pointer(owner: sound::SoundOwnerKey) -> Option<u64> {
    let g = CTX.lock_bh::<crate::state::SndBh>();
    let ctx = active_ctx_for(&g, owner)?;
    let ring = ctx.tx_ring?;
    Some(frames_of(ctx, ring.hw_offset()))
}

/// The sound core moved the application pointer (after a copy, or an mmap
/// SYNC_PTR): queue the newly whole periods once running. Returns the position inside
/// the ring in frames. # C: O(periods)
pub(crate) fn mmap_commit(
    owner: sound::SoundOwnerKey, appl: u64, _hw: u64, frame_bytes: u32, _buffer_frames: u32,
) -> Option<u64> {
    with_tx(owner, |ctx, txq| {
        let mut ring = ctx.tx_ring?;
        if ctx.pcm_state == PcmState::Prepared || ctx.pcm_state == PcmState::Running {
            ring.set_appl(appl * u64::from(frame_bytes));
        }
        ctx.tx_ring = Some(ring);
        if ctx.pcm_state == PcmState::Running { send_ready(ctx, txq); }
        Some(frames_of(ctx, ring.hw_offset()))
    })?
}

pub fn beep(hz: u32, ms: u32) -> bool { beep_diag(hz, ms) == 0 }

pub fn beep_diag(hz: u32, ms: u32) -> u8 {
    let mut g = CTX.lock_bh::<crate::state::SndBh>();
    let ctx = match active_ctx_mut(&mut g) { Some(c) => c, None => return 1 };
    let stream = match ctx.out_stream { Some(s) => s, None => return 2 };
    if ctx.txq.is_none() { return 3; }

    if pcm_set_params(
        ctx,
        stream,
        (PERIOD_BYTES * 2) as u32,
        PERIOD_BYTES as u32,
        1,
        VIRTIO_SND_PCM_FMT_S16,
        VIRTIO_SND_PCM_RATE_44100,
    ) != Some(VIRTIO_SND_S_OK)
    {
        return 4;
    }
    if pcm_ctl(ctx, VIRTIO_SND_R_PCM_PREPARE, stream) != Some(VIRTIO_SND_S_OK) { return 5; }
    if pcm_ctl(ctx, VIRTIO_SND_R_PCM_START, stream) != Some(VIRTIO_SND_S_OK) { return 6; }

    let total = (PLAYBACK_RATE_HZ as u64 * ms as u64 / 1000) as usize;
    let half = if hz == 0 { 1 } else { (PLAYBACK_RATE_HZ / (2 * hz)).max(1) as usize };
    let mut buf = [0u8; PERIOD_BYTES];
    let mut s = 0usize;
    let mut ok = true;
    while s < total && ok {
        for k in 0..(PERIOD_BYTES / 2) {
            let amp: i16 = if ((s + k) / half) % 2 == 0 { 8000 } else { -8000 };
            let le = (amp as u16).to_le_bytes();
            buf[k * 2] = le[0];
            buf[k * 2 + 1] = le[1];
        }
        ok = tx_period(ctx, stream, &buf);
        s += PERIOD_BYTES / 2;
    }
    let _ = pcm_ctl(ctx, VIRTIO_SND_R_PCM_STOP, stream);
    let _ = pcm_ctl(ctx, VIRTIO_SND_R_PCM_RELEASE, stream);
    if ok { 0 } else { 7 }
}

pub fn pcm_hw_params(
    owner: sound::SoundOwnerKey, alsa_format: u32, rate_hz: u32, channels: u8, period_bytes: u32, buffer_bytes: u32,
) -> bool {
    let Some(format) = crate::fmt::alsa_to_virtio(alsa_format) else { return false; };
    let rate = crate::fmt::hz_to_virtio_rate(rate_hz);
    let mut g = CTX.lock_bh::<crate::state::SndBh>();
    let ctx = match active_ctx_mut_for(&mut g, owner) { Some(c) => c, None => return false };
    let stream = match ctx.out_stream { Some(s) => s, None => return false };
    let ch = channels.clamp(1, 2);
    let Some(ring) = Ring::new(period_bytes, buffer_bytes, PCM_RING_BYTES as u32, MAX_MSGS) else { return false; };
    if ctx.pcm_state == PcmState::Prepared || ctx.pcm_state == PcmState::Running {
        if pcm_ctl(ctx, VIRTIO_SND_R_PCM_STOP, stream) != Some(VIRTIO_SND_S_OK) { return false; }
        if pcm_ctl(ctx, VIRTIO_SND_R_PCM_RELEASE, stream) != Some(VIRTIO_SND_S_OK) { return false; }
        ctx.pcm_state = PcmState::Idle;
    }
    if pcm_set_params(ctx, stream, buffer_bytes, period_bytes, ch, format, rate)
        != Some(VIRTIO_SND_S_OK) { return false; }
    ctx.cfg_rate = rate;
    ctx.cfg_format = format;
    ctx.cfg_channels = ch;
    ctx.cfg_period_bytes = period_bytes;
    ctx.tx_ring = Some(ring);
    ctx.pcm_state = PcmState::Configured;
    true
}

pub fn pcm_prepare(owner: sound::SoundOwnerKey) -> bool {
    let mut g = CTX.lock_bh::<crate::state::SndBh>();
    let ctx = match active_ctx_mut_for(&mut g, owner) { Some(c) => c, None => return false };
    if ctx.pcm_state == PcmState::Idle { return false; }
    let stream = match ctx.out_stream { Some(s) => s, None => return false };
    if pcm_ctl(ctx, VIRTIO_SND_R_PCM_PREPARE, stream) != Some(VIRTIO_SND_S_OK) { return false; }
    if let Some(ring) = ctx.tx_ring.as_mut() { ring.reset(); }
    ctx.pcm_state = PcmState::Prepared;
    true
}

pub fn pcm_trigger(owner: sound::SoundOwnerKey, start: bool) -> bool {
    let mut g = CTX.lock_bh::<crate::state::SndBh>();
    let ctx = match active_ctx_mut_for(&mut g, owner) { Some(c) => c, None => return false };
    let stream = match ctx.out_stream { Some(s) => s, None => return false };
    let code = if start { VIRTIO_SND_R_PCM_START } else { VIRTIO_SND_R_PCM_STOP };
    if pcm_ctl(ctx, code, stream) != Some(VIRTIO_SND_S_OK) { return false; }
    ctx.pcm_state = if start { PcmState::Running } else { PcmState::Prepared };
    if start {
        if let Some(mut txq) = ctx.txq.take() { send_ready(ctx, &mut txq); ctx.txq = Some(txq); }
    }
    true
}

pub fn pcm_hw_free(owner: sound::SoundOwnerKey) -> bool {
    let mut g = CTX.lock_bh::<crate::state::SndBh>();
    let ctx = match active_ctx_mut_for(&mut g, owner) { Some(c) => c, None => return false };
    if ctx.pcm_state == PcmState::Idle { return true; }
    let stream = match ctx.out_stream { Some(s) => s, None => return false };
    if pcm_ctl(ctx, VIRTIO_SND_R_PCM_RELEASE, stream) != Some(VIRTIO_SND_S_OK) {
        return false;
    }
    ctx.tx_ring = None;
    ctx.pcm_state = PcmState::Idle;
    true
}

/// Copy application bytes into the ring at byte offset `off`; the sound
/// core chose the span from its pointers and acknowledges it afterwards
/// (`mmap_commit`), which is what queues the messages. # C: O(bytes)
pub fn pcm_copy(owner: sound::SoundOwnerKey, off: u64, bytes: &[u8]) -> bool {
    with_tx(owner, |ctx, _| {
        let ring = ctx.tx_ring?;
        if off.checked_add(bytes.len() as u64)? > ring.bytes() { return None; }
        let dst = ctx.hhdm.wrapping_add(ctx.tx_buf_pa + off) as *mut u8;
        // SAFETY: HHDM view of this Ctx's playback ring under the CTX lock;
        // `off + bytes.len()` was checked against the ring, which `Ring::new`
        // kept inside the PCM ring's DMA object.
        for (i, byte) in bytes.iter().enumerate() { unsafe { core::ptr::write_volatile(dst.add(i), *byte); } }
        Some(())
    }).flatten().is_some()
}

/// DRAIN began: pad a trailing partial period with silence and send it, so
/// the last frames reach the device as a whole message. Never waits; the
/// TX completions drive the core's drain to its end. # C: O(period)
pub fn pcm_drain(owner: sound::SoundOwnerKey) -> bool {
    with_tx(owner, |ctx, txq| {
        let Some(mut ring) = ctx.tx_ring else { return };
        let partial = ring.appl % u64::from(ring.period);
        if partial == 0 || ctx.pcm_state != PcmState::Running { return; }
        let pad = u64::from(ring.period) - partial;
        let off = ring.appl % ring.bytes();
        let dst = ctx.hhdm.wrapping_add(ctx.tx_buf_pa + off) as *mut u8;
        // SAFETY: as in `pcm_copy`: periods divide the ring, so the padding
        // ends at the current period's end, inside the ring area.
        for i in 0..pad as usize { unsafe { core::ptr::write_volatile(dst.add(i), 0); } }
        ring.set_appl(ring.appl + pad);
        ctx.tx_ring = Some(ring);
        send_ready(ctx, txq);
    }).is_some()
}
