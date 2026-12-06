// Additional legacy-KMS ioctl handlers split out of modeset.rs/crtc.rs to keep
// both under the file-length cap: SETPLANE, DIRTYFB, OBJ_SETPROPERTY,
// SETPROPERTY, GET/SETGAMMA, GETFB. The scanout-driving ones (SETPLANE, DIRTYFB)
// reuse crtc.rs's `fb_scanout_resource` + owner/current-fb state so there is a
// single scanout-commit path. All user copies bounds-check and use volatile
// access through the caller's AS at CPL=0; struct layouts are the repr(C) UAPI
// structs (no inline field offsets).

extern crate alloc;

use alloc::{sync::Arc, vec::Vec};

use sync::{Spinlock, TaskList as CursorLockClass};

use syscall::errno::Errno;

use crate::cursor_plan::{self, CursorSupport};
use crate::node::scanout_ops;
use crate::{DrmDriver, crtc_idx_of};
use crate::{DrmModeSetPlane, DrmModeFbDirtyCmd, DrmModeObjSetProperty,
            DrmModeConnectorSetProperty, DrmModeCrtcLut, DrmModeFbCmd,
            DrmModeCursor, DrmModeCursor2, DRM_FORMAT_ARGB8888};

/// XRGB8888/ARGB8888 are 32 bits-per-pixel with 24-bit color depth (the X/A
/// byte is not counted in DRM "depth"). The only scanout formats we serve.
const FB_BITS_PER_PIXEL: u32 = 32;
const FB_COLOR_DEPTH:    u32 = 24;
/// A gamma LUT entry is one `u16` in `[0, GAMMA_ENTRY_MAX]`.
const GAMMA_ENTRY_BYTES: u64 = 2;
const GAMMA_ENTRY_MAX:   u64 = 0xFFFF;

fn einval() -> i64 { -(Errno::Einval.as_i32() as i64) }
fn efault() -> i64 { -(Errno::Efault.as_i32() as i64) }
fn enoent() -> i64 { -(Errno::Enoent.as_i32() as i64) }
fn enxio()  -> i64 { -(Errno::Enxio.as_i32()  as i64) }

/// `struct drm_clip_rect` ABI width — four `u16` corners.
const CLIP_RECT_BYTES: u64 = core::mem::size_of::<crate::damage::DrmClipRect>() as u64;

#[derive(Copy, Clone)]
struct CursorState {
    card_id: u32,
    /// GEM object the cursor image holds a reference on.
    obj: u32,
    res_id: u32,
}

static CURSORS: Spinlock<Vec<CursorState>, CursorLockClass> = Spinlock::new(Vec::new());

fn take_cursor(card_id: u32) -> Option<CursorState> {
    let mut cursors = CURSORS.lock();
    let idx = cursors.iter().position(|state| state.card_id == card_id)?;
    Some(cursors.remove(idx))
}

fn release_cursor(card_id: u32, state: CursorState) {
    if let Some(ops) = scanout_ops(card_id) {
        let _ = (ops.destroy_resource)(ops.driver_key, state.res_id);
    }
    crate::dumb::unref_cursor_handle(card_id, state.obj);
}

/// Drop the current hardware cursor at card teardown. `driver` is the card
/// just unregistered: it releases the cursor object like any last reference.
pub(crate) fn clear_cursor_state(card_id: u32, driver: Option<&Arc<dyn DrmDriver>>) {
    let Some(state) = take_cursor(card_id) else { return };
    if let Some(ops) = scanout_ops(card_id) { let _ = (ops.destroy_resource)(ops.driver_key, state.res_id); }
    crate::dumb::unref_cursor_handle_to(card_id, state.obj, driver);
}

/// True iff `[ptr, ptr+len)` is a usable user range. # C: O(1)
fn user_ok(ptr: u64, len: u64) -> bool {
    ptr != 0 && ptr < hal::USER_VA_END
        && ptr.checked_add(len).is_some_and(|end| end <= hal::USER_VA_END)
}

/// `MODE_SETPLANE` — bind framebuffer `fb_id` to `plane_id` on its CRTC. The
/// primary plane (index 0) drives scanout 0, so this is the universal-planes
/// equivalent of SETCRTC: resolve fb → virtio-gpu resource → switch scanout.
/// `fb_id == 0` disables the plane → restore the boot console scanout. Non-
/// primary planes (none advertised today) accept as a no-op. Honest -EINVAL on
/// a bad plane id / unknown fb / no scanout backend. # C: O(1) + O(scanout).
pub fn set_plane(card_id: u32, card: &Arc<dyn DrmDriver>, arg: u64, token: u64) -> i64 {
    if !user_ok(arg, core::mem::size_of::<DrmModeSetPlane>() as u64) { return einval(); }
    // SAFETY: arg range validated < USER_VA_END; DrmModeSetPlane is repr(C) 48 B; aligned read through the caller's AS at CPL=0.
    let Ok(p) = crate::uarg::read_arg::<DrmModeSetPlane>(arg) else { return efault() };
    let idx = match card.plane_ids().iter().position(|id| *id == p.plane_id) { Some(i) => i, None => return einval() };
    let ops = match scanout_ops(card_id) { Some(o) => o, None => return einval() };
    // The virtio GPU exposes a primary/cursor pair for each enabled CRTC.
    // Overlay planes remain absent. A cursor plane maps its framebuffer to a
    // real virtio resource then publishes it through CURSORQ.
    if idx & 1 != 0 {
        if crtc_idx_of(p.crtc_id, card.crtc_ids().len()).is_none() || p.flags != 0 { return einval(); }
        // A card with no cursor entry point advertises no cursor plane, so this
        // arm is unreachable for it; a plane id that says otherwise is the
        // driver contradicting itself, not a request worth serving.
        let set_cursor = match ops.set_cursor { Some(f) => f, None => return einval() };
        if p.fb_id == 0 {
            if !set_cursor(ops.driver_key, 0, 0, 0, p.crtc_x, p.crtc_y, 0, 0, false) { return einval(); }
            if let Some(old) = take_cursor(card_id) { release_cursor(card_id, old); }
            return 0;
        }
        let (res_id, w, h, upload) = match crate::crtc::fb_scanout_resource(card_id, ops, p.fb_id) {
            Some(v) => v, None => return einval(),
        };
        if w > 64 || h > 64 || p.crtc_w != w || p.crtc_h != h
            || p.src_x != 0 || p.src_y != 0 || p.src_w != w << 16 || p.src_h != h << 16 {
            return einval();
        }
        return if set_cursor(ops.driver_key, res_id, w, h, p.crtc_x, p.crtc_y, 0, 0, upload) { 0 } else { einval() };
    }
    if idx != 0 { return einval(); }
    if p.fb_id == 0 {
        // Disable the primary plane: restore the console if we own the scanout.
        if crate::crtc::is_owner(card_id, token) || crate::crtc::owner(card_id) == 0 {
            (ops.restore_console)(ops.driver_key);
            crate::crtc::clear_owner(card_id);
            crate::crtc::set_current_fb(card_id, 0);
        }
        return 0;
    }
    let (res_id, w, h, upload) = match crate::crtc::fb_scanout_resource(card_id, ops, p.fb_id) {
        Some(v) => v, None => return einval(),
    };
    if !(ops.present)(ops.driver_key, res_id, w, h, crate::node::DamageRect::full(w, h), upload) { return einval(); }
    crate::crtc::set_current_fb(card_id, p.fb_id);
    crate::crtc::set_owner(card_id, token);
    0
}

/// Flips one boot traces before the marker goes quiet.
const FLIP_TRACES: u32 = 32;
/// Whether one more flip trace is admitted. A desktop presents a frame every
/// few milliseconds and every console line costs milliseconds of serial time,
/// so an unbounded per-flip trace consumes the console the whole system shares.
/// # C: O(1)
fn trace_budget() -> bool {
    use core::sync::atomic::{AtomicU32, Ordering};
    static BUDGET: AtomicU32 = AtomicU32::new(0);
    BUDGET.fetch_add(1, Ordering::Relaxed) < FLIP_TRACES
}

/// Apply the primary-plane portion of an already validated atomic state. The
/// atomic and legacy paths converge here so `CURRENT_FB` and scanout ownership
/// cannot diverge. # C: O(1) + O(scanout)
pub fn atomic_primary(card_id: u32, card: &Arc<dyn DrmDriver>, crtc_id: u32, fb_id: u32, token: u64) -> i64 {
    if trace_budget() {
        klog::write_raw(b"[DRM-ATOMIC] card="); klog::write_hex_u64(card_id as u64);
        klog::write_raw(b" crtc="); klog::write_hex_u64(crtc_id as u64);
        klog::write_raw(b" fb="); klog::write_hex_u64(fb_id as u64); klog::write_raw(b"\n");
    }
    if crtc_idx_of(crtc_id, card.crtc_ids().len()).is_none() { return einval(); }
    let ops = match scanout_ops(card_id) { Some(ops) => ops, None => return einval() };
    if fb_id == 0 {
        if crate::crtc::is_owner(card_id, token) || crate::crtc::owner(card_id) == 0 {
            if !(ops.restore_console)(ops.driver_key) { return einval(); }
            crate::crtc::clear_owner(card_id);
            crate::crtc::set_current_fb(card_id, 0);
        }
        return 0;
    }
    let (res_id, width, height, upload) = match crate::crtc::fb_scanout_resource(card_id, ops, fb_id) {
        Some(v) => v, None => return einval(),
    };
    let presented = (ops.present)(ops.driver_key, res_id, width, height, crate::node::DamageRect::full(width, height), upload);
    if !presented || trace_budget() {
        klog::write_raw(b"[DRM-ATOMIC] resource="); klog::write_hex_u64(res_id as u64);
        klog::write_raw(if presented { b" present=ok\n" } else { b" present=fail\n" });
    }
    if !presented { return einval(); }
    #[cfg(feature = "debug-present-lat")]
    crate::present_lat::mark(b"KMS", fb_id as u64, res_id as u64);
    crate::diag::record(crate::diag::Present::Flip, fb_id, res_id);
    crate::crtc::set_current_fb(card_id, fb_id);
    crate::crtc::set_owner(card_id, token);
    0
}

/// Shared implementation of legacy CURSOR and CURSOR2. Both perform the
/// Linux BO and MOVE operations; CURSOR2 additionally preserves hotspot
/// coordinates. Cursor backing is held independently of the user handle for
/// as long as the device can scan it out.
fn set_cursor(card_id: u32, card: &Arc<dyn DrmDriver>, token: u64, flags: u32, crtc_id: u32,
    x: i32, y: i32, width: u32, height: u32, handle: u32, hot_x: i32, hot_y: i32) -> i64 {
    let crtc_known = crtc_idx_of(crtc_id, card.crtc_ids().len()).is_some();
    // A card with no scanout backend installed publishes no cursor entry point
    // at all, which is the same answer as a backend that has neither.
    let ops = scanout_ops(card_id);
    let support = CursorSupport {
        set: ops.is_some_and(|o| o.set_cursor.is_some()),
        mov: ops.is_some_and(|o| o.move_cursor.is_some()),
    };
    let plan = match cursor_plan::plan(flags, crtc_known, support) { Ok(p) => p, Err(e) => return e };
    // `plan` admitted every operation below, so each entry point it needs is
    // present and the unwraps cannot fire.
    let ops = match ops { Some(ops) => ops, None => return einval() };
    if !plan.set_bo {
        let move_cursor = match ops.move_cursor { Some(f) => f, None => return efault() };
        return if move_cursor(ops.driver_key, x, y) { 0 } else { einval() };
    }
    let set_cursor = match ops.set_cursor { Some(f) => f, None => return enxio() };
    if handle == 0 {
        if !set_cursor(ops.driver_key, 0, 0, 0, x, y, 0, 0, false) { return einval(); }
        if let Some(old) = take_cursor(card_id) { release_cursor(card_id, old); }
        return move_after_image(&ops, plan.mov, x, y);
    }
    if width == 0 || height == 0 || width > 64 || height > 64 || hot_x < 0 || hot_y < 0
        || hot_x as u32 >= width || hot_y as u32 >= height {
        return einval();
    }
    let (pa, buf_w, buf_h, pitch) = match crate::dumb::cursor_source(card_id, token, handle) {
        Some(source) => source,
        None => return einval(),
    };
    // The 2D virtio resource derives stride as width*4. Do not silently
    // reinterpret a padded dumb buffer as tightly packed cursor pixels.
    if buf_w != width || buf_h != height || pitch != width.saturating_mul(4) {
        return einval();
    }
    let Some(obj) = crate::dumb::ref_cursor_handle(card_id, token, handle) else { return einval() };
    let Some(res_id) = (ops.create_from_pa)(ops.driver_key, pa, width, height, width.saturating_mul(4), DRM_FORMAT_ARGB8888) else {
        crate::dumb::unref_cursor_handle(card_id, obj);
        return einval();
    };
    if !set_cursor(ops.driver_key, res_id, width, height, x, y, hot_x, hot_y, true) {
        let _ = (ops.destroy_resource)(ops.driver_key, res_id);
        crate::dumb::unref_cursor_handle(card_id, obj);
        return einval();
    }
    let old = {
        let mut cursors = CURSORS.lock();
        let old = cursors.iter().position(|state| state.card_id == card_id).map(|idx| cursors.remove(idx));
        cursors.push(CursorState { card_id, obj, res_id });
        old
    };
    if let Some(old) = old { release_cursor(card_id, old); }
    move_after_image(&ops, plan.mov, x, y)
}

/// Second half of a request that carried both flags: the image is published,
/// now place it. A request asking for both must not silently drop the move.
/// # C: O(1)
fn move_after_image(ops: &crate::node::ScanoutOps, wanted: bool, x: i32, y: i32) -> i64 {
    if !wanted { return 0; }
    let move_cursor = match ops.move_cursor { Some(f) => f, None => return efault() };
    if move_cursor(ops.driver_key, x, y) { 0 } else { einval() }
}

/// `MODE_CURSOR` legacy cursor ioctl. # C: O(n) table lookup + device work.
pub fn cursor(card_id: u32, card: &Arc<dyn DrmDriver>, token: u64, arg: u64) -> i64 {
    let Ok(cursor) = crate::uarg::read_arg::<DrmModeCursor>(arg) else { return efault() };
    set_cursor(card_id, card, token, cursor.flags, cursor.crtc_id, cursor.x, cursor.y,
        cursor.width, cursor.height, cursor.handle, 0, 0)
}

/// `MODE_CURSOR2` cursor ioctl with a hotspot. # C: O(n) + device work.
pub fn cursor2(card_id: u32, card: &Arc<dyn DrmDriver>, token: u64, arg: u64) -> i64 {
    let Ok(cursor) = crate::uarg::read_arg::<DrmModeCursor2>(arg) else { return efault() };
    set_cursor(card_id, card, token, cursor.flags, cursor.crtc_id, cursor.x, cursor.y,
        cursor.width, cursor.height, cursor.handle, cursor.hot_x, cursor.hot_y)
}

/// `MODE_DIRTYFB` — the client rendered into `fb_id` in place and asks the
/// driver to push the damaged region to the host. The clip list bounds what is
/// uploaded, so an in-place-rendered frame costs its damage rather than the
/// whole surface; a caller passing no clips, or more than the walk cap, gets
/// the whole surface. Acts ONLY when `fb_id` is the one currently scanned out
/// (Linux dirtyfb on an unbound fb is a successful no-op).
/// # C: O(clips) + O(scanout).
pub fn dirty_fb(card_id: u32, arg: u64) -> i64 {
    let rv = dirty_fb_inner(card_id, arg);
    // A desktop that renders into a mapped dumb buffer is invisible unless
    // something pushes that buffer to the scanout. Keep the decision this
    // ioctl made — which fb was asked for, which one is on screen, and what
    // the caller was told — visible, so a black screen can be separated into
    // "the client never asked" and "we refused".
    #[cfg(feature = "debug-desktop")]
    {
        let asked = crate::uarg::read_arg::<DrmModeFbDirtyCmd>(arg).map(|d| d.fb_id).unwrap_or(0);
        klog::write_raw(b"[DRMDIRTY fb=");
        klog::write_dec_u64(asked as u64);
        klog::write_raw(b" onscreen=");
        klog::write_dec_u64(crate::crtc::current_fb(card_id) as u64);
        klog::write_raw(if rv < 0 { b" rv=-" } else { b" rv=" });
        klog::write_dec_u64(rv.unsigned_abs());
        klog::write_raw(b"]\n");
    }
    rv
}

/// What a DIRTYFB request resolves to once its framebuffer has been looked up.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum DirtyVerdict {
    /// The id names no framebuffer on this card — `ENOENT`.
    NoFramebuffer,
    /// The request contradicts itself — `EINVAL`.
    Malformed,
    /// A real framebuffer nobody is scanning out: nothing to refresh, success.
    NotOnScreen,
    /// Push the damaged region to the scanout.
    Refresh,
}

/// Decide a DIRTYFB request from the request alone plus the two facts the card
/// supplies: whether the framebuffer exists, and which framebuffer is on screen.
///
/// The order matters as much as the values. The framebuffer lookup is FIRST and
/// its failure is `ENOENT`, not `EINVAL`. A display server probes this ioctl
/// with an id that resolves to nothing to learn whether the driver refreshes on
/// demand; `EINVAL` reads as "this ABI is malformed here", it stops asking, and
/// a shadow-buffered desktop then renders into a mapped dumb buffer that nothing
/// ever pushes to the scanout — a running session on a black screen.
/// # C: O(1)
pub(crate) fn dirty_verdict(d: &DrmModeFbDirtyCmd, fb_exists: bool, on_screen: u32) -> DirtyVerdict {
    if !fb_exists { return DirtyVerdict::NoFramebuffer; }
    // Clip count and clip pointer are supplied together or not at all.
    if (d.num_clips == 0) != (d.clips_ptr == 0) { return DirtyVerdict::Malformed; }
    // A copy annotation names source/destination pairs, so its clips come in twos.
    if d.flags & crate::DRM_MODE_FB_DIRTY_ANNOTATE_COPY != 0 && d.num_clips % 2 != 0 {
        return DirtyVerdict::Malformed;
    }
    if d.num_clips > crate::damage::MAX_DAMAGE_CLIPS { return DirtyVerdict::Malformed; }
    // A framebuffer that exists but is not on screen has nothing to refresh; the
    // refresh is bound to the scanout, not to the framebuffer object.
    if on_screen != d.fb_id { return DirtyVerdict::NotOnScreen; }
    DirtyVerdict::Refresh
}

/// Body of `dirty_fb`; separated so the ioctl's verdict can be traced once.
/// # C: O(clips) + O(scanout).
fn dirty_fb_inner(card_id: u32, arg: u64) -> i64 {
    if !user_ok(arg, core::mem::size_of::<DrmModeFbDirtyCmd>() as u64) { return einval(); }
    // SAFETY: arg range validated; DrmModeFbDirtyCmd is repr(C) 24 B; aligned read at CPL=0.
    let Ok(d) = crate::uarg::read_arg::<DrmModeFbDirtyCmd>(arg) else { return efault() };
    match dirty_verdict(&d, crate::dumb::fb_exists(card_id, d.fb_id),
                        crate::crtc::current_fb(card_id)) {
        DirtyVerdict::NoFramebuffer => return enoent(),
        DirtyVerdict::Malformed     => return einval(),
        DirtyVerdict::NotOnScreen   => return 0,
        DirtyVerdict::Refresh       => {}
    }
    let ops = match scanout_ops(card_id) { Some(o) => o, None => return einval() };
    let (res_id, w, h, upload) = match crate::crtc::fb_scanout_resource(card_id, ops, d.fb_id) {
        Some(v) => v, None => return einval(),
    };
    let damage = dirty_damage(&d, w, h);
    if !(ops.present)(ops.driver_key, res_id, w, h, damage, upload) { return einval(); }
    crate::diag::record(crate::diag::Present::Dirty, d.fb_id, res_id);
    0
}

/// Damage a DIRTYFB request describes: the bounding box of its clips, or the
/// whole surface when it supplies none, supplies too many to walk, or its clip
/// array is not readable. # C: O(clips)
fn dirty_damage(d: &DrmModeFbDirtyCmd, w: u32, h: u32) -> crate::node::DamageRect {
    let full = crate::node::DamageRect::full(w, h);
    if !crate::damage::clip_count_is_usable(d.num_clips) || d.clips_ptr == 0 { return full; }
    let n = d.num_clips as usize;
    let bytes = (n as u64) * core::mem::size_of::<crate::damage::DrmClipRect>() as u64;
    if !user_ok(d.clips_ptr, bytes) { return full; }
    let mut clips = [crate::damage::DrmClipRect::default(); crate::damage::MAX_DAMAGE_CLIPS as usize];
    for (i, slot) in clips.iter_mut().take(n).enumerate() {
        let Ok(rect) = crate::uarg::read_arg::<crate::damage::DrmClipRect>(
            d.clips_ptr + (i as u64) * CLIP_RECT_BYTES) else { return full };
        *slot = rect;
    }
    crate::damage::bounding_rect(&clips[..n], w, h).unwrap_or(full)
}

/// `MODE_OBJ_SETPROPERTY` — set an object property by id. The only writable
/// property we model is a connector's DPMS (always-on virtual output): accept
/// any DPMS value as a no-op success (Linux returns 0 for a redundant DPMS set).
/// Unknown object/property ids also succeed as no-ops so a compositor that
/// blindly sets standard properties is not failed. # C: O(1).
pub fn obj_set_property(arg: u64) -> i64 {
    if !user_ok(arg, core::mem::size_of::<DrmModeObjSetProperty>() as u64) { return einval(); }
    // SAFETY: arg range validated; DrmModeObjSetProperty is repr(C) 24 B; aligned read at CPL=0.
    let Ok(_p) = crate::uarg::read_arg::<DrmModeObjSetProperty>(arg) else { return efault() };
    // A single always-connected virtual output with no mutable HW state — every
    // property set is a no-op that must not fail the caller.
    0
}

/// `MODE_SETPROPERTY` — legacy connector property set (pre-atomic DPMS path).
/// Same no-op-success semantics as `obj_set_property`. # C: O(1).
pub fn set_property(arg: u64) -> i64 {
    if !user_ok(arg, core::mem::size_of::<DrmModeConnectorSetProperty>() as u64) { return einval(); }
    // SAFETY: arg range validated; DrmModeConnectorSetProperty is repr(C) 16 B; aligned read at CPL=0.
    let Ok(_p) = crate::uarg::read_arg::<DrmModeConnectorSetProperty>(arg) else { return efault() };
    0
}

/// `MODE_SETGAMMA` — load a CRTC gamma LUT. virtio-gpu exposes no hardware
/// gamma, so the ramp is accepted and dropped (Linux drivers without gamma HW
/// still return success so night-light / color management do not error). We
/// validate the crtc id and the caller's LUT pointers. # C: O(1).
pub fn set_gamma(card: &Arc<dyn DrmDriver>, arg: u64) -> i64 {
    if !user_ok(arg, core::mem::size_of::<DrmModeCrtcLut>() as u64) { return einval(); }
    // SAFETY: arg range validated; DrmModeCrtcLut is repr(C) 32 B; aligned read at CPL=0.
    let Ok(g) = crate::uarg::read_arg::<DrmModeCrtcLut>(arg) else { return efault() };
    let crtc_count = card.crtc_ids().len();
    if crtc_idx_of(g.crtc_id, crtc_count).is_none() { return einval(); }
    // Each ramp is `gamma_size` u16 entries; validate the pointers are user-sane
    // when non-null, then drop them (no HW LUT to program).
    let bytes = (g.gamma_size as u64).saturating_mul(GAMMA_ENTRY_BYTES);
    for p in [g.red, g.green, g.blue] {
        if p != 0 && !user_ok(p, bytes) { return einval(); }
    }
    0
}

/// `MODE_GETGAMMA` — return the CRTC gamma LUT. With no HW gamma we report an
/// identity ramp (entry i = i scaled to 16-bit) so a reader sees a sane table.
/// # C: O(gamma_size).
pub fn get_gamma(card: &Arc<dyn DrmDriver>, arg: u64) -> i64 {
    if !user_ok(arg, core::mem::size_of::<DrmModeCrtcLut>() as u64) { return einval(); }
    // SAFETY: arg range validated; repr(C) 32 B; aligned read at CPL=0.
    let Ok(g) = crate::uarg::read_arg::<DrmModeCrtcLut>(arg) else { return efault() };
    let crtc_count = card.crtc_ids().len();
    if crtc_idx_of(g.crtc_id, crtc_count).is_none() { return einval(); }
    let n = g.gamma_size as u64;
    let bytes = n.saturating_mul(GAMMA_ENTRY_BYTES);
    for p in [g.red, g.green, g.blue] {
        if p == 0 { continue; }
        if !user_ok(p, bytes) { return einval(); }
        for i in 0..n {
            // Identity ramp scaled to the entry range: v = i * MAX / (n-1).
            let v: u16 = if n <= 1 { 0 } else { ((i * GAMMA_ENTRY_MAX) / (n - 1)) as u16 };
            if crate::uarg::write_arg(p + i * GAMMA_ENTRY_BYTES, v).is_err() { return efault(); }
        }
    }
    0
}

/// `MODE_GETFB` — return a framebuffer's geometry (legacy single-plane query).
/// Fills width/height/pitch/bpp/depth/handle from the FbObj. Does NOT return a
/// GEM handle for the buffer to an unprivileged caller (Linux only returns the
/// handle to DRM master); the dumb handle we already own is returned since the
/// caller created it. # C: O(n) over the fb table.
pub fn get_fb(card_id: u32, arg: u64) -> i64 {
    if !user_ok(arg, core::mem::size_of::<DrmModeFbCmd>() as u64) { return einval(); }
    // SAFETY: arg range validated; DrmModeFbCmd is repr(C) 28 B; aligned read at CPL=0.
    let Ok(mut c) = crate::uarg::read_arg::<DrmModeFbCmd>(arg) else { return efault() };
    let t = crate::dumb::TABLES.lock();
    let Some(fb) = t.find_fb(card_id, c.fb_id) else { return einval(); };
    // XRGB8888/ARGB8888 are 32bpp / 24-depth (X) — the only formats we scan out.
    c.width  = fb.w;
    c.height = fb.h;
    c.pitch  = fb.pitches[0];
    c.bpp    = FB_BITS_PER_PIXEL;
    c.depth  = FB_COLOR_DEPTH;
    c.handle = fb.handles[0];
    drop(t);
    if crate::uarg::write_arg(arg, c).is_err() { return efault(); }
    0
}
