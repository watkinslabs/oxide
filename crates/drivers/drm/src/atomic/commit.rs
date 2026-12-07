//! Atomic state validation and scanout commit.

extern crate alloc;

use alloc::{sync::Arc, vec::Vec};
use dma_buf::{DmaFence, FenceWait};
use syscall::errno::Errno;

use super::{mode_blob, props};
use crate::{DrmDriver, DRM_MODE_ATOMIC_ALLOW_MODESET, DRM_MODE_ATOMIC_NONBLOCK, DRM_MODE_ATOMIC_TEST_ONLY,
            DRM_MODE_PAGE_FLIP_EVENT, DRM_MODE_PROP_IMMUTABLE};

fn einval() -> i64 { -(Errno::Einval.as_i32() as i64) }
fn neg(e: Errno) -> i64 { -(e.as_i32() as i64) }

/// A plane's `IN_FENCE_FD` write: -1 attaches nothing; any other value must
/// name a sync_file the caller holds, and a plane takes at most one in-fence
/// per commit — both `EINVAL` otherwise. # C: O(planes)
pub fn in_fence(plane: u32, value: u64, have: &[(u32, Arc<DmaFence>)]) -> Result<Option<Arc<DmaFence>>, Errno> {
    if value as i64 == -1 { return Ok(None); }
    if have.iter().any(|(p, _)| *p == plane) { return Err(Errno::Einval); }
    let fd = i32::try_from(value as i64).map_err(|_| Errno::Einval)?;
    let (fdt, _) = crate::fdenv::current()?;
    dma_buf::sync_file::fence_from_fd(&fdt, fd).map(Some).ok_or(Errno::Einval)
}

/// Validate an atomic property set then apply its effective primary-plane
/// state.
///
/// Rejection order follows `drm_mode_atomic_ioctl` → `drm_atomic_set_property`:
/// an unknown object/property pair and any write to a property carrying
/// `DRM_MODE_PROP_IMMUTABLE` are both EINVAL, and a state change that alters
/// the mode requires `ALLOW_MODESET`. # C: O(tuples)
pub fn commit(card_id: u32, card: &Arc<dyn DrmDriver>, token: u64, flags: u32, user_data: u64,
    tuples: &[(u32, u32, u64)]) -> i64 {
    let primary = match card.plane_ids().first().copied() { Some(id) => id, None => return einval() };
    let crtc = match card.crtc_ids().first().copied() { Some(id) => id, None => return einval() };
    let connector = match card.connector_ids().first().copied() { Some(id) => id, None => return einval() };
    let mut fb = None;
    let mut plane_crtc = None;
    let mut active = None;
    let mut mode_id = None;
    let mut mode_change = false;
    let mut connector_crtc = None;
    let mut fences: Vec<(u32, Arc<DmaFence>)> = Vec::new();
    for &(obj, prop, value) in tuples {
        if !props::valid_tuple(card, obj, prop) { return einval(); }
        // Immutable properties enumerate but never accept a write.
        if props::desc(prop).is_some_and(|d| d.flags & DRM_MODE_PROP_IMMUTABLE != 0) { return einval(); }
        match (obj, prop) {
            (id, props::PROP_PLANE_FB_ID) if id == primary => fb = Some(value as u32),
            (id, props::PROP_PLANE_CRTC_ID) if id == primary => plane_crtc = Some(value as u32),
            (id, props::PROP_CRTC_ACTIVE) if id == crtc => {
                if value > 1 { return einval(); }
                active = Some(value != 0); mode_change = true;
            }
            (id, props::PROP_CRTC_MODE_ID) if id == crtc => {
                if value != 0 {
                    let Some(mode) = mode_blob(value as u32) else { return einval(); };
                    if !card.mode_valid(0, &mode) { return einval(); }
                }
                mode_id = Some(value as u32); mode_change = true;
            }
            // The virtio GPU has no variable refresh; only the reported value
            // (disabled) is accepted, as a driver without VRR support behaves.
            (id, props::PROP_CRTC_VRR_ENABLED) if id == crtc => { if value != 0 { return einval(); } }
            (id, props::PROP_CONN_CRTC_ID) if id == connector => { connector_crtc = Some(value as u32); mode_change = true; }
            (id, props::PROP_PLANE_IN_FENCE_FD) => match in_fence(id, value, &fences) {
                Ok(Some(f)) => fences.push((id, f)),
                Ok(None) => {}
                Err(e) => return neg(e),
            },
            _ => {}
        }
    }
    if mode_change && flags & DRM_MODE_ATOMIC_ALLOW_MODESET == 0 { return einval(); }
    if let Some(id) = plane_crtc { if id != 0 && id != crtc { return einval(); } }
    if let Some(id) = connector_crtc { if id != 0 && id != crtc { return einval(); } }
    let target_fb = if active == Some(false) { 0 } else { fb.unwrap_or_else(|| crate::crtc::current_fb(card_id)) };
    if flags & DRM_MODE_ATOMIC_TEST_ONLY != 0 { return 0; }
    let event = flags & DRM_MODE_PAGE_FLIP_EVENT != 0;
    if event { if let Err(e) = crate::vblank::reserve_event(card_id, token) { return neg(e); } }
    let nonblock = flags & DRM_MODE_ATOMIC_NONBLOCK != 0;
    let pipe = crate::vblank::PRIMARY_PIPE;
    if let Err(e) = crate::vblank::begin_commit(card_id, pipe, nonblock) { return neg(e); }
    // No plane is reprogrammed before its in-fence signals. A blocking commit
    // waits interruptibly; a nonblocking one waits without signals, the wait
    // its deferred commit work does.
    for (_, f) in &fences {
        match f.wait(!nonblock, 0) {
            FenceWait::Signaled => {}
            FenceWait::Interrupted => return syscall::restart::restart_sys(),
            FenceWait::TimedOut => return neg(Errno::Etimedout),
        }
    }
    let rv = crate::kms_ext::atomic_primary(card_id, card, crtc, target_fb, token);
    if rv != 0 { return rv; }
    // A disabling commit clears the mode with the framebuffer (see
    // `crtc::clear_current_fb`); only a live scanout records its mode blob.
    if target_fb != 0 {
        if let Some(blob) = mode_id { crate::crtc::set_current_mode_blob(card_id, blob); }
    }
    let kind = event.then_some(crate::vblank::state::Kind::Flip { crtc_id: crtc, user_data });
    crate::vblank::finish_commit(card_id, pipe, token, kind, nonblock);
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConnectorInfo, CrtcInfo, EncoderInfo, PlaneInfo, DrmModeModeinfo,
                connector_id_for, crtc_id_for, encoder_id_for, fixed_mode_dimensions_valid,
                mode_from_rect, plane_id_for, DRM_MODE_ATOMIC_ALLOW_MODESET,
                DRM_MODE_ATOMIC_TEST_ONLY, DRM_MODE_CONNECTED, DRM_MODE_CONNECTOR_UNKNOWN,
                DRM_MODE_ENCODER_NONE};

    struct FixedScanout;

    impl DrmDriver for FixedScanout {
        fn name(&self) -> &'static str { "fixed" }
        fn version(&self) -> (u32, u32, u32) { (1, 0, 0) }
        fn date(&self) -> &'static str { "20260813" }
        fn desc(&self) -> &'static str { "fixed scanout test" }
        fn unique(&self) -> &str { "fixed" }
        fn resource_counts(&self) -> (u32, u32, u32, u32) { (0, 1, 1, 1) }
        fn dim_bounds(&self) -> (u32, u32, u32, u32) { (1920, 1920, 1080, 1080) }
        fn cap(&self, cap: u64) -> u64 { crate::default_cap(cap) }
        fn crtc_ids(&self) -> alloc::vec::Vec<u32> { alloc::vec![crtc_id_for(0)] }
        fn connector_ids(&self) -> alloc::vec::Vec<u32> { alloc::vec![connector_id_for(0)] }
        fn encoder_ids(&self) -> alloc::vec::Vec<u32> { alloc::vec![encoder_id_for(0)] }
        fn plane_ids(&self) -> alloc::vec::Vec<u32> { alloc::vec![plane_id_for(0)] }
        fn mode_for(&self, _idx: usize) -> DrmModeModeinfo { mode_from_rect(1920, 1080) }
        fn mode_valid(&self, idx: usize, mode: &DrmModeModeinfo) -> bool {
            idx == 0 && fixed_mode_dimensions_valid(mode, 1920, 1080)
        }
        fn connector_info(&self, idx: usize) -> Option<ConnectorInfo> {
            (idx == 0).then_some(ConnectorInfo { connection: DRM_MODE_CONNECTED,
                connector_type: DRM_MODE_CONNECTOR_UNKNOWN, encoder_id: encoder_id_for(0), mm_width: 0, mm_height: 0 })
        }
        fn crtc_info(&self, idx: usize) -> Option<CrtcInfo> {
            (idx == 0).then_some(CrtcInfo { mode_valid: 1, fb_id: 0, x: 0, y: 0, gamma_size: 0,
                mode: mode_from_rect(1920, 1080) })
        }
        fn encoder_info(&self, idx: usize) -> Option<EncoderInfo> {
            (idx == 0).then_some(EncoderInfo { encoder_type: DRM_MODE_ENCODER_NONE,
                crtc_id: crtc_id_for(0), possible_crtcs: 1, possible_clones: 0 })
        }
        fn plane_info(&self, idx: usize) -> Option<PlaneInfo> {
            (idx == 0).then_some(PlaneInfo { crtc_id: crtc_id_for(0), fb_id: 0, possible_crtcs: 1 })
        }
    }

    fn commit_mode(mode: DrmModeModeinfo) -> i64 {
        let card: Arc<dyn DrmDriver> = Arc::new(FixedScanout);
        let blob = super::super::blobs::insert_mode_for_tests(mode);
        commit(0, &card, 1, DRM_MODE_ATOMIC_ALLOW_MODESET | DRM_MODE_ATOMIC_TEST_ONLY, 0,
            &[(crtc_id_for(0), props::PROP_CRTC_MODE_ID, blob as u64)])
    }

    /// KI-1846: IN_FENCE_FD is a real fence reference, not a dropped value.
    #[test]
    fn in_fence_fd_resolves_a_sync_file_and_rejects_anything_else() {
        let _g = crate::TEST_LOCK.lock();
        let fdt = Arc::new(vfs::FdTable::new());
        crate::set_current_for_tests(Some((Arc::clone(&fdt), 1024)));
        let fence = dma_buf::DmaFence::stub();
        let fd = dma_buf::sync_file::export_fd(&fdt, Arc::clone(&fence), 1024).unwrap();
        let plane = plane_id_for(0);
        assert!(in_fence(plane, u64::MAX, &[]).unwrap().is_none(), "-1 attaches no fence");
        let got = in_fence(plane, fd as u64, &[]).unwrap().unwrap();
        assert!(Arc::ptr_eq(&got, &fence));
        assert_eq!(in_fence(plane, fd as u64, &[(plane, got)]).err(), Some(Errno::Einval), "one in-fence per plane");
        assert_eq!(in_fence(plane, 77, &[]).err(), Some(Errno::Einval), "not an open sync_file");
        let card: Arc<dyn DrmDriver> = Arc::new(FixedScanout);
        let tuples = [(plane, props::PROP_PLANE_IN_FENCE_FD, 77u64)];
        assert_eq!(commit(0, &card, 1, DRM_MODE_ATOMIC_TEST_ONLY, 0, &tuples), einval());
        let tuples = [(plane, props::PROP_PLANE_IN_FENCE_FD, fd as u64)];
        assert_eq!(commit(0, &card, 1, DRM_MODE_ATOMIC_TEST_ONLY, 0, &tuples), 0);
        crate::set_current_for_tests(None);
    }

    #[test]
    fn fixed_scanout_rejects_resized_atomic_mode_blob() {
        assert_eq!(commit_mode(mode_from_rect(1920, 1080)), 0);
        assert_eq!(commit_mode(mode_from_rect(1280, 720)), einval());
    }
}
