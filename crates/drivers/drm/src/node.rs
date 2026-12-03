// DRM/KMS card + render nodes per `47`. /dev/dri/cardN dispatches KMS and
// render ioctls through DrmDriver; /dev/dri/renderD128+N is
// render-only and rejects global/modeset/master ioctls.
//
// Module manifest:
// - `auth`: per-file magic, master ownership, client capability, user-copy helpers.
// - `publication`: `/dev/dri/cardN` inode/file ops and model/devtmpfs publication.
// - `scanout`: runtime scanout backend hook table installed by GPU drivers.
// - `uapi`: local DRM ioctl wire structs and interface constants.
// - `tests`: node publication, auth, and ioctl contract tests.

#![allow(dead_code)]

mod auth;
mod atomic_ioctl;
mod client_caps;
mod publication;
mod scanout;
mod uapi;
mod virtgpu;
pub use virtgpu::VramMmap;
#[cfg(test)]
mod tests;

pub use publication::{register, unregister};
pub(crate) use publication::register_with_render;
/// Crate-internal: the event queue in `crtc` notifies the same per-card
/// subscriber set the card inode was built with.
pub(crate) use publication::card_poll_subs;
#[cfg(test)]
pub use publication::{registered_card_ids, unregister_all};
pub use scanout::{clear_scanout_ops, present_primary_surface, scanout_ops,
                  set_primary_surface_presenter, set_scanout_ops, DamageRect,
                  ScanoutDriverKey, ScanoutOps, SurfacePresenter};

use auth::{
    authorize_magic, client_cap_atomic, copy_bytes_to_user,
    drop_master_owner, file_magic, file_token, ioctl_takes_user_ptr, is_master, set_master_owner,
    set_unique_ready, unique_ready, valid_user_range,
};
use publication::{drm_inode_parts, DrmNodeKind};
use uapi::{
    DrmSetVersion, DrmUnique, DrmVersion, DRM_IF_MAJOR, DRM_IF_MINOR,
    FALLBACK_DATE, FALLBACK_DESC, FALLBACK_NAME, FALLBACK_UNIQUE,
};

use crate::{
    DRM_IOCTL_VERSION, DRM_IOCTL_GET_CAP, DRM_IOCTL_GET_UNIQUE,
    DRM_IOCTL_VIRTGPU_GETPARAM, DRM_IOCTL_VIRTGPU_GET_CAPS, DRM_IOCTL_VIRTGPU_CONTEXT_INIT,
    DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, DRM_IOCTL_VIRTGPU_RESOURCE_INFO,
    DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
    DRM_IOCTL_VIRTGPU_EXECBUFFER, DRM_IOCTL_VIRTGPU_MAP,
    DRM_IOCTL_GEM_CLOSE, DRM_IOCTL_PRIME_HANDLE_TO_FD, DRM_IOCTL_PRIME_FD_TO_HANDLE,
    DRM_IOCTL_SET_VERSION, DRM_IOCTL_MODE_GETRESOURCES,
    DRM_IOCTL_MODE_ATOMIC,
    DRM_IOCTL_MODE_CREATEPROPBLOB, DRM_IOCTL_MODE_DESTROYPROPBLOB,
    DRM_IOCTL_SET_CLIENT_CAP, DRM_IOCTL_SET_MASTER, DRM_IOCTL_DROP_MASTER,
    DRM_IOCTL_AUTH_MAGIC, DRM_IOCTL_GET_MAGIC,
    DRM_IOCTL_MODE_GETPLANERESOURCES, DRM_IOCTL_MODE_GETPLANE,
    DRM_IOCTL_MODE_OBJ_GETPROPERTIES, DRM_IOCTL_MODE_GETPROPERTY, DRM_IOCTL_MODE_GETPROPBLOB,
    DRM_IOCTL_MODE_GETCRTC, DRM_IOCTL_MODE_GETENCODER,
    DRM_IOCTL_MODE_GETCONNECTOR,
    DRM_IOCTL_MODE_CREATE_DUMB, DRM_IOCTL_MODE_MAP_DUMB,
    DRM_IOCTL_MODE_DESTROY_DUMB, DRM_IOCTL_MODE_ADDFB2,
    DRM_IOCTL_MODE_ADDFB, DRM_IOCTL_MODE_CLOSEFB, DRM_IOCTL_MODE_RMFB,
    DRM_IOCTL_MODE_SETCRTC, DRM_IOCTL_MODE_PAGE_FLIP,
    DRM_IOCTL_MODE_SETPLANE, DRM_IOCTL_MODE_DIRTYFB,
    DRM_IOCTL_MODE_OBJ_SETPROPERTY, DRM_IOCTL_MODE_SETPROPERTY,
    DRM_IOCTL_MODE_GETGAMMA, DRM_IOCTL_MODE_SETGAMMA, DRM_IOCTL_MODE_GETFB,
    DRM_IOCTL_MODE_CURSOR, DRM_IOCTL_MODE_CURSOR2,
    DRM_IOCTL_MODE_LIST_LESSEES,
    DRM_IOCTL_SYNCOBJ_CREATE, DRM_IOCTL_SYNCOBJ_DESTROY, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD,
    DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE, DRM_IOCTL_SYNCOBJ_WAIT, DRM_IOCTL_SYNCOBJ_RESET,
    DRM_IOCTL_SYNCOBJ_SIGNAL, DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT, DRM_IOCTL_SYNCOBJ_QUERY,
    DRM_IOCTL_SYNCOBJ_TRANSFER, DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL, DRM_IOCTL_SYNCOBJ_EVENTFD,
    DRM_CAP_SYNCOBJ, DRM_CAP_SYNCOBJ_TIMELINE,
};

use vfs::File;

fn render_allowed(req: u64) -> bool {
    matches!(req,
        DRM_IOCTL_VERSION | DRM_IOCTL_GET_CAP | DRM_IOCTL_GEM_CLOSE
        | DRM_IOCTL_PRIME_HANDLE_TO_FD | DRM_IOCTL_PRIME_FD_TO_HANDLE
        | DRM_IOCTL_VIRTGPU_GETPARAM | DRM_IOCTL_VIRTGPU_GET_CAPS
        | DRM_IOCTL_VIRTGPU_CONTEXT_INIT
        | DRM_IOCTL_VIRTGPU_RESOURCE_CREATE | DRM_IOCTL_VIRTGPU_RESOURCE_INFO
        | DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB
        | DRM_IOCTL_VIRTGPU_EXECBUFFER | DRM_IOCTL_VIRTGPU_MAP
    ) || is_syncobj_ioctl(req)
}

/// Every SYNCOBJ_* ioctl; all are render-node ioctls. # C: O(1)
fn is_syncobj_ioctl(req: u64) -> bool {
    matches!(req,
        DRM_IOCTL_SYNCOBJ_CREATE | DRM_IOCTL_SYNCOBJ_DESTROY | DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD
        | DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE | DRM_IOCTL_SYNCOBJ_WAIT | DRM_IOCTL_SYNCOBJ_RESET
        | DRM_IOCTL_SYNCOBJ_SIGNAL | DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT | DRM_IOCTL_SYNCOBJ_QUERY
        | DRM_IOCTL_SYNCOBJ_TRANSFER | DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL | DRM_IOCTL_SYNCOBJ_EVENTFD
    )
}

/// mmap backing for a DRM card inode (offset-keyed). Legacy raw lookup used
/// by tests/diagnostics; production mmap should prefer `pin_mmap_backing` so
/// VMA lifetime pins the dumb buffer. # C: O(n)
pub fn mmap_backing(inode: &vfs::InodeRef, offset: u64) -> Option<(u64, u64)> {
    let Some((DrmNodeKind::Card, card_id)) = drm_inode_parts(inode) else { return None; };
    crate::dumb::mmap_backing(card_id, offset)
}

/// Host-visible window behind a DRM mmap cookie, on card or render minors.
/// `None` → not a host3d blob; the caller tries guest-page objects next.
/// # C: O(n) # Sleeps: y (waits for the host's MAP_BLOB answer)
pub fn vram_mmap_backing(inode: &vfs::InodeRef, offset: u64)
    -> Option<Result<virtgpu::VramMmap, syscall::errno::Errno>>
{
    let (_, card_id) = drm_inode_parts(inode)?;
    virtgpu::vram_mmap(card_id, offset)
}

/// Pin a DRM dumb buffer for a userspace VMA. The returned pin owns a mmap ref
/// until `dumb::unpin_mmap` is called by the VMA backing's Drop path. # C: O(n)
pub fn pin_mmap_backing(inode: &vfs::InodeRef, offset: u64) -> Option<crate::dumb::DumbMmapPin> {
    // GEM mmap is shared by card and render minors.
    let (_, card_id) = drm_inode_parts(inode)?;
    let pin = crate::dumb::pin_mmap(card_id, offset);
    // A dumb buffer must be selected by the MODE_MAP_DUMB cookie before its
    // VMA can be installed. Retain this feature-gated miss/hit trace so an
    // eventual compositor mmap stall can be separated from PMM allocation.
    #[cfg(feature = "debug-desktop")]
    {
        klog::write_raw(b"[DRMDUMB mmap card=");
        klog::write_dec_u64(card_id as u64);
        klog::write_raw(b" off=");
        klog::write_hex_u64(offset);
        klog::write_raw(b" hit=");
        klog::write_dec_u64(pin.is_some() as u64);
        klog::write_raw(b"]\n");
    }
    pin
}

/// ioctl on a DRM fd. Returns Some(rv) when handled; None otherwise (caller
/// falls back to the generic CharDev path).
/// # C: O(1)
pub fn handle_drm_ioctl(file: &File, req: u64, arg: u64) -> Option<i64> {
    let (req, user_size) = virtgpu::canonical_request(req).unwrap_or((req, crate::ioc_size(req)));
    let inode = file.inode();
    let (kind, card_id) = drm_inode_parts(inode)?;
    use syscall::errno::Errno;
    if kind == DrmNodeKind::Render && !render_allowed(req) {
        // Render-node rejections occur before the general ioctl trace below.
        // Keep this independently visible under the DRM bring-up flag: Mesa
        // otherwise degrades a missing render UAPI into a silent black frame.
        #[cfg(feature = "debug-desktop")]
        {
            klog::write_raw(b"[DRMRENDER reject req=");
            klog::write_hex_u64(req);
            klog::write_raw(b" card=");
            klog::write_dec_u64(card_id as u64);
            klog::write_raw(b"]\n");
        }
        return Some(-(Errno::Eacces.as_i32() as i64));
    }
    if ioctl_takes_user_ptr(req) && (arg == 0 || arg >= hal::USER_VA_END) {
        return Some(-(Errno::Efault.as_i32() as i64));
    }
    let token = file_token(file);
    let driver = crate::card(card_id);
    #[cfg(feature = "debug-desktop")]
    { klog::write_raw(b"[DRMIOCTL req="); klog::write_hex_u64(req);
      klog::write_raw(b" card="); klog::write_dec_u64(card_id as u64);
      klog::write_raw(b" render="); klog::write_dec_u64((kind == DrmNodeKind::Render) as u64);
      klog::write_raw(b" drv="); klog::write_dec_u64(driver.is_some() as u64);
      // The KMS lease arrives through logind's SCM_RIGHTS handoff.  Preserve
      // the file-object identity and current master decision in debug-desktop
      // so a missing modeset can distinguish a rejected lease from a renderer
      // that never submits SETCRTC.
      klog::write_raw(b" tok="); klog::write_hex_u64(token);
      klog::write_raw(b" master="); klog::write_dec_u64(is_master(card_id, token) as u64);
      klog::write_raw(b"]\n"); }
    match req {
        DRM_IOCTL_VERSION => {
            let (name, date, desc, ver) = match driver.as_ref() {
                Some(d) => (d.name(), d.date(), d.desc(), d.version()),
                None    => (FALLBACK_NAME, FALLBACK_DATE, FALLBACK_DESC, (1, 6, 0)),
            };
            let Ok(mut v) = crate::uarg::read_arg::<DrmVersion>(arg)
                else { return Some(-(Errno::Efault.as_i32() as i64)) };
            v.version_major     = ver.0 as i32;
            v.version_minor     = ver.1 as i32;
            v.version_patchlevel = ver.2 as i32;
            for (dst, len, bytes) in [(v.name, v.name_len, name.as_bytes()),
                                      (v.date, v.date_len, date.as_bytes()),
                                      (v.desc, v.desc_len, desc.as_bytes())] {
                if crate::uarg::write_str(dst, len, bytes).is_err() {
                    return Some(-(Errno::Efault.as_i32() as i64));
                }
            }
            v.name_len = name.len() as u64;
            v.date_len = date.len() as u64;
            v.desc_len = desc.len() as u64;
            if crate::uarg::write_arg(arg, v).is_err() {
                return Some(-(Errno::Efault.as_i32() as i64));
            }
            Some(0)
        }
        DRM_IOCTL_GET_CAP => {
            // struct drm_get_cap { capability u64; value u64; }.
            // Delegate to driver.cap(); fall back to crate::default_cap.
            let Ok(cap) = crate::uarg::read_arg::<u64>(arg)
                else { return Some(-(Errno::Efault.as_i32() as i64)) };
            // Sync-object capabilities are the driver's declared features,
            // decided by the core rather than the driver's own cap table.
            let feat = crate::syncobj::Features::of(driver.as_ref());
            let val = match (cap, driver.as_ref()) {
                (DRM_CAP_SYNCOBJ, _) => feat.syncobj as u64,
                (DRM_CAP_SYNCOBJ_TIMELINE, _) => feat.timeline as u64,
                (_, Some(d)) => crate::advertised_cap(cap, d.cap(cap)),
                (_, None) => crate::advertised_cap(cap, crate::default_cap(cap)),
            };
            if crate::uarg::write_arg(arg + 8, val).is_err() {
                return Some(-(Errno::Efault.as_i32() as i64));
            }
            Some(0)
        }
        DRM_IOCTL_GET_UNIQUE => {
            if !valid_user_range(arg, core::mem::size_of::<DrmUnique>() as u64) {
                return Some(-(Errno::Efault.as_i32() as i64));
            }
            let unique = if unique_ready(card_id, token) {
                match driver.as_ref() {
                    Some(d) => d.unique(),
                    None    => FALLBACK_UNIQUE,
                }
            } else { "" };
            let Ok(mut u) = crate::uarg::read_arg::<DrmUnique>(arg)
                else { return Some(-(Errno::Efault.as_i32() as i64)) };
            if u.unique_len >= unique.len() as u64 && !unique.is_empty() {
                if copy_bytes_to_user(u.unique, unique.len() as u64, unique.as_bytes()).is_err() {
                    return Some(-(Errno::Efault.as_i32() as i64));
                }
            }
            u.unique_len = unique.len() as u64;
            if crate::uarg::write_arg(arg, u).is_err() {
                return Some(-(Errno::Efault.as_i32() as i64));
            }
            Some(0)
        }
        DRM_IOCTL_SET_VERSION => {
            if !valid_user_range(arg, core::mem::size_of::<DrmSetVersion>() as u64) {
                return Some(-(Errno::Efault.as_i32() as i64));
            }
            let Ok(mut v) = crate::uarg::read_arg::<DrmSetVersion>(arg)
                else { return Some(-(Errno::Efault.as_i32() as i64)) };
            let (drv_major, drv_minor, _) = driver.as_ref().map(|d| d.version()).unwrap_or((0, 0, 0));
            let mut ret = 0;
            if v.drm_di_major != -1 {
                if v.drm_di_major != DRM_IF_MAJOR || v.drm_di_minor < 0 || v.drm_di_minor > DRM_IF_MINOR {
                    ret = -(Errno::Einval.as_i32() as i64);
                } else if v.drm_di_minor >= 1 {
                    set_unique_ready(card_id, token);
                }
            }
            if ret == 0 && v.drm_dd_major != -1 {
                if v.drm_dd_major != drv_major as i32 || v.drm_dd_minor < 0 || v.drm_dd_minor > drv_minor as i32 {
                    ret = -(Errno::Einval.as_i32() as i64);
                }
            }
            v.drm_di_major = DRM_IF_MAJOR;
            v.drm_di_minor = DRM_IF_MINOR;
            v.drm_dd_major = drv_major as i32;
            v.drm_dd_minor = drv_minor as i32;
            if crate::uarg::write_arg(arg, v).is_err() {
                return Some(-(Errno::Efault.as_i32() as i64));
            }
            Some(ret)
        }
        DRM_IOCTL_MODE_GETRESOURCES => {
            // Real 2-pass enumeration when a card is registered;
            // empty counts (no objects) when none. drm_mode_card_res
            // is 64 B; validated < USER_VA_END above.
            match driver.as_ref() {
                Some(d) => Some(crate::modeset::get_resources(d, arg)),
                None => {
                    for off in [32u64, 36, 40, 44, 48, 52, 56, 60] {
                        if crate::uarg::write_arg(arg + off, 0u32).is_err() {
                            return Some(-(Errno::Efault.as_i32() as i64));
                        }
                    }
                    Some(0)
                }
            }
        }
        DRM_IOCTL_MODE_GETPLANERESOURCES => {
            match driver.as_ref() {
                Some(d) => Some(crate::modeset::get_plane_res(d, arg)),
                None => {
                    if crate::uarg::write_arg(arg + 8, 0u32).is_err() {
                        return Some(-(Errno::Efault.as_i32() as i64));
                    }
                    Some(0)
                }
            }
        }
        DRM_IOCTL_MODE_GETPLANE => {
            match driver.as_ref() {
                Some(d) => Some(crate::modeset::get_plane(d, arg)),
                None    => Some(-(Errno::Einval.as_i32() as i64)),
            }
        }
        // Properties carrying DRM_MODE_PROP_ATOMIC are hidden from a client that
        // has not set DRM_CLIENT_CAP_ATOMIC, matching drm_file::atomic in
        // drm_mode_object_get_properties.
        DRM_IOCTL_MODE_OBJ_GETPROPERTIES => match driver.as_ref() {
            Some(d) => Some(crate::atomic::get_obj_properties(card_id, d, client_cap_atomic(file), arg)),
            None => Some(-(Errno::Einval.as_i32() as i64)),
        },
        DRM_IOCTL_MODE_GETPROPERTY       => Some(crate::atomic::get_property(arg)),
        // IN_FORMATS blob (and any future prop blob). Without this, mutter's
        // native KMS backend reads zero plane formats ("Plane has no advertised
        // formats") and aborts modeset — the primary blocker to scanout.
        DRM_IOCTL_MODE_GETPROPBLOB       => Some(crate::modeset::get_prop_blob(driver.as_ref(), arg)),
        DRM_IOCTL_MODE_GETCRTC => {
            match driver.as_ref() {
                Some(d) => Some(crate::modeset::get_crtc(card_id, d, arg)),
                None    => Some(-(Errno::Einval.as_i32() as i64)),
            }
        }
        DRM_IOCTL_MODE_GETENCODER => {
            match driver.as_ref() {
                Some(d) => Some(crate::modeset::get_encoder(d, arg)),
                None    => Some(-(Errno::Einval.as_i32() as i64)),
            }
        }
        DRM_IOCTL_MODE_GETCONNECTOR => {
            match driver.as_ref() {
                Some(d) => Some(crate::modeset::get_connector(card_id, d, client_cap_atomic(file), arg)),
                None    => Some(-(Errno::Einval.as_i32() as i64)),
            }
        }
        // Linux exposes lease enumeration even when this DRM device has no
        // lease support.  There are no leases in this kernel, so a valid
        // master gets the required zero count.  Xorg/libdrm probes this during
        // DRM setup; returning ENOTTY here sends it down an invalid path.
        DRM_IOCTL_MODE_LIST_LESSEES => {
            if !is_master(card_id, token) {
                return Some(-(Errno::Eacces.as_i32() as i64));
            }
            let Ok(v) = crate::uarg::read_arg::<crate::DrmModeListLessees>(arg)
                else { return Some(-(Errno::Efault.as_i32() as i64)); };
            if v.pad != 0 {
                return Some(-(Errno::Einval.as_i32() as i64));
            }
            let out = crate::DrmModeListLessees { count_lessees: 0, ..v };
            if crate::uarg::write_arg(arg, out).is_err() {
                return Some(-(Errno::Efault.as_i32() as i64));
            }
            Some(0)
        }
        DRM_IOCTL_SET_CLIENT_CAP => Some(client_caps::set_client_cap(file, arg)),
        DRM_IOCTL_SET_MASTER => Some(set_master_owner(card_id, token)),
        DRM_IOCTL_DROP_MASTER => Some(drop_master_owner(card_id, token)),
        DRM_IOCTL_GET_MAGIC => {
            if !valid_user_range(arg, 4) {
                return Some(-(Errno::Efault.as_i32() as i64));
            }
            // SAFETY: arg..arg+4 was validated above; drm_auth is one u32.
            if crate::uarg::write_arg(arg, file_magic(file)).is_err() {
                return Some(-(Errno::Efault.as_i32() as i64));
            }
            Some(0)
        }
        DRM_IOCTL_AUTH_MAGIC => {
            if !valid_user_range(arg, 4) {
                return Some(-(Errno::Efault.as_i32() as i64));
            }
            if !is_master(card_id, token) {
                return Some(-(Errno::Eacces.as_i32() as i64));
            }
            let Ok(magic) = crate::uarg::read_arg::<u32>(arg)
                else { return Some(-(Errno::Efault.as_i32() as i64)) };
            if authorize_magic(card_id, magic) {
                Some(0)
            } else {
                Some(-(Errno::Einval.as_i32() as i64))
            }
        }
        DRM_IOCTL_MODE_ATOMIC => {
            if !is_master(card_id, token) {
                return Some(-(Errno::Eacces.as_i32() as i64));
            }
            if !client_cap_atomic(file) {
                return Some(-(Errno::Einval.as_i32() as i64));
            }
            match driver.as_ref() {
                Some(d) => Some(atomic_ioctl::handle(card_id, d, token, arg)),
                None => Some(-(Errno::Einval.as_i32() as i64)),
            }
        }
        DRM_IOCTL_MODE_CREATEPROPBLOB => Some(crate::atomic::create_blob(arg)),
        DRM_IOCTL_MODE_DESTROYPROPBLOB => Some(crate::atomic::destroy_blob(arg)),
        // ---- D5b-1 dumb buffers + ADDFB2 (offscreen; no scanout) ----
        DRM_IOCTL_MODE_CREATE_DUMB  => Some(crate::dumb::create_dumb(card_id, token, arg)),
        DRM_IOCTL_MODE_MAP_DUMB     => Some(crate::dumb::map_dumb(card_id, token, arg)),
        DRM_IOCTL_MODE_DESTROY_DUMB => Some(crate::dumb::destroy_dumb(card_id, token, arg)),
        DRM_IOCTL_MODE_ADDFB2       => Some(crate::dumb::addfb2_for_token(card_id, token, arg)),
        DRM_IOCTL_MODE_ADDFB        => Some(crate::dumb::addfb_for_token(card_id, token, arg)),
        DRM_IOCTL_MODE_CLOSEFB      => Some(crate::dumb::closefb(card_id, token, arg)),
        DRM_IOCTL_MODE_RMFB         => Some(crate::dumb::rmfb(card_id, token, arg)),
        // ---- D5b-2 SETCRTC / PAGE_FLIP (real scanout) ----
        // Token = the open file description, matching Linux's file-scoped
        // DRM master/KMS ownership. Card required (no GPU → set_crtc
        // honest-fails EINVAL).
        DRM_IOCTL_MODE_SETCRTC => {
            if !is_master(card_id, token) {
                return Some(-(Errno::Eacces.as_i32() as i64));
            }
            match driver.as_ref() {
                Some(d) => Some(crate::crtc::set_crtc(card_id, d, arg, token)),
                None    => Some(-(Errno::Einval.as_i32() as i64)),
            }
        }
        DRM_IOCTL_MODE_PAGE_FLIP => {
            if !is_master(card_id, token) {
                return Some(-(Errno::Eacces.as_i32() as i64));
            }
            match driver.as_ref() {
                Some(d) => Some(crate::crtc::page_flip(card_id, d, arg, token)),
                None    => Some(-(Errno::Einval.as_i32() as i64)),
            }
        }
        // ---- universal-plane commit + damage + property/gamma writes ----
        // All are master-only modeset ops (Linux DRM_MASTER). SETPLANE on the
        // primary drives the scanout; DIRTYFB re-flushes the on-screen fb.
        DRM_IOCTL_MODE_SETPLANE => {
            if !is_master(card_id, token) {
                return Some(-(Errno::Eacces.as_i32() as i64));
            }
            match driver.as_ref() {
                Some(d) => Some(crate::kms_ext::set_plane(card_id, d, arg, token)),
                None    => Some(-(Errno::Einval.as_i32() as i64)),
            }
        }
        DRM_IOCTL_MODE_DIRTYFB => {
            if !is_master(card_id, token) {
                return Some(-(Errno::Eacces.as_i32() as i64));
            }
            Some(crate::kms_ext::dirty_fb(card_id, arg))
        }
        DRM_IOCTL_MODE_CURSOR => {
            if !is_master(card_id, token) { return Some(-(Errno::Eacces.as_i32() as i64)); }
            match driver.as_ref() {
                Some(d) => Some(crate::kms_ext::cursor(card_id, d, token, arg)),
                None => Some(-(Errno::Einval.as_i32() as i64)),
            }
        }
        DRM_IOCTL_MODE_CURSOR2 => {
            if !is_master(card_id, token) { return Some(-(Errno::Eacces.as_i32() as i64)); }
            match driver.as_ref() {
                Some(d) => Some(crate::kms_ext::cursor2(card_id, d, token, arg)),
                None => Some(-(Errno::Einval.as_i32() as i64)),
            }
        }
        DRM_IOCTL_MODE_OBJ_SETPROPERTY => {
            if !is_master(card_id, token) {
                return Some(-(Errno::Eacces.as_i32() as i64));
            }
            Some(crate::kms_ext::obj_set_property(arg))
        }
        DRM_IOCTL_MODE_SETPROPERTY => {
            if !is_master(card_id, token) {
                return Some(-(Errno::Eacces.as_i32() as i64));
            }
            Some(crate::kms_ext::set_property(arg))
        }
        DRM_IOCTL_MODE_SETGAMMA => {
            if !is_master(card_id, token) {
                return Some(-(Errno::Eacces.as_i32() as i64));
            }
            match driver.as_ref() {
                Some(d) => Some(crate::kms_ext::set_gamma(d, arg)),
                None    => Some(-(Errno::Einval.as_i32() as i64)),
            }
        }
        // Reads (no master required).
        DRM_IOCTL_MODE_GETGAMMA => match driver.as_ref() {
            Some(d) => Some(crate::kms_ext::get_gamma(d, arg)),
            None    => Some(-(Errno::Einval.as_i32() as i64)),
        },
        DRM_IOCTL_MODE_GETFB => Some(crate::kms_ext::get_fb(card_id, arg)),
        DRM_IOCTL_GEM_CLOSE => Some(virtgpu::gem_close(driver, card_id, token, arg)),
        r if is_syncobj_ioctl(r) => Some(crate::syncobj::ioctl(crate::syncobj::Features::of(driver.as_ref()),
            crate::syncobj::Caller { card_id, token }, req, arg, user_size)),
        DRM_IOCTL_PRIME_HANDLE_TO_FD | DRM_IOCTL_PRIME_FD_TO_HANDLE => {
            Some(-(Errno::Einval.as_i32() as i64))
        }
        DRM_IOCTL_VIRTGPU_GETPARAM | DRM_IOCTL_VIRTGPU_GET_CAPS | DRM_IOCTL_VIRTGPU_CONTEXT_INIT
        | DRM_IOCTL_VIRTGPU_RESOURCE_CREATE | DRM_IOCTL_VIRTGPU_RESOURCE_INFO
        | DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB
        | DRM_IOCTL_VIRTGPU_EXECBUFFER | DRM_IOCTL_VIRTGPU_MAP => {
            Some(virtgpu::ioctl(driver, req, arg, card_id, token, user_size))
        }
        _ => Some(-(Errno::Enotty.as_i32() as i64)),
    }
}
