//! Frame material behind a top level's extended-frame band (`31gd§Extended
//! frame`). Inside the band the window's pixels are composed over the frame
//! the desktop draws, as premultiplied source-over: alpha zero, which is what
//! GDI drawing leaves, adds the window's colour to the frame, so GDI black
//! shows the frame and an opaque pixel shows itself. Outside the band every
//! pixel is opaque, whatever alpha it carries.
use syscall::nt_compositor::extended_frame::ExtendedFrame;

/// The desktop's header-bar colour for a focused window (XRGB).
pub(crate) const ACTIVE_MATERIAL: u32 = 0x00ff_ffff;
/// The desktop's header-bar colour for an unfocused window (XRGB).
pub(crate) const INACTIVE_MATERIAL: u32 = 0x00fa_fafb;

/// Frame material for a window's focus state. # C: O(1)
pub(crate) const fn material(active: bool) -> u32 { if active { ACTIVE_MATERIAL } else { INACTIVE_MATERIAL } }

/// One premultiplied ARGB pixel over opaque material, as an opaque XRGB
/// pixel; each channel saturates. # C: O(1)
pub(crate) fn over(pixel: u32, material: u32) -> u32 {
    let clear = 255 - (pixel >> 24);
    let mut out = 0;
    for shift in [0, 8, 16] {
        let channel = ((pixel >> shift) & 255) + (((material >> shift) & 255) * clear + 127) / 255;
        out |= channel.min(255) << shift;
    }
    out
}

/// What the display shows for surface pixel (x, y) of a `width` x `height`
/// surface. # C: O(1)
pub(crate) fn shown(band: ExtendedFrame, material: u32, x: u32, y: u32, width: u32, height: u32, pixel: u32) -> u32 {
    if band.covers(x, y, width, height) { over(pixel, material) } else { pixel }
}

#[cfg(test)]
#[path = "tests/frame_material.rs"]
mod tests;
