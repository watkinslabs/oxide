//! Process-scoped access to the device-context state services.
//!
//! Every entry point takes the client lifetime gate, resolves the calling
//! process's GDI owner and hands the canonical state to one closure. No state
//! decision is taken here: the owner owns them all.
use super::*;
use ipc::win32_gdi::{GdiError, GdiManager, PageAttr, SavedDrawing, TextAttributes};
use syscall::nt_gdi_client::{dc as field, DC_ATTR_SIZE};
use ipc::win32_gdi::{DcKind, EmfPrimitive};
use super::client::{ClientBinding, ClientError};

/// Run one operation against the calling process's GDI object owner.
/// # C: O(processes) plus the operation
pub(crate) fn with_state<R>(operation: impl FnOnce(&mut GdiManager) -> Result<R, GdiError>) -> Result<R, GdiError> {
    let _gate = lifecycle::ClientGate::acquire_current().map_err(|_| GdiError::NoSuchObject)?;
    let current = sched::live::current().ok_or(GdiError::NoSuchObject)?;
    let mut entries = GDI.lock();
    let entry = entries.iter_mut()
        .find(|entry| entry.group.ptr_eq(&Arc::downgrade(&current.thread_group)))
        .ok_or(GdiError::NoSuchObject)?;
    operation(&mut entry.state)
}

/// Run one operation on device context `dc` against its client-visible
/// fields: a context with a client record has them imported from it first
/// and the fields the operation changed written back after, so the record
/// stays their one store (`31fk§8`); a context without one keeps them in the
/// owner. # C: O(processes) plus the operation plus two record copies
pub(crate) fn with_dc_page<R>(dc: u32, operation: impl FnOnce(&mut GdiManager) -> Result<R, GdiError>) -> Result<R, GdiError> {
    let gate = lifecycle::ClientGate::acquire_current().map_err(|_| GdiError::NoSuchObject)?;
    with_dc_page_locked(&gate, dc, operation)
}

/// Import and publish the page while the caller already owns the lifetime gate.
/// # C: O(processes + DCs)
pub(super) fn with_dc_page_locked<R>(gate:&lifecycle::ClientGate, dc:u32,
    operation:impl FnOnce(&mut GdiManager)->Result<R,GdiError>) -> Result<R,GdiError> {
    with_dc_record(gate, dc, |state, _| operation(state), |_, _, _| Ok(()))
}

/// Capture client fields from the same read as the coordinate page.
/// # C: O(processes + DCs + path points + clip rectangles)
pub(crate) fn save_dc(dc: u32) -> Result<u32, GdiError> {
    let gate = lifecycle::ClientGate::acquire_current().map_err(|_| GdiError::NoSuchObject)?;
    with_dc_record(&gate, dc, |state, bytes| {
        state.save_dc_with_drawing(dc, bytes.map(SavedDrawing::capture))
    }, |_, _, _| Ok(()))
}

/// Restore one level, publishing changed user fields outside the state lock.
/// # C: O(processes + DCs + discarded levels)
pub(crate) fn restore_dc(dc: u32, level: i32) -> Result<(), GdiError> {
    let gate = lifecycle::ClientGate::acquire_current().map_err(|_| GdiError::NoSuchObject)?;
    with_dc_record(&gate, dc, |state, _| state.restore_dc_with_drawing(dc, level),
        |binding, bytes, drawing| {
            if let Some(drawing) = drawing {
                for (offset, value) in drawing.changes(bytes) {
                    binding.write_attr_field(dc, offset, value)?;
                }
            }
            Ok(())
        }).map(|_| ())
}

/// Ordinary surfaces continue through raster admission. A recording DC has
/// no pixel store. The live handle and client record are validated together.
/// # C: O(processes + DCs) plus amortized path insertion
pub(crate) fn record_emf(handle: u64, op: EmfPrimitive) -> Option<bool> {
    let dc = u32::try_from(handle).ok()?;
    if DcKind::of_handle(dc) != Some(DcKind::EnhMetafile) { return None; }
    let Ok(gate) = lifecycle::ClientGate::acquire_current() else { return Some(false); };
    let result = with_dc_record(&gate, dc,
        |state, bytes| state.record_emf(dc, op, bytes.ok_or(GdiError::NoSuchObject)?),
        |binding, _, bounds| {
            if let Some(r) = bounds {
                let mut data = [0; 16];
                for (dst, value) in data.chunks_exact_mut(4).zip([r.left, r.top, r.right, r.bottom]) {
                    dst.copy_from_slice(&value.to_le_bytes());
                }
                binding.write_attr_field(dc, field::EMF_BOUNDS, &data)?;
            }
            if let EmfPrimitive::LineTo(p) = op {
                let mut data = [0; 8];
                data[..4].copy_from_slice(&p.x.to_le_bytes());
                data[4..].copy_from_slice(&p.y.to_le_bytes());
                binding.write_attr_field(dc, field::CUR_POS, &data)?;
            }
            Ok(())
        });
    Some(result.is_ok())
}

fn with_dc_record<R>(_gate: &lifecycle::ClientGate, dc: u32,
    operation: impl FnOnce(&mut GdiManager, Option<&[u8; DC_ATTR_SIZE]>) -> Result<R, GdiError>,
    publish: impl FnOnce(ClientBinding, &[u8; DC_ATTR_SIZE], &R) -> Result<(), ClientError>,
) -> Result<R, GdiError> {
    let current = sched::live::current().ok_or(GdiError::NoSuchObject)?;
    let group = Arc::downgrade(&current.thread_group);
    let binding = GDI.lock().iter().find(|entry| entry.group.ptr_eq(&group)).ok_or(GdiError::NoSuchObject)?.client;
    // A handle with no record of its own (not projected, or not a DC) runs
    // on the owner's fields; the operation itself rejects a non-DC handle.
    let record = binding.and_then(|binding| binding.read_attr(dc).ok().map(|bytes| (binding, PageAttr::decode(&bytes), bytes)));
    let (result, after, after_text) = {
        let mut entries = GDI.lock();
        let entry = entries.iter_mut().find(|entry| entry.group.ptr_eq(&group)).ok_or(GdiError::NoSuchObject)?;
        if let Some((_, before, bytes)) = &record {
            entry.state.load_page(dc, *before)?;
            let text = syscall::nt_gdi_client::decode_mapped_text(bytes, dc).map_err(|_| GdiError::InvalidDimensions)?;
            entry.state.load_text_attributes(dc, TextAttributes {
                foreground: text.foreground, background: text.background, alignment: text.alignment,
                background_mode: text.background_mode, current_position: text.current_position,
            })?;
        }
        let result = operation(&mut entry.state, record.as_ref().map(|(_, _, bytes)| bytes));
        (result, entry.state.page_attr(dc).ok(), entry.state.text_state(dc).ok().map(|state| state.attributes))
    };
    if let (Some((binding, before, bytes)), Some(after), Some(after_text)) = (record, after, after_text) {
        for (offset, value) in after.changes(&before) { binding.write_attr_field(dc, offset, &value).map_err(|_| GdiError::NoSuchObject)?; }
        if result.is_ok() {
            let before_text = syscall::nt_gdi_client::decode_mapped_text(&bytes, dc).map_err(|_| GdiError::InvalidDimensions)?;
            if after_text.current_position != before_text.current_position {
                let mut encoded = [0u8; 8];
                encoded[..4].copy_from_slice(&(after_text.current_position.0 as u32).to_le_bytes());
                encoded[4..].copy_from_slice(&(after_text.current_position.1 as u32).to_le_bytes());
                binding.write_attr_field(dc, syscall::nt_gdi_client::dc::CUR_POS, &encoded).map_err(|_| GdiError::NoSuchObject)?;
            }
        }
        if let Ok(value) = &result {
            publish(binding, &bytes, value).map_err(|_| GdiError::NoSuchObject)?;
        }
    }
    result
}

/// The device geometry the mapping modes read, taken from the same capability
/// table the device-capability ordinal answers from. # C: O(monitors)
pub(crate) fn device_geometry() -> ipc::win32_gdi::DeviceGeometry {
    use crate::nt_wine_window::device_caps;
    let device = device_caps::kernel::current_device();
    ipc::win32_gdi::DeviceGeometry {
        res: ipc::win32_gdi::Size { cx: device_caps::caps(device_caps::HORZRES, device),
            cy: device_caps::caps(device_caps::VERTRES, device) },
        size: ipc::win32_gdi::Size { cx: device_caps::caps(device_caps::HORZSIZE, device),
            cy: device_caps::caps(device_caps::VERTSIZE, device) },
    }
}
