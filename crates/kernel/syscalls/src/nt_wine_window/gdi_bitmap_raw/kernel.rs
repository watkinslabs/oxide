//! Usercopy and owner calls for the bitmap, blit, pixel and palette ordinals.
//! Module manifest: `objects.rs` owns creation and palette entry transfer;
//! `raster.rs` owns the blits, pixels and device-independent transfers;
//! `blit_trace.rs` owns the bounded `debug-wintrace` record of the
//! off-screen surface calls (compatible bitmap, select, blit).
use super::{Operation, decode};
#[path = "kernel/memory_dc.rs"]
mod memory_dc;
#[path = "kernel/objects.rs"]
mod objects;
#[path = "kernel/raster.rs"]
mod raster;
#[path = "kernel/dib.rs"]
mod dib;
pub(crate) use dib::read_dib_pattern;
#[path = "kernel/blit_trace.rs"]
mod blit_trace;

/// Handle-returning calls answer NULL on failure and boolean ones zero; no
/// status code reaches a Windows caller. The argument array already holds the
/// whole logical list. # C: owner cost plus bounded usercopy
pub(crate) fn descriptor(ordinal: u64, args: &[u64]) -> Option<u64> {
    let operation = decode(ordinal, args)?;
    let result = dispatch(operation);
    blit_trace::record(&operation, result);
    Some(result)
}

fn dispatch(operation: Operation) -> u64 {
    match operation {
        Operation::CreateDcFromMemory { descriptor } => memory_dc::create(descriptor),
        Operation::DestroyDcFromMemory { descriptor } => memory_dc::destroy(descriptor),
        Operation::CreateCompatibleBitmap { .. } | Operation::CreateHatchBrush { .. }
        | Operation::CreatePalette { .. } | Operation::CreateHalftonePalette
        | Operation::SelectBitmap { .. } | Operation::SelectPalette { .. }
        | Operation::RealizePalette { .. } | Operation::UnrealizeObject { .. }
        | Operation::DoPalette { .. } | Operation::ResizePalette { .. }
        | Operation::GetNearestColor { .. } | Operation::GetNearestPaletteIndex { .. }
        | Operation::GetSystemPaletteUse | Operation::SetSystemPaletteUse { .. }
        | Operation::UpdateColors { .. } | Operation::GetBitmapBits { .. }
        | Operation::SetBitmapBits { .. } | Operation::GetBitmapDimension { .. }
        | Operation::SetBitmapDimension { .. } | Operation::IcmBrushInfo { .. }
        | Operation::DrawStream | Operation::SetMagicColors => objects::dispatch(operation),
        Operation::CreateDibSection { .. } | Operation::CreateDibitmap { .. }
        | Operation::CreateDibBrush { .. } | Operation::GetDiBits { .. }
        | Operation::SetDiBits { .. } | Operation::SetDiBitsToDevice { .. } | Operation::StretchDiBits { .. } => dib::dispatch(operation),
        _ => raster::dispatch(operation),
    }
}
