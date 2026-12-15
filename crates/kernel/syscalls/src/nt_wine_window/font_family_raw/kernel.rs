//! Kernel execution of the font-family ordinals against canonical owners.
use super::{Prefetch, Request};

/// Route one raw win32u font-family ordinal. # C: O(1) plus canonical owner cost
pub(crate) fn route(ordinal: u64, args: &[u64]) -> Option<u64> {
    if ordinal == super::ADD_FONT_MEM_RESOURCE_EX && args.first() == Some(&0) {
        const ERROR_INVALID_PARAMETER: u64 = 87;
        let _ = crate::nt_rtl::set_last_win32_error(ERROR_INVALID_PARAMETER);
        return Some(0);
    }
    super::route(ordinal, args, prefetch, snapshot, crate::nt_native_gdi::begin_query_in, immediate)
}

fn prefetch(needed: Prefetch) -> Option<u64> {
    match needed {
        Prefetch::None => None,
        Prefetch::Dword(pointer) => uaccess::get_user_u32(pointer).ok().map(u64::from),
        Prefetch::Qword(pointer) => uaccess::get_user_u64(pointer).ok(),
    }
}

fn snapshot(dc: u64) -> Option<(ipc::win32_gdi::Font, ipc::win32_gdi::FontSpace)> {
    crate::nt_gdi::font_snapshot_for_current(dc).map_err(|status| crate::nt_native_gdi::query_snapshot_refused(dc, status)).ok()
}

fn immediate(request: Request) -> u64 {
    match request {
        // A realization of the installed font set links no child font.
        Request::FontIsLinked => 0,
        Request::RasterizerCaps { status } => {
            let bytes = super::rasterizer_status(crate::nt_native_gdi::has_font_backend());
            u64::from(status != 0 && uaccess::copy_to_user(status, &bytes).is_ok())
        }
        // The amount is scaled by the horizontal viewport/window extent
        // proportion the context's record holds.
        Request::Justify { dc, extra, breaks } => {
            let Ok(dc) = u32::try_from(dc) else { return 0; };
            u64::from(crate::nt_gdi::dc_state::with_dc_page(dc, |state| {
                let page = state.page_attr(dc)?;
                let split = super::justification(extra, breaks, page.vport_ext.cx, page.wnd_ext.cx).ok_or(ipc::win32_gdi::GdiError::InvalidDimensions)?;
                state.set_justification(dc, split)
            }).is_ok())
        }
        Request::Query(_) => 0,
    }
}
