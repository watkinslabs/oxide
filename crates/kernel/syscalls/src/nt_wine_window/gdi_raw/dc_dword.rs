//! NtGdiGetAndSetDCDword methods: which DC field each method names and how
//! its previous value is reported (`31fk§8`).

/// Mapping mode (the only method numbered as on Windows).
pub(crate) const SET_MAP_MODE: u32 = 8;
pub(crate) const SET_DC_BRUSH_COLOR: u32 = 103;
pub(crate) const SET_DC_PEN_COLOR: u32 = 104;
pub(crate) const SET_GRAPHICS_MODE: u32 = 105;
pub(crate) const SET_ROP2: u32 = 106;

/// One method's field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Method { MapMode, BkColor, BkMode, TextColor, DcBrushColor, DcPenColor, GraphicsMode, Rop2, TextAlign }

/// The field `method` sets; `None` for a method no DC field answers, which
/// fails with nothing changed. # C: O(1)
pub(crate) const fn method(method: u32) -> Option<Method> {
    Some(match method {
        SET_MAP_MODE => Method::MapMode,
        super::SET_BK_COLOR => Method::BkColor,
        super::SET_BK_MODE => Method::BkMode,
        super::SET_TEXT_COLOR => Method::TextColor,
        SET_DC_BRUSH_COLOR => Method::DcBrushColor,
        SET_DC_PEN_COLOR => Method::DcPenColor,
        SET_GRAPHICS_MODE => Method::GraphicsMode,
        SET_ROP2 => Method::Rop2,
        super::SET_TEXT_ALIGN => Method::TextAlign,
        _ => return None,
    })
}

#[cfg(test)]
#[path = "tests/dc_dword.rs"]
mod tests;
