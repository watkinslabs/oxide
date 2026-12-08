//! Pure projection of existing text-owner attributes into raw DWORD query results.
use ipc::win32_gdi::TextAttributes;
const GET_BACKGROUND_COLOR:u32=1;
const GET_BACKGROUND_MODE:u32=2;
const GET_TEXT_COLOR:u32=9;

/// Query only represented text attributes; colours answer the COLORREF as set. # C: O(1)
pub(crate) fn dc_query_value(method:u32,attributes:TextAttributes)->Option<u32> {
    match method {
        GET_BACKGROUND_COLOR=>Some(attributes.background),
        GET_BACKGROUND_MODE=>Some(attributes.background_mode),
        GET_TEXT_COLOR=>Some(attributes.foreground),
        _=>None,
    }
}
