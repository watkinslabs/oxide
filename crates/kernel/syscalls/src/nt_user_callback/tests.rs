use super::*;

/// The client table's order, from its first entry: the ids are positions in it.
const TABLE: &[&str] = &["CallDispatchCallback", "CallEnumDisplayMonitor", "CallSendAsyncCallback", "CallWinEventHook",
    "CallWinProc", "CallWindowsHook", "CopyImage", "DrawNonClientButton", "DrawScrollBar", "DrawText",
    "FreeCachedClipboardData", "ImmProcessKey", "ImmTranslateMessage", "InitBuiltinClasses", "LoadDriver", "LoadImage",
    "LoadSysMenu", "PostDDEMessage", "RenderSynthesizedFormat"];

fn id(name: &str) -> u32 { TABLE.iter().position(|entry| *entry == name).unwrap() as u32 }

#[test]
fn every_issued_id_is_its_position_in_the_client_table() {
    assert_eq!(NT_USER_CALL_ENUM_DISPLAY_MONITOR, id("CallEnumDisplayMonitor"));
    assert_eq!(NT_USER_CALL_WIN_EVENT_HOOK, id("CallWinEventHook"));
    assert_eq!(NT_USER_CALL_WIN_PROC, id("CallWinProc"));
    assert_eq!(NT_USER_CALL_WINDOWS_HOOK, id("CallWindowsHook"));
    assert_eq!(NT_USER_DRAW_SCROLL_BAR, id("DrawScrollBar"));
    assert_eq!(NT_USER_INIT_BUILTIN_CLASSES, id("InitBuiltinClasses"));
    assert_eq!(NT_USER_COPY_IMAGE, id("CopyImage"));
    assert_eq!(NT_USER_LOAD_IMAGE, id("LoadImage"));
    assert_eq!(NT_USER_FREE_CACHED_CLIPBOARD_DATA, id("FreeCachedClipboardData"));
    assert_eq!(NT_USER_RENDER_SYNTHESIZED_FORMAT, id("RenderSynthesizedFormat"));
}
