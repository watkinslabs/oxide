//! Who serves each `ntdll.so` name a Unix library imports. The bootstrap
//! image is first in the global lookup scope, so a name it exports binds
//! there; any other name binds to the attached `ntdll.so`, whose hosted
//! startup (Wine server connection, case tables, configuration directory)
//! never ran in this process. A library importing a name neither side can
//! serve is refused at load (`native_loader`), never left to reach the
//! Wine server path.

/// How one imported name is served.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Server {
    /// Forwarded to the NTDLL export of the same name (`names`).
    Forwarded,
    /// Implemented by the bootstrap image.
    Helper,
    /// `ntdll.so`'s own implementation, which reads only its arguments, the
    /// attached thread's TEB, the PEB the attachment records, the shared
    /// user data page or its own static defaults.
    Attached,
}

/// Names the bootstrap image implements: system threads, user-mode
/// callbacks, case-insensitive comparison.
pub const HELPERS: [&str; 4] = ["KeUserModeCallback", "PsCreateSystemThread", "PsTerminateSystemThread", "ntdll_wcsicmp"];

/// `ntdll.so` names safe on an attached thread (`Server::Attached`).
pub const ATTACHED: [&str; 12] = ["NtCurrentTeb", "NtGetTickCount", "RtlGetCurrentPeb", "RtlInitUnicodeString",
    "RtlSetLastWin32Error", "RtlUTF8ToUnicodeN", "__wine_dbg_get_channel_flags", "__wine_dbg_header",
    "__wine_dbg_output", "__wine_dbg_strdup", "ntdll_umbstowcs", "ntdll_wcstoumbs"];

/// The server of `name`, or `None` when this process cannot serve it.
/// # C: O(log names)
pub fn server(name: &str) -> Option<Server> {
    if super::names::forwarded(name) { return Some(Server::Forwarded); }
    if HELPERS.contains(&name) { return Some(Server::Helper); }
    if ATTACHED.contains(&name) { return Some(Server::Attached); }
    None
}

/// The imports of one library that `ntdll.so` defines and nothing here
/// serves, in import order. # C: O(imports × log names)
pub fn unserved<'a>(imports: impl IntoIterator<Item = &'a str>, ntdll_defines: impl Fn(&str) -> bool) -> Vec<&'a str> {
    imports.into_iter().filter(|name| ntdll_defines(name) && server(name).is_none()).collect()
}
