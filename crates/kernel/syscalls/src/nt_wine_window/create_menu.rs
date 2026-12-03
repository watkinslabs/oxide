//! Effective-child classification and what a creation `hMenu` word means.

/// POPUP wins over CHILD, matching the frozen effective-child rule. The
/// canonical window owner decides it; this is the shim's name for that call.
/// # C: O(1)
pub(crate) const fn is_effective_child(style: u32) -> bool { ipc::win32_window::is_effective_child(style) }

/// HWND_MESSAGE as the 64-bit parent argument carries it.
pub(crate) const HWND_MESSAGE: u64 = (-3i64) as u64;

/// Last error of a child creation that names no parent.
pub(crate) const ERROR_TLW_WITH_WSCHILD: u32 = 1406;

/// What a creation's parent argument makes of the new window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateParent {
    Child(u64), TopLevel { owner: u64 }, MessageOnly,
    /// An effective child with a null parent: the creation fails with
    /// `ERROR_TLW_WITH_WSCHILD` before any window exists.
    ChildWithoutParent,
}

/// HWND_MESSAGE, or a child of the message-only top window named directly,
/// makes a message-only window; a child needs a parent; otherwise a child is
/// parented and any other window is owned by the window it names. # C: O(1)
pub(crate) fn classify_parent(style: u32, parent: u64, message_root: Option<u64>) -> CreateParent {
    let child = is_effective_child(style);
    if parent == HWND_MESSAGE || child && parent != 0 && Some(parent) == message_root { return CreateParent::MessageOnly; }
    if child && parent == 0 { return CreateParent::ChildWithoutParent; }
    if child { CreateParent::Child(parent) } else { CreateParent::TopLevel { owner: parent } }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateMenuValue {
    None,
    ChildControlId(u64),
    MenuHandle(u64),
}

/// A child hMenu is a pointer-width control ID, never an HMENU to validate.
/// # C: O(1)
pub(crate) const fn classify_create_menu(style: u32, value: u64) -> CreateMenuValue {
    if value == 0 { CreateMenuValue::None }
    else if is_effective_child(style) { CreateMenuValue::ChildControlId(value) }
    else { CreateMenuValue::MenuHandle(value) }
}

#[cfg(test)]
#[path = "create_menu/tests.rs"]
mod tests;
