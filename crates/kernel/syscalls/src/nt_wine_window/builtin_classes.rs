//! Builtin window classes (Button, Edit, Static, ...). The reference registers
//! them from win32u once per process with procedures taken from the client
//! procedure arrays user32 publishes; applications never register them.
use ipc::win32_window::{IDC_ARROW, IDC_IBEAM};
pub(crate) const CS_VREDRAW: u32 = 0x0001;
pub(crate) const CS_HREDRAW: u32 = 0x0002;
pub(crate) const CS_DBLCLKS: u32 = 0x0008;
pub(crate) const CS_PARENTDC: u32 = 0x0080;
pub(crate) const CS_SAVEBITS: u32 = 0x0800;
pub(crate) const CS_DROPSHADOW: u32 = 0x0002_0000;
const COLOR_BACKGROUND: u64 = 1;
const COLOR_MENU: u64 = 4;
const COLOR_APPWORKSPACE: u64 = 12;
const DLGWINDOWEXTRA: i32 = 30;
const POINTER: i32 = 8;
const HANDLE: i32 = 8;
/// DWORD magic plus six 32-bit scroll fields.
const SCROLL_BAR_WIN_DATA: i32 = 4 + 6 * 4;
/// Client procedure array indices (`NTUSER_WNDPROC_*`).
pub(crate) const PROC_SCROLLBAR: usize = 0;
pub(crate) const PROC_MESSAGE: usize = 1;
pub(crate) const PROC_MENU: usize = 2;
pub(crate) const PROC_DESKTOP: usize = 3;
pub(crate) const PROC_ICONTITLE: usize = 5;
pub(crate) const PROC_BUTTON: usize = 7;
pub(crate) const PROC_COMBO: usize = 8;
pub(crate) const PROC_COMBOLBOX: usize = 9;
pub(crate) const PROC_DIALOG: usize = 10;
pub(crate) const PROC_EDIT: usize = 11;
pub(crate) const PROC_LISTBOX: usize = 12;
pub(crate) const PROC_MDICLIENT: usize = 13;
pub(crate) const PROC_STATIC: usize = 14;
pub(crate) const PROC_IME: usize = 15;
#[cfg(test)]
pub(crate) const PROC_COUNT: usize = 17;
pub(crate) const PROC_ENTRY_BYTES: u64 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Builtin { pub name: &'static str, pub style: u32, pub extra: i32, pub brush: u64, pub proc_index: usize,
    /// OEM cursor resource the class loads shared at registration; zero
    /// loads none.
    pub cursor: u32 }
/// No class cursor.
const NO_CURSOR: u32 = 0;

/// Reference order; the 64-bit Edit carries a pointer-sized extra. # C: O(1)
pub(crate) const BUILTINS: [Builtin; 14] = [
    Builtin { name: "Button", style: CS_DBLCLKS | CS_VREDRAW | CS_HREDRAW | CS_PARENTDC, extra: 4 + 2 * HANDLE, brush: 0, proc_index: PROC_BUTTON, cursor: IDC_ARROW },
    Builtin { name: "ComboBox", style: CS_PARENTDC | CS_DBLCLKS | CS_HREDRAW | CS_VREDRAW, extra: POINTER, brush: 0, proc_index: PROC_COMBO, cursor: IDC_ARROW },
    Builtin { name: "ComboLBox", style: CS_DBLCLKS | CS_SAVEBITS, extra: POINTER, brush: 0, proc_index: PROC_COMBOLBOX, cursor: IDC_ARROW },
    Builtin { name: "#32770", style: CS_SAVEBITS | CS_DBLCLKS, extra: DLGWINDOWEXTRA, brush: 0, proc_index: PROC_DIALOG, cursor: IDC_ARROW },
    Builtin { name: "#32772", style: 0, extra: 0, brush: 0, proc_index: PROC_ICONTITLE, cursor: IDC_ARROW },
    Builtin { name: "IME", style: 0, extra: 2 * POINTER, brush: 0, proc_index: PROC_IME, cursor: IDC_ARROW },
    Builtin { name: "ListBox", style: CS_DBLCLKS, extra: POINTER, brush: 0, proc_index: PROC_LISTBOX, cursor: IDC_ARROW },
    Builtin { name: "#32768", style: CS_DROPSHADOW | CS_SAVEBITS | CS_DBLCLKS, extra: HANDLE, brush: COLOR_MENU + 1, proc_index: PROC_MENU, cursor: IDC_ARROW },
    Builtin { name: "MDIClient", style: 0, extra: 2 * POINTER, brush: COLOR_APPWORKSPACE + 1, proc_index: PROC_MDICLIENT, cursor: IDC_ARROW },
    Builtin { name: "ScrollBar", style: CS_DBLCLKS | CS_VREDRAW | CS_HREDRAW | CS_PARENTDC, extra: SCROLL_BAR_WIN_DATA, brush: 0, proc_index: PROC_SCROLLBAR, cursor: IDC_ARROW },
    Builtin { name: "Static", style: CS_DBLCLKS | CS_PARENTDC, extra: 2 * HANDLE, brush: 0, proc_index: PROC_STATIC, cursor: IDC_ARROW },
    Builtin { name: "Edit", style: CS_DBLCLKS | CS_PARENTDC, extra: POINTER, brush: 0, proc_index: PROC_EDIT, cursor: IDC_IBEAM },
    // The desktop process creates the desktop window and the message-only
    // top window with these (`31fl§6`).
    Builtin { name: "Message", style: 0, extra: 0, brush: 0, proc_index: PROC_MESSAGE, cursor: NO_CURSOR },
    Builtin { name: "#32769", style: CS_DBLCLKS, extra: 0, brush: COLOR_BACKGROUND + 1, proc_index: PROC_DESKTOP, cursor: NO_CURSOR },
];

/// Every `BUILTINS` entry, one bit each.
pub(crate) const ALL_BUILTINS: u32 = (1 << BUILTINS.len()) - 1;

/// The classes registered when user32 publishes its procedure arrays, before
/// any desktop window is resolved: the desktop class and the message-only
/// window class, so either can be looked up and created by a process that
/// has not resolved its desktop window. The rest wait for that.
/// # C: O(builtins)
pub(crate) const fn desktop_builtins() -> u32 {
    let mut mask = 0;
    let mut index = 0;
    while index < BUILTINS.len() {
        let proc_index = BUILTINS[index].proc_index;
        if proc_index == PROC_DESKTOP || proc_index == PROC_MESSAGE { mask |= 1 << index; }
        index += 1;
    }
    mask
}

/// Register every builtin whose procedure the array provides; `procedure`
/// reads one array entry, `cursor` loads one shared OEM cursor, `register`
/// admits one class. A cursor that will not load still registers its class:
/// the reference destroys the cursor when registration fails, never the
/// reverse. Returns how many were registered. # C: O(builtins)
#[cfg(test)]
pub(crate) fn register_all(mut procedure: impl FnMut(usize) -> Option<u64>, mut cursor: impl FnMut(u32) -> Option<u64>,
    mut register: impl FnMut(&Builtin, u64, u64) -> bool) -> usize {
    register_reporting(ALL_BUILTINS, &mut procedure, &mut cursor, &mut register, &mut |_| {})
}

/// The same registration over the entries `which` names (bit per entry),
/// reporting the name of every builtin it could not register. A skipped class
/// is invisible in the count, and a window of it can never be created
/// afterwards. # C: O(builtins)
pub(crate) fn register_reporting(which: u32, procedure: &mut impl FnMut(usize) -> Option<u64>, cursor: &mut impl FnMut(u32) -> Option<u64>,
    register: &mut impl FnMut(&Builtin, u64, u64) -> bool, skipped: &mut impl FnMut(&'static str)) -> usize {
    let mut registered = 0;
    for (index, builtin) in BUILTINS.iter().enumerate() {
        if which & (1 << index) == 0 { continue; }
        let Some(wndproc) = procedure(builtin.proc_index).filter(|proc| *proc != 0) else { skipped(builtin.name); continue; };
        let class_cursor = if builtin.cursor == NO_CURSOR { 0 } else { cursor(builtin.cursor).unwrap_or(0) };
        if register(builtin, wndproc, class_cursor) { registered += 1; } else { skipped(builtin.name); }
    }
    registered
}

/// The builtin class a window's function identity makes its real class
/// (`RealGetWindowClass`); None for no identity, or one naming a procedure
/// with no class of its own. # C: O(builtins)
pub(crate) fn real_class_name(fnid: u16) -> Option<&'static str> {
    let index = ipc::win32_window::fnid_proc_index(fnid)?;
    BUILTINS.iter().find(|builtin| builtin.proc_index == index).map(|builtin| builtin.name)
}

/// UTF-16 units a class-name reply may copy into a buffer of `maximum`
/// bytes, the terminator excluded; None when the buffer cannot hold one unit
/// beside it. # C: O(1)
pub(crate) const fn class_name_capacity(maximum: u16) -> Option<usize> {
    const UNIT: u16 = 2;
    if maximum <= UNIT { None } else { Some((maximum / UNIT) as usize - 1) }
}

/// The desktop window class and the message-only window class: the two a
/// class query may name before the desktop window exists.
const DESKTOP_CLASS: &str = "#32769";
const MESSAGE_CLASS: &str = "Message";

/// Whether a class-information query first resolves the desktop window, which
/// is where the builtin classes are registered: every query except one naming
/// the desktop or message class by string. An atom (`None`) names no string.
/// # C: O(name)
pub(crate) fn query_resolves_desktop(name: Option<&[u16]>) -> bool {
    let same = |class: &str, name: &[u16]| class.len() == name.len()
        && class.bytes().zip(name).all(|(byte, unit)| u8::try_from(*unit).is_ok_and(|unit| unit.eq_ignore_ascii_case(&byte)));
    name.is_none_or(|name| !same(DESKTOP_CLASS, name) && !same(MESSAGE_CLASS, name))
}

#[cfg(target_os = "oxide-kernel")]
#[path = "builtin_classes/kernel.rs"]
pub(crate) mod kernel;
#[cfg(test)]
#[path = "tests/builtin_classes.rs"]
mod tests;
