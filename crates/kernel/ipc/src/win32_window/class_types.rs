//! The registered class record, its menu name, the description the
//! class-information query reports, and the registration a caller hands over.
use super::{WindowExtra};
use alloc::vec::Vec;
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowClass { pub name: Vec<u16>, pub wndproc: u64, pub unicode: bool, pub atom: u16, pub cb_wnd_extra: u32, pub style: u32,
    /// Length of an activation-context version prefix ("6.0.0.0!") on
    /// `name`; the class answers the name after it.
    pub name_offset: usize,
    /// The atom the class reports (RegisterClass, GCW_ATOM, GetClassInfo):
    /// the unprefixed name's, or `atom` when there is no prefix.
    pub info_atom: u16,
    /// A local class answers only the module that registered it; a class
    /// registered with CS_GLOBALCLASS, or by a builtin registration, answers
    /// every module of the process.
    pub local: bool,
    /// Raw WNDCLASSEX hbrBackground: a brush handle, or a system colour index plus one.
    pub background: u64,
    /// WNDCLASSEX hCursor. The default window procedure answers WM_SETCURSOR
    /// over HTCLIENT with it, and a class registered without one declines.
    pub cursor: u64,
    pub icon: u64, pub icon_sm: u64, pub module: u64,
    /// Small icon the class derived from `icon` because none was registered:
    /// the class owns it, reports it wherever `icon_sm` is zero, and the
    /// caller destroys it when it is replaced or the class goes.
    pub icon_internal: u64,
    /// The client's own menu-name handle, exactly the value the registration
    /// handed over: an opaque client pointer, or an integer resource id, which
    /// is a value below 0x10000. It is never dereferenced here; window
    /// creation reads it back and the client loads its own menu from it.
    pub menu_name: u64,
    /// cbClsExtra bytes, shared by every window of the class.
    pub extra: WindowExtra }

/// Everything the class-information query reports back about one registered
/// class, in WNDCLASSEXW terms.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ClassDescription { pub atom: u16, pub style: u32, pub cb_wnd_extra: u32, pub cb_cls_extra: usize,
    pub background: u64, pub cursor: u64, pub icon: u64, pub icon_sm: u64, pub module: u64,
    pub menu_name: u64 }

/// One WNDCLASSEXW registration. The telescoping helpers below fill the
/// fields a caller does not carry.
pub struct ClassRegistration<'a> { pub name: &'a [u16], pub wndproc: u64, pub cb_cls_extra: i32, pub cb_wnd_extra: i32,
    pub unicode: bool, pub style: u32, pub background: u64, pub cursor: u64, pub icon: u64, pub icon_sm: u64, pub module: u64,
    pub menu_name: u64,
    /// Small icon derived from `icon` when `icon_sm` is zero; zero otherwise.
    pub icon_internal: u64,
    /// A builtin registration is global whatever its style says.
    pub builtin: bool,
    /// Version-prefix length of `name` and the unprefixed name's atom (zero:
    /// no prefix).
    pub name_offset: usize, pub info_atom: u16,
    /// The user-atom-table atom issued for a string name; an integral name
    /// ("#32770") is its own atom and carries zero here.
    pub atom: u16 }

/// The icon a class's small icon is derived from: its large icon, when no
/// small one was given. Zero derives nothing. # C: O(1)
pub const fn small_icon_source(icon: u64, icon_sm: u64) -> u64 { if icon_sm == 0 { icon } else { 0 } }

impl WindowClass {
    /// The small icon the class reports: the registered one, else the one
    /// derived from its large icon. # C: O(1)
    pub const fn reported_icon_sm(&self) -> u64 { if self.icon_sm != 0 { self.icon_sm } else { self.icon_internal } }
}

impl<'a> ClassRegistration<'a> {
    /// # C: O(1)
    pub const fn new(name: &'a [u16], wndproc: u64) -> Self {
        Self { name, wndproc, cb_cls_extra: 0, cb_wnd_extra: 0, unicode: true, style: 0, background: 0,
            cursor: 0, icon: 0, icon_sm: 0, module: 0, menu_name: 0, icon_internal: 0,
            builtin: false, name_offset: 0, info_atom: 0, atom: 0 }
    }
}
