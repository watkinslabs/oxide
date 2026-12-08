//! Canonical class registration, lookup and class-bound window creation.
use super::*;

/// First string atom; every value below it is an integral atom (`MAXINTATOM`).
pub const MIN_STRING_ATOM: u16 = 0xc000;
/// The desktop window class, `#32769`.
pub const DESKTOP_CLASS_ATOM: u16 = 32769;

/// The atom an integral class name ("#" then decimal digits, below
/// `MIN_STRING_ATOM`) denotes; zero and out-of-range values denote none.
/// # C: O(name)
pub fn integral_atom(name: &[u16]) -> Option<u16> {
    let (&first, digits) = name.split_first()?;
    if first != u16::from(b'#') || digits.is_empty() { return None; }
    let mut value: u32 = 0;
    for &unit in digits {
        let digit = unit.checked_sub(u16::from(b'0')).filter(|digit| *digit <= 9)?;
        value = value * 10 + u32::from(digit);
        if value >= u32::from(MIN_STRING_ATOM) { return None; }
    }
    u16::try_from(value).ok().filter(|atom| *atom != 0)
}
/// The atom a window search by class name looks for: an integral name is its
/// own atom, any other the user atom table's atom for exactly that name.
/// # C: O(name) plus the table lookup
pub fn search_atom(name: &[u16], table: impl FnOnce(&[u16]) -> Option<u16>) -> Option<u16> {
    integral_atom(name).or_else(|| table(name))
}
/// The atom a versioned class reports, its base name's: an integral base
/// name ("#1234") is its own atom, any other takes a table reference.
/// # C: O(name) plus the table insert
pub fn base_atom(base: &[u16], add: impl FnOnce(&[u16]) -> Option<u16>) -> Option<u16> {
    integral_atom(base).or_else(|| add(base))
}
impl WindowManager {
    /// Register one process-local window class and retain its procedure. # C: O(N_classes)
    pub fn register_class(&mut self, name: &[u16], wndproc: u64) -> Result<u16, WindowError> {
        self.register_class_with_extra(name, wndproc, 0)
    }
    /// Retain the admitted per-window allocation size on the canonical class. # C: O(N_classes + name)
    pub fn register_class_with_extra(&mut self, name: &[u16], wndproc: u64, cb_wnd_extra: i32) -> Result<u16, WindowError> {
        self.register_class_with_encoding(name, wndproc, cb_wnd_extra, true)
    }
    /// Retain class procedure encoding with its extra-byte contract. # C: O(N_classes + name)
    pub fn register_class_with_encoding(&mut self, name: &[u16], wndproc: u64, cb_wnd_extra: i32, unicode: bool) -> Result<u16, WindowError> {
        self.register_class_with_style(name, wndproc, cb_wnd_extra, unicode, 0)
    }
    /// Admit the raw WNDCLASSEX style into the canonical class record. # C: O(N_classes + name)
    pub fn register_class_with_style(&mut self, name: &[u16], wndproc: u64, cb_wnd_extra: i32, unicode: bool, style: u32) -> Result<u16, WindowError> {
        self.register_class_with_background(name, wndproc, cb_wnd_extra, unicode, style, 0)
    }
    /// Retain the raw hbrBackground with the class; the default procedure erases with it. # C: O(N_classes + name)
    /// Hosted fixtures only: production registration enters through
    /// `register_class_desc` with the atom the user atom table issued. Here a
    /// name already registered keeps its atom and a new one takes the next
    /// above every class atom this manager holds, read from its own classes.
    pub fn register_class_with_background(&mut self, name: &[u16], wndproc: u64, cb_wnd_extra: i32, unicode: bool, style: u32, background: u64) -> Result<u16, WindowError> {
        let atom = self.classes.iter().find(|class| same_name(&class.name, name)).map(|class| class.atom)
            .unwrap_or_else(|| self.classes.iter().map(|class| class.atom).filter(|atom| *atom >= MIN_STRING_ATOM).max().map_or(MIN_STRING_ATOM, |atom| atom.saturating_add(1)));
        self.register_class_desc(ClassRegistration { cb_wnd_extra, unicode, style, background, atom, ..ClassRegistration::new(name, wndproc) })
    }
    /// Admit one whole WNDCLASSEXW into the canonical class owner. A name
    /// already registered by a module this registration would answer, with the
    /// same locality, is a duplicate. # C: O(N_classes + name + cbClsExtra)
    pub fn register_class_desc(&mut self, desc: ClassRegistration<'_>) -> Result<u16, WindowError> {
        // Negative extra sizes are refused before the duplicate check, sizes
        // above the bound after it, as the reference orders them.
        if desc.cb_wnd_extra < 0 || desc.cb_cls_extra < 0 || desc.name.is_empty() { return Err(WindowError::InvalidParameter); }
        let local = registration_is_local(desc.style, desc.builtin);
        if self.find_class(desc.name, desc.module).is_some_and(|class| class.local == local) { return Err(WindowError::ClassExists); }
        if !extra_size_admitted(desc.cb_wnd_extra) || !extra_size_admitted(desc.cb_cls_extra) { return Err(WindowError::InvalidParameter); }
        let cb_wnd_extra = desc.cb_wnd_extra as u32;
        let class_extra = WindowExtra::new(desc.cb_cls_extra, desc.module).map_err(|error| match error {
            LongPtrError::NoMemory => WindowError::NoMemory,
            _ => WindowError::InvalidParameter,
        })?;
        // An integral name ("#32769") is its own atom; every other name is
        // the string atom the user atom table issued for it, so a class atom
        // names the class's own name wherever an atom is read back.
        let integral = integral_atom(desc.name);
        if integral.is_some_and(|atom| self.classes.iter().any(|class| class.atom == atom && class.local == local)) { return Err(WindowError::ClassExists); }
        let atom = match integral { Some(atom) => atom, None if desc.atom >= MIN_STRING_ATOM => desc.atom, None => return Err(WindowError::InvalidParameter) };
        let name_offset = if desc.name_offset < desc.name.len() && desc.info_atom != 0 { desc.name_offset } else { 0 };
        let info_atom = if name_offset != 0 { desc.info_atom } else { atom };
        let mut owned_name = Vec::new();
        owned_name.try_reserve_exact(desc.name.len()).map_err(|_| WindowError::NoMemory)?;
        owned_name.extend_from_slice(desc.name);
        self.classes.try_reserve(1).map_err(|_| WindowError::NoMemory)?;
        // The class keeps the procedure's handle, never the raw address: both
        // flavours of the procedure are answered from the table.
        let wndproc = self.alloc_winproc(desc.wndproc, !desc.unicode);
        let class = WindowClass { name: owned_name, wndproc, atom, name_offset, info_atom, cb_wnd_extra, unicode: desc.unicode,
            style: desc.style, background: desc.background, cursor: desc.cursor, icon: desc.icon, icon_sm: desc.icon_sm,
            icon_internal: desc.icon_internal, module: desc.module, menu_name: desc.menu_name, extra: class_extra, local };
        // A local class precedes every global one of the same name, so a
        // lookup from its own module reaches it first.
        if local { self.classes.insert(0, class); } else { self.classes.push(class); }
        Ok(info_atom)
    }
    /// The class procedure in the class's own flavour. # C: O(N_classes)
    pub fn class_wndproc(&self, name: &[u16]) -> Option<u64> { self.class_wndproc_from(name, 0) }
    /// The procedure of the class one module names, in the class's own flavour. # C: O(N_classes)
    pub fn class_wndproc_from(&self, name: &[u16], instance: u64) -> Option<u64> {
        self.find_class(name, instance).map(|class| self.get_winproc(class.wndproc, !class.unicode))
    }
    /// The procedure of one class atom, in the class's own flavour. # C: O(N_classes)
    pub fn class_wndproc_by_atom(&self, atom: u16) -> Option<u64> {
        self.classes.iter().find(|class| class.atom == atom).map(|class| self.get_winproc(class.wndproc, !class.unicode))
    }
    /// Query the registered per-window byte extent without creating a window. # C: O(N_classes)
    pub fn class_extra_by_atom(&self, atom: u16) -> Option<u32> {
        self.classes.iter().find(|class| class.atom == atom).map(|class| class.cb_wnd_extra)
    }
    /// Class background brush of a window; None for an unclassed HWND. # C: O(N_windows + N_classes)
    pub fn class_background(&self, id: WindowId) -> Option<u64> {
        self.window_class(id).map(|class| class.background)
    }
    /// Client menu-name handle of one registered atom. # C: O(N_classes)
    pub fn class_menu_name_by_atom(&self, atom: u16) -> Option<u64> {
        self.classes.iter().find(|class| class.atom == atom).map(|class| class.menu_name)
    }
    /// Whole WNDCLASSEXW-shaped description of one registered atom, for the
    /// class-information query. # C: O(N_classes)
    pub fn class_description_by_atom(&self, atom: u16) -> Option<ClassDescription> {
        let class = self.classes.iter().find(|class| class.atom == atom)?;
        Some(ClassDescription { atom: class.info_atom, style: class.style, cb_wnd_extra: class.cb_wnd_extra, cb_cls_extra: class.extra.len(),
            background: class.background, cursor: class.cursor, icon: class.icon, icon_sm: class.reported_icon_sm(),
            module: class.module, menu_name: class.menu_name })
    }
    /// Resolve a registered class name from its atom. # C: O(N_classes)
    pub fn class_name_by_atom(&self, atom: u16) -> Option<&[u16]> {
        self.classes.iter().find(|class| class.atom == atom).map(|class| class.name.as_slice())
    }
    /// Return the canonical class tuple for a name. # C: O(N_classes)
    pub fn class_info(&self, name: &[u16]) -> Option<(u16, u64, &[u16])> { self.class_info_from(name, 0) }
    /// Return the canonical class tuple the named module reaches. # C: O(N_classes)
    pub fn class_info_from(&self, name: &[u16], instance: u64) -> Option<(u16, u64, &[u16])> {
        self.find_class(name, instance).map(|class| (class.atom, class.wndproc, class.name.as_slice()))
    }
    /// Return the canonical class tuple for an atom. # C: O(N_classes)
    pub fn class_info_by_atom(&self, atom: u16) -> Option<(u16, u64, &[u16])> {
        self.classes.iter().find(|class| class.atom == atom).map(|class| (class.atom, class.wndproc, class.name.as_slice()))
    }
    /// Create a window while retaining its class identity in the owner. # C: O(N_classes + N_windows)
    pub fn create_class(&mut self, owner_tid: u64, parent: Option<WindowId>, name: &[u16]) -> Result<WindowId, WindowError> {
        self.create_class_from(owner_tid, parent, name, 0)
    }
    /// Create a window of the class the naming module reaches. # C: O(N_classes + N_windows)
    /// A dead parent is reported before an unknown class.
    pub fn create_class_from(&mut self, owner_tid: u64, parent: Option<WindowId>, name: &[u16], instance: u64) -> Result<WindowId, WindowError> {
        if parent.is_some_and(|parent| self.get(parent).is_none()) { return Err(WindowError::InvalidParent); }
        let atom = self.find_class(name, instance).ok_or(WindowError::NoSuchClass)?.atom;
        self.create_class_atom(owner_tid, parent, atom)
    }
    /// Create a window from a registered atom in the owner; a dead parent is
    /// reported before an unknown class. # C: O(N_windows)
    pub fn create_class_atom(&mut self, owner_tid: u64, parent: Option<WindowId>, atom: u16) -> Result<WindowId, WindowError> {
        if parent.is_some_and(|parent| self.get(parent).is_none()) { return Err(WindowError::InvalidParent); }
        let class = self.classes.iter().find(|class| class.atom == atom).ok_or(WindowError::NoSuchClass)?;
        let wndproc = class.wndproc;
        let unicode = class.unicode;
        let extra = WindowExtra::new(class.cb_wnd_extra as i32, 0).map_err(|error| match error {
            LongPtrError::NoMemory => WindowError::NoMemory,
            _ => WindowError::InvalidParent,
        })?;
        // A parentless desktop-class or message-class window, while that root
        // has no thread, is the root itself (`31fl§6`): the desktop process
        // creates both.
        let extra = if parent.is_none() {
            match self.adopt_root(owner_tid, atom, wndproc, unicode, extra) { Ok(root) => return Ok(root), Err(extra) => extra }
        } else { extra };
        let window = self.create(owner_tid, parent, wndproc)?;
        let entry = &mut self.windows.iter_mut().find(|(id, _)| *id == window).ok_or(WindowError::NoSuchWindow)?.1;
        entry.class_atom = Some(atom);
        entry.unicode = unicode;
        entry.extra = extra;
        Ok(window)
    }
    /// Return the registered class name associated with one window. # C: O(N_windows + N_classes)
    /// A versioned class answers its name without the version prefix.
    pub fn class_name(&self, window: WindowId) -> Option<&[u16]> {
        self.window_class(window).map(|class| &class.name[class.name_offset..])
    }
    /// Remove a class only after all windows carrying its atom are gone. # C: O(N_classes + N_windows)
    pub fn unregister_class(&mut self, name: &[u16]) -> Result<WindowClass, WindowError> { self.unregister_class_from(name, 0) }
    /// Remove a class the unregistering module is entitled to remove, and only
    /// once no window of this process carries it; another process's windows
    /// of a same-named class are theirs. A class another module registered
    /// is not found at all. Answers the removed record, whose user-atom-table
    /// references the caller releases. # C: O(N_classes + N_windows)
    pub fn unregister_class_from(&mut self, name: &[u16], instance: u64) -> Result<WindowClass, WindowError> {
        let index = self.find_class_index(name, instance).ok_or(WindowError::NoSuchClass)?;
        let atom = self.classes[index].atom;
        let process = self.process_key();
        if self.windows.iter().any(|(_, window)| window.class_atom == Some(atom) && (window.process == process || window.process == 0)) {
            return Err(WindowError::ClassInUse);
        }
        Ok(self.classes.remove(index))
    }
    /// Every class of an exiting process leaves with it, windows or not; the
    /// caller releases each string class atom's user-atom-table reference.
    /// # C: O(1)
    pub fn take_classes(&mut self) -> Vec<WindowClass> { core::mem::take(&mut self.classes) }
}

impl UserAtomTable {
    /// Take one class reference on `name`'s atom, adding the name when absent.
    /// # C: O(N_atoms * N_name)
    pub fn add_class_atom(&mut self, name: &[u16]) -> Option<u16> {
        if name.is_empty() || name.len() > 255 { return None; }
        if let Some(index) = self.names.iter().position(|entry| entry.as_ref().is_some_and(|entry| same_name(&entry.name, name))) {
            let entry = self.names[index].as_mut()?;
            entry.class_refs = entry.class_refs.checked_add(1)?;
            return MIN_STRING_ATOM.checked_add(u16::try_from(index + 1).ok()?);
        }
        let index = self.names.iter().position(Option::is_none).unwrap_or(self.names.len());
        if index >= usize::from(u16::MAX - MIN_STRING_ATOM) { return None; }
        let entry = Some(AtomName { name: name.to_vec(), permanent: false, property_refs: 0, class_refs: 1 });
        if index == self.names.len() { self.names.push(entry); } else { self.names[index] = entry; }
        MIN_STRING_ATOM.checked_add(u16::try_from(index + 1).ok()?)
    }
    /// Drop one class reference; the name goes when nothing else holds it.
    /// # C: O(1)
    pub fn release_class_atom(&mut self, atom: u16) {
        let Some(index) = atom.checked_sub(MIN_STRING_ATOM).and_then(|value| value.checked_sub(1)).map(usize::from) else { return; };
        let Some(Some(entry)) = self.names.get_mut(index) else { return; };
        if entry.class_refs == 0 { return; }
        entry.class_refs -= 1;
        if entry.class_refs == 0 && entry.property_refs == 0 && !entry.permanent { self.names[index] = None; }
    }
}


#[cfg(test)]
#[path = "tests/class_scope.rs"]
mod scope_tests;
