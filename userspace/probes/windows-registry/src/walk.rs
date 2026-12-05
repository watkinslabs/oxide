//! Element-by-element key lookup (`31ac§3`). A name is looked up one element
//! at a time below a start key; a symbolic-link key on the way ends the
//! lookup with the link's target and the elements after it, which the caller
//! resolves as a fresh absolute name (the object manager's reparse). A link
//! that is the last element is followed unless the caller opens the link
//! itself.
use super::*;

/// Where one name lands.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Walk {
    /// The name ends at this existing key (identity).
    Found(String),
    /// `rest` (display elements, at least one) is missing below `parent`.
    Missing { parent: String, rest: Vec<String> },
    /// The name crossed a link: look up `target`, then `rest`.
    Reparse { target: String, rest: String },
}

impl Registry {
    /// Look `subkey` up below the existing key `start` (identity). A
    /// leading separator or a NUL is refused, a run of separators ends an
    /// element, and an element longer than a key name may be is refused.
    /// # C: O(depth log N)
    pub(crate) fn walk(&self, start: &str, subkey: &str, open_link: bool) -> Result<Walk, Error> {
        if subkey.contains('\0') || subkey.starts_with('\\') { return Err(Error::InvalidPath); }
        let elements: Vec<&str> = subkey.split('\\').filter(|element| !element.is_empty()).collect();
        if elements.iter().any(|element| element.encode_utf16().count() > MAX_KEY_NAME_UNITS) { return Err(Error::InvalidPath); }
        let mut current = start.to_string();
        let first = self.keys.get(&current).ok_or(Error::Deleted)?;
        if first.link && (!elements.is_empty() || !open_link) { return Ok(Walk::Reparse { target: link_target(first)?, rest: elements.join("\\") }); }
        for (index, element) in elements.iter().enumerate() {
            let child = format!("{}\\{}", current, canonical(element));
            let Some(key) = self.keys.get(&child) else {
                return Ok(Walk::Missing { parent: current, rest: elements[index..].iter().map(|element| element.to_string()).collect() });
            };
            let last = index + 1 == elements.len();
            if key.link && (!last || !open_link) { return Ok(Walk::Reparse { target: link_target(key)?, rest: elements[index + 1..].join("\\") }); }
            current = child;
        }
        Ok(Walk::Found(current))
    }

    /// Identity of the key a predefined root names in this hive. # C: O(1)
    pub(crate) fn root_identity(&self, root: Root) -> Result<String, Error> {
        if self.serves(root) { Ok(canonical(root.path())) } else { Err(Error::MissingKey) }
    }

    /// Whether `name` with `kind` may be stored on the key at `path`: a link
    /// key holds only its `SymbolicLinkValue` of type `REG_LINK`. # C: O(log N)
    pub(crate) fn admits_value(&self, path: &str, name: &str, kind: ValueType) -> Result<(), Error> {
        let key = self.keys.get(path).ok_or(Error::Deleted)?;
        if !key.link { return Ok(()); }
        if kind.raw() == registry_wire::REG_LINK && canonical(name) == canonical(registry_wire::SYMBOLIC_LINK_VALUE) { Ok(()) } else { Err(Error::AccessDenied) }
    }
}

/// Key of the machine hive's current control set and the absolute object
/// path of the control set it links to.
pub(crate) const CURRENT_CONTROL_SET: &str = r"System\CurrentControlSet";
pub(crate) const CONTROL_SET_TARGET: &str = r"\Registry\Machine\System\ControlSet001";

impl Registry {
    /// The machine hive's user hive list always holds the default user hive,
    /// as the object server loads it at every start; true when it was added.
    /// # C: O(log N)
    pub(crate) fn ensure_default_user(&mut self) -> Result<bool, Error> {
        if !self.serves(Root::Users) || self.open_key(Root::Users, syscall::registry_path::DEFAULT_USER).is_ok() { return Ok(false); }
        self.create_key(Root::Users, syscall::registry_path::DEFAULT_USER)?;
        Ok(true)
    }

    /// A new machine hive's `System\CurrentControlSet`: a link to
    /// `ControlSet001`, which the object server makes with a new machine
    /// hive. # C: O(1)
    pub(crate) fn seed_control_set_link(&mut self) -> Result<(), Error> {
        let identity = self.create_key(Root::LocalMachine, CURRENT_CONTROL_SET)?;
        let target: Vec<u8> = CONTROL_SET_TARGET.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let key = self.keys.get_mut(&identity).ok_or(Error::MissingKey)?;
        key.link = true;
        key.values.insert(canonical(registry_wire::SYMBOLIC_LINK_VALUE), (registry_wire::SYMBOLIC_LINK_VALUE.to_string(), Value { kind: ValueType(registry_wire::REG_LINK), data: target }));
        Ok(())
    }
}

/// Absolute object path a link key names: its `SymbolicLinkValue` as UTF-16
/// text, which must start with a separator; otherwise the name is not found.
/// # C: O(value)
fn link_target(key: &Key) -> Result<String, Error> {
    let (_, value) = key.values.get(&canonical(registry_wire::SYMBOLIC_LINK_VALUE)).ok_or(Error::MissingKey)?;
    let units: Vec<u16> = value.data.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    let target = String::from_utf16(&units).map_err(|_| Error::MissingKey)?;
    if target.starts_with('\\') { Ok(target) } else { Err(Error::MissingKey) }
}

#[cfg(test)]
#[path = "walk/tests.rs"]
mod tests;
