//! Canonical registry database operations and persistence encoding.
use super::*;
impl Registry {
    /// Construct the predefined roots one hive serves (`31ac§3`). # C: O(1)
    pub fn new(hive: Hive) -> Self { Self::with_scope(Some(hive)) }

    /// Transfer snapshot decoded for a hive load: it names keys under any root
    /// and is never served. # C: O(1)
    pub(crate) fn snapshot() -> Self { Self::with_scope(None) }

    pub(crate) fn with_scope(hive: Option<Hive>) -> Self {
        let mut registry = Self { hive, keys: BTreeMap::new(), handles: BTreeMap::new(), next_handle: FIRST_HANDLE, next_key: 1 };
        for root in [Root::LocalMachine, Root::CurrentUser, Root::Classes] {
            if !registry.serves(root) { continue; }
            let path = root.path().to_string();
            let _ = registry.create_path(&path);
            // A predefined handle holds no open-time grant: each use is
            // checked against the root key's own descriptor.
            let key = registry.keys.get(&canonical(&path)).map_or(0, |key| key.id);
            registry.handles.insert(KeyHandle(root_handle(root)), Opened { path: canonical(&path), granted: 0, key });
        }
        registry
    }

    /// Hive this database serves; `None` for a transfer snapshot. # C: O(1)
    pub fn hive(&self) -> Option<Hive> { self.hive }

    /// Whether requests naming `root` belong to this database. # C: O(1)
    pub fn serves(&self, root: Root) -> bool { self.hive.is_none_or(|hive| hive.serves(root)) }

    /// Open an existing key relative to a predefined root. # C: O(log N)
    pub fn open_key(&self, root: Root, subkey: &str) -> Result<String, Error> {
        let identity = canonical(&join_path(root.path(), subkey)?);
        if self.serves(root) && self.keys.contains_key(&identity) { Ok(identity) } else { Err(Error::MissingKey) }
    }

    /// Create every missing element of `subkey` below `root` as the hive's
    /// owner, element by element as the object server's recursive create
    /// does: a link on the way is followed to its target in this hive.
    /// Returns the identity of the key the name reaches. # C: O(links × depth log N)
    pub fn create_key(&mut self, root: Root, subkey: &str) -> Result<String, Error> {
        let path = join_path(root.path(), subkey)?;
        if !self.serves(root) { return Err(Error::MissingKey); }
        // While a hive is being built its root keys do not exist yet.
        if !self.keys.contains_key(&canonical(root.path())) { return self.create_path(&path); }
        let (mut root, mut subkey) = (root, subkey.to_string());
        for _ in 0..=registry_wire::MAX_REPARSE {
            match self.walk(&canonical(root.path()), &subkey, false)? {
                Walk::Found(identity) => return Ok(identity),
                Walk::Missing { parent, rest } => {
                    let display = self.keys.get(&parent).ok_or(Error::MissingKey)?.path.clone();
                    let skip = display.split('\\').count();
                    let subject = self.owner_subject();
                    return Ok(self.create_components(&format!("{}\\{}", display, rest.join("\\")), skip, false, &Creator::owner(&subject))?.0);
                }
                Walk::Reparse { target, rest } => {
                    let name = if rest.is_empty() { target } else { format!("{target}\\{rest}") };
                    let (code, within) = syscall::registry_path::classify_absolute(&name).map_err(|_| Error::MissingKey)?;
                    root = Root::from_code(code).filter(|root| self.serves(*root)).ok_or(Error::MissingKey)?;
                    subkey = within;
                }
            }
        }
        Err(Error::InvalidPath)
    }

    /// Security descriptor of one existing key. # C: O(log N)
    pub fn security(&self, key: &str) -> Result<&ntsec::Descriptor, Error> { Ok(&self.keys.get(&canonical(key)).ok_or(Error::MissingKey)?.security) }

    /// Open an existing key and allocate a process-local 64-bit handle. # C: O(log N)
    pub fn open_handle(&mut self, root: Root, subkey: &str) -> Result<KeyHandle, Error> {
        let key = self.open_key(root, subkey)?; self.allocate_handle(key, ntsec::access::KEY_ALL_ACCESS)
    }

    /// Create a key and allocate a process-local 64-bit handle. # C: O(depth log N)
    pub fn create_handle(&mut self, root: Root, subkey: &str) -> Result<KeyHandle, Error> {
        let key = self.create_key(root, subkey)?; self.allocate_handle(key, ntsec::access::KEY_ALL_ACCESS)
    }

    /// Open a key relative to an existing opaque handle. # C: O(depth log N)
    pub fn open_relative_handle(&mut self, parent: KeyHandle, subkey: &str) -> Result<KeyHandle, Error> {
        let path = self.live_handle_path(parent)?;
        let child = canonical(&join_path(&path, subkey)?);
        if self.keys.contains_key(&child) { self.allocate_handle(child, ntsec::access::KEY_ALL_ACCESS) } else { Err(Error::MissingKey) }
    }

    /// Create a key relative to an existing opaque handle. # C: O(depth log N)
    pub fn create_relative_handle(&mut self, parent: KeyHandle, subkey: &str) -> Result<KeyHandle, Error> {
        Ok(self.create_relative_handle_with(parent, subkey, 0)?.0)
    }

    /// `NtCreateKey` relative to a handle as the hive's owner: missing
    /// components take the request's volatility; returns the handle and
    /// whether the key is new. # C: O(depth log N)
    pub fn create_relative_handle_with(&mut self, parent: KeyHandle, subkey: &str, options: u32) -> Result<(KeyHandle, bool), Error> {
        let (path, skip) = self.relative_target(parent, subkey)?;
        let subject = self.owner_subject();
        let (child, created) = self.create_components(&path, skip, options & registry_wire::REG_OPTION_VOLATILE != 0, &Creator::owner(&subject))?;
        Ok((self.allocate_handle(child, ntsec::access::KEY_ALL_ACCESS)?, created))
    }

    /// `NtCreateKey` below a predefined root as the hive's owner. # C: O(depth log N)
    pub fn create_handle_with(&mut self, root: Root, subkey: &str, options: u32) -> Result<(KeyHandle, bool), Error> {
        let path = self.root_target(root, subkey)?;
        let subject = self.owner_subject();
        let (child, created) = self.create_components(&path, root.path().split('\\').count(), options & registry_wire::REG_OPTION_VOLATILE != 0, &Creator::owner(&subject))?;
        Ok((self.allocate_handle(child, ntsec::access::KEY_ALL_ACCESS)?, created))
    }

    /// Display path a create relative to `parent` names, and how many of its
    /// components already exist as `parent`. # C: O(depth log N)
    pub(crate) fn relative_target(&self, parent: KeyHandle, subkey: &str) -> Result<(String, usize), Error> {
        let parent = self.live_handle_path(parent)?;
        let display_parent = self.keys.get(&parent).ok_or(Error::MissingKey)?.path.clone();
        let skip = display_parent.split('\\').count();
        Ok((join_path(&display_parent, subkey)?, skip))
    }

    /// Display path a create below predefined `root` names. # C: O(depth)
    pub(crate) fn root_target(&self, root: Root, subkey: &str) -> Result<String, Error> {
        let path = join_path(root.path(), subkey)?;
        if self.serves(root) { Ok(path) } else { Err(Error::MissingKey) }
    }

    /// Create the components of `path` after its first `skip`, each missing
    /// one volatile when `volatile`. A non-volatile key cannot be created
    /// below a volatile one. A checked creator must hold `KEY_CREATE_SUB_KEY`
    /// on the deepest key that already exists; keys this call creates are
    /// its own. Each new key's descriptor is assigned below its parent's,
    /// the last one with the creator's explicit descriptor. # C: O(depth log N)
    pub(crate) fn create_components(&mut self, path: &str, skip: usize, volatile: bool, creator: &Creator) -> Result<(String, bool), Error> {
        let mut components = path.split('\\');
        let mut current = String::new();
        for (index, component) in components.by_ref().enumerate() {
            if component.is_empty() { return Err(Error::InvalidPath); }
            if index != 0 { current.push('\\'); }
            current.push_str(component);
            if index + 1 == skip { break; }
        }
        let mut parent_volatile = self.keys.get(&canonical(&current)).ok_or(Error::MissingKey)?.volatile;
        let mut created = false;
        let rest: Vec<&str> = components.collect();
        for (index, component) in rest.iter().enumerate() {
            if component.is_empty() { return Err(Error::InvalidPath); }
            let parent = canonical(&current);
            current.push('\\'); current.push_str(component);
            let identity = canonical(&current);
            if let Some(existing) = self.keys.get(&identity) { parent_volatile = existing.volatile; created = false; continue; }
            if parent_volatile && !volatile { return Err(Error::ChildMustBeVolatile); }
            let parent_security = &self.keys.get(&parent).ok_or(Error::MissingKey)?.security;
            if creator.checked && !created { creator.may_create_below(parent_security)?; }
            let explicit = if index + 1 == rest.len() { creator.explicit } else { None };
            let security = ntsec::assign(Some(parent_security), explicit, creator.subject, true, &ntsec::access::KEY).map_err(|_| Error::InvalidOwner)?;
            let key = self.new_key(current.clone(), volatile, security);
            self.keys.insert(identity, key);
            // A new subkey changes its parent's last-write time.
            if let Some(parent) = self.keys.get_mut(&parent) { parent.modified = key_time(); }
            parent_volatile = volatile;
            created = true;
        }
        Ok((canonical(path), created))
    }

    /// Rename one key and every descendant while preserving open-handle identity. # C: O(N_subtree log N)
    pub fn rename_key_handle(&mut self, key: KeyHandle, name: &str) -> Result<(), Error> {
        // The new name is one element; a hive root, which has no parent to
        // rename it in, and a name a sibling holds cannot take it.
        if name.is_empty() || name.contains('\\') || name.encode_utf16().count() > MAX_KEY_NAME_UNITS { return Err(Error::InvalidPath); }
        let old = self.live_handle_path(key)?;
        if is_predefined(&old) { return Err(Error::CannotDelete); }
        let (parent, _) = old.rsplit_once('\\').ok_or(Error::InvalidPath)?;
        let new_path = format!("{}\\{}", parent, name); let new_identity = canonical(&new_path);
        let prefix = format!("{}\\", old);
        if self.keys.keys().any(|path| (*path == new_identity || path.starts_with(&format!("{}\\", new_identity))) && *path != old && !path.starts_with(&prefix)) { return Err(Error::CannotDelete); }
        let affected = self.keys.keys().filter(|path| **path == old || path.starts_with(&prefix)).cloned().collect::<Vec<_>>();
        for path in &affected {
            let mut key_record = self.keys.remove(path).ok_or(Error::MissingKey)?;
            let suffix = &key_record.path[old.len()..]; key_record.path = format!("{}{}", new_path, suffix);
            self.keys.insert(canonical(&key_record.path), key_record);
        }
        for opened in self.handles.values_mut() {
            if opened.path == old || opened.path.starts_with(&prefix) { let suffix = &opened.path[old.len()..]; opened.path = canonical(&format!("{}{}", new_path, suffix)); }
        }
        Ok(())
    }

    /// Unload the hive at identity `path`: refused while any handle names
    /// the key itself, and for a hive root; otherwise the key and its whole
    /// subtree go. # C: O(N_keys + N_handles)
    pub(crate) fn unload(&mut self, path: &str) -> Result<(), Error> {
        let id = self.keys.get(path).ok_or(Error::MissingKey)?.id;
        // The predefined root entries are names for the roots, not handles.
        let open = self.handles.iter().any(|(handle, opened)| opened.key == id && !matches!(handle.0, HKEY_LOCAL_MACHINE | HKEY_CURRENT_USER | HKEY_CLASSES_ROOT));
        if open { return Err(Error::CannotDelete); }
        if is_predefined(path) { return Err(Error::AccessDenied); }
        let prefix = format!("{}\\", path);
        self.keys.retain(|identity, _| identity != path && !identity.starts_with(&prefix));
        if let Some((parent, _)) = path.rsplit_once('\\') { if let Some(parent) = self.keys.get_mut(parent) { parent.modified = key_time(); } }
        Ok(())
    }

    /// Return one predefined root handle without allocating a duplicate. # C: O(1)
    pub fn root_handle(root: Root) -> KeyHandle { KeyHandle(root_handle(root)) }

    /// Set a value through an opaque key handle. # C: O(log N)
    pub fn set_value_handle(&mut self, key: KeyHandle, name: &str, value: Value) -> Result<(), Error> {
        let path = self.live_handle_path(key)?; self.set_value(&path, name, value)
    }

    /// Delete one value through an opaque key handle. # C: O(log N)
    pub fn delete_value_handle(&mut self, key: KeyHandle, name: &str) -> Result<(), Error> {
        let path = self.live_handle_path(key)?; self.delete_value(&path, name)
    }

    /// Delete one leaf key through an opaque handle. Every handle to it then
    /// reports it deleted, and deleting it again succeeds. A key with
    /// subkeys, and a predefined root, which has no parent to delete it
    /// from, refuse with access denied. # C: O(N_subkeys)
    pub fn delete_key_handle(&mut self, key: KeyHandle) -> Result<(), Error> {
        let path = match self.live_handle_path(key) { Ok(path) => path, Err(Error::Deleted) => return Ok(()), Err(error) => return Err(error) };
        if is_predefined(&path) || !self.subkeys(&path)?.is_empty() { return Err(Error::AccessDenied); }
        self.keys.remove(&path).ok_or(Error::MissingKey)?;
        if let Some((parent, _)) = path.rsplit_once('\\') { if let Some(parent) = self.keys.get_mut(parent) { parent.modified = key_time(); } }
        Ok(())
    }

    /// Query a value through an opaque key handle. # C: O(log N)
    pub fn query_value_handle(&self, key: KeyHandle, name: &str) -> Result<Value, Error> {
        let path = self.live_handle_path(key)?; self.query_value(&path, name)
    }

    /// Enumerate child keys through an opaque key handle. # C: O(N_keys)
    pub fn subkeys_handle(&self, key: KeyHandle) -> Result<Vec<String>, Error> {
        let path = self.live_handle_path(key)?; self.subkeys(&path)
    }

    /// Enumerate values through an opaque key handle in stable display order. # C: O(N_values)
    pub fn values_handle(&self, key: KeyHandle) -> Result<Vec<(String, Value)>, Error> {
        let path = self.live_handle_path(key)?;
        let values = &self.keys.get(&path).ok_or(Error::MissingKey)?.values;
        let mut out = values.values().map(|(name, value)| (name.clone(), value.clone())).collect::<Vec<_>>();
        out.sort_by_key(|(name, _)| canonical(name)); Ok(out)
    }

    /// Return key metadata from the canonical registry tree. # C: O(N_values)
    pub fn query_key_handle(&self, key: KeyHandle) -> Result<KeyInfo, Error> {
        let path = self.live_handle_path(key)?;
        let subkeys = self.subkeys(&path)?; let values = self.values_handle(key)?;
        let max_subkey = subkeys.iter().map(|name| name.encode_utf16().count() * 2).max().unwrap_or(0);
        let max_value_name = values.iter().map(|(name, _)| name.encode_utf16().count() * 2).max().unwrap_or(0);
        let max_value_data = values.iter().map(|(_, value)| value.data.len()).max().unwrap_or(0);
        let record = self.keys.get(&path).ok_or(Error::Deleted)?;
        let prefix = format!("{}\\", path);
        let max_class = self.keys.iter().filter(|(identity, _)| identity.starts_with(&prefix) && !identity[prefix.len()..].contains('\\'))
            .map(|(_, child)| child.class.encode_utf16().count() * 2).max().unwrap_or(0);
        Ok(KeyInfo { name: record.path.clone(), subkeys: subkeys.len() as u32, max_subkey: max_subkey as u32, values: values.len() as u32, max_value_name: max_value_name as u32, max_value_data: max_value_data as u32,
            class: record.class.clone(), max_class: max_class as u32, modified: record.modified })
    }

    /// Return the canonical display path retained by the registry owner. # C: O(log N)
    pub fn path_for_handle(&self, key: KeyHandle) -> Result<String, Error> {
        let path = self.live_handle_path(key)?;
        Ok(self.keys.get(&path).ok_or(Error::Deleted)?.path.clone())
    }

    /// Close one allocated handle; predefined roots remain valid. # C: O(log N)
    pub fn close_handle(&mut self, key: KeyHandle) -> Result<(), Error> {
        if matches!(key.0, HKEY_LOCAL_MACHINE | HKEY_CURRENT_USER | HKEY_CLASSES_ROOT) { return Err(Error::InvalidPath); }
        if self.handles.remove(&key).is_some() { Ok(()) } else { Err(Error::MissingKey) }
    }

    /// Path of the key `key` names; `Deleted` once that key object is gone,
    /// whatever key now holds its path. # C: O(log N)
    pub(crate) fn live_handle_path(&self, key: KeyHandle) -> Result<String, Error> {
        let opened = self.handles.get(&key).ok_or(Error::MissingKey)?;
        match self.keys.get(&opened.path) { Some(found) if found.id == opened.key => Ok(opened.path.clone()), _ => Err(Error::Deleted) }
    }

    /// A new key record with a fresh identity, written now. # C: O(1)
    pub(crate) fn new_key(&mut self, path: String, volatile: bool, security: ntsec::Descriptor) -> Key {
        let id = self.next_key; self.next_key += 1;
        Key { path, values: BTreeMap::new(), volatile, security, id, class: String::new(), modified: key_time(), link: false }
    }

    /// Allocate a handle to `path` holding `granted` rights. # C: O(log N)
    pub(crate) fn allocate_handle(&mut self, path: String, granted: u32) -> Result<KeyHandle, Error> {
        // Allocated handles stay below the routing tag so an account service
        // can tell its own handles from the system service's (`31ac§3`).
        if self.next_handle >= crate::route::MACHINE_TAG { return Err(Error::InvalidFile); }
        let key = self.keys.get(&path).ok_or(Error::MissingKey)?.id;
        let handle = KeyHandle(self.next_handle); self.next_handle += 1;
        self.handles.insert(handle, Opened { path, granted, key }); Ok(handle)
    }

    /// Create every missing component of `path` as the hive's owner; a
    /// missing root key takes the hive's root descriptor. # C: O(depth log N)
    fn create_path(&mut self, path: &str) -> Result<String, Error> {
        let root = path.split('\\').next().unwrap_or(path).to_string();
        if !self.keys.contains_key(&canonical(&root)) {
            let security = security::root_descriptor(self.hive);
            let key = self.new_key(root.clone(), false, security);
            self.keys.insert(canonical(&root), key);
        }
        let subject = self.owner_subject();
        Ok(self.create_components(path, 1, false, &Creator::owner(&subject))?.0)
    }

    /// Set or replace one typed value. A value name is any counted string:
    /// separators and NULs are ordinary characters in it. # C: O(log N)
    pub fn set_value(&mut self, key: &str, name: &str, value: Value) -> Result<(), Error> {
        let entry = self.keys.get_mut(&canonical(key)).ok_or(Error::MissingKey)?;
        entry.values.insert(canonical(name), (name.to_string(), value));
        entry.modified = key_time();
        Ok(())
    }

    /// Query one typed value by case-insensitive name. # C: O(log N)
    pub fn query_value(&self, key: &str, name: &str) -> Result<Value, Error> {
        self.keys.get(key).ok_or(Error::MissingKey)?.values.get(&canonical(name)).map(|(_, value)| value.clone()).ok_or(Error::MissingValue)
    }

    /// Delete one value by its case-insensitive canonical name. # C: O(log N)
    pub fn delete_value(&mut self, key: &str, name: &str) -> Result<(), Error> {
        let entry = self.keys.get_mut(&canonical(key)).ok_or(Error::MissingKey)?;
        if entry.values.remove(&canonical(name)).is_none() { return Err(Error::MissingValue); }
        entry.modified = key_time();
        Ok(())
    }

    /// Enumerate child keys in stable display order. # C: O(N_keys)
    pub fn subkeys(&self, key: &str) -> Result<Vec<String>, Error> {
        let parent = self.keys.get(key).ok_or(Error::MissingKey)?.path.clone();
        let prefix = format!("{}\\", parent);
        let mut out = Vec::new();
        for child in self.keys.values() {
            if child.path.starts_with(&prefix) && !child.path[prefix.len()..].contains('\\') { out.push(child.path[prefix.len()..].to_string()); }
        }
        out.sort_by_key(|name| canonical(name));
        Ok(out)
    }

}

pub(super) fn relative_for_target(target: &str, relative: &str) -> String {
    let target = target.split_once('\\').map_or("", |(_, rest)| rest);
    if target.is_empty() { relative.to_string() } else if relative.is_empty() { target.to_string() } else { format!("{}\\{}", target, relative) }
}

/// Case-folded identity of a key or value name: every character lowered by
/// its simple (one-character) lower-case mapping, so names compare and sort
/// as the object server's lower-case comparison orders them. # C: O(len)
pub(super) fn canonical(text: &str) -> String { text.chars().map(fold).collect() }
fn fold(c: char) -> char { c.to_lowercase().next().unwrap_or(c) }
/// Seconds between the FILETIME epoch (1601) and the Unix epoch.
const FILETIME_UNIX_OFFSET: u64 = 11_644_473_600;
/// FILETIME units (100 ns) per second.
const FILETIME_PER_SECOND: u64 = 10_000_000;
/// Now, in FILETIME units, for a key's last-write time. # C: O(1)
pub(crate) fn key_time() -> u64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    (since.as_secs() + FILETIME_UNIX_OFFSET) * FILETIME_PER_SECOND + u64::from(since.subsec_nanos()) / 100
}
pub(super) fn is_root(path: &str) -> bool { ROOT_NAMES.iter().any(|(name, _)| path.eq_ignore_ascii_case(name)) }
/// Spellings of the hive roots a persisted path starts with.
const ROOT_NAMES: [(&str, Root); 3] = [("HKLM", Root::LocalMachine), ("HKCU", Root::CurrentUser), ("HKCR", Root::Classes)];
/// A key a predefined handle names; it is never renamed or deleted.
pub(super) fn is_predefined(identity: &str) -> bool {
    [Root::LocalMachine, Root::CurrentUser, Root::Classes].iter().any(|root| identity == canonical(root.path()))
}
pub(super) fn persisted_root(path: &str) -> Option<Root> {
    let (root, suffix) = path.split_once('\\').map_or((path, ""), |(root, suffix)| (root, suffix));
    if suffix.is_empty() && !is_root(root) { return None; }
    ROOT_NAMES.iter().find(|(name, _)| root.eq_ignore_ascii_case(name)).map(|(_, root)| *root)
}
pub(super) fn root_handle(root: Root) -> u64 { match root { Root::LocalMachine => HKEY_LOCAL_MACHINE, Root::CurrentUser => HKEY_CURRENT_USER, Root::Classes => HKEY_CLASSES_ROOT } }
/// `subkey` joined below `root`, element by element: a run of separators
/// ends an element, a leading one names nothing (refused), and an element
/// longer than a key name may be is refused. # C: O(subkey.len())
pub(super) fn join_path(root: &str, subkey: &str) -> Result<String, Error> {
    if subkey.contains('\0') || subkey.starts_with('\\') { return Err(Error::InvalidPath); }
    let mut path = root.to_string();
    for element in subkey.split('\\').filter(|element| !element.is_empty()) {
        if element.encode_utf16().count() > MAX_KEY_NAME_UNITS { return Err(Error::InvalidPath); }
        path.push('\\'); path.push_str(element);
    }
    Ok(path)
}
pub(super) fn text(bytes: &[u8]) -> Result<String, Error> { String::from_utf8(bytes.to_vec()).map_err(|_| Error::InvalidFile) }
pub(super) fn put_u32(out: &mut Vec<u8>, value: u32) { out.extend_from_slice(&value.to_le_bytes()); }
pub(super) fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> { if bytes.len() > u32::MAX as usize { return Err(Error::InvalidFile); } put_u32(out, bytes.len() as u32); out.extend_from_slice(bytes); Ok(()) }
pub(super) fn put_text(out: &mut Vec<u8>, text: &str) -> Result<(), Error> { put_bytes(out, text.as_bytes()) }
pub(super) fn get_u32(bytes: &[u8], at: &mut usize) -> Option<u32> { let end = at.checked_add(4)?; let value = u32::from_le_bytes(bytes.get(*at..end)?.try_into().ok()?); *at = end; Some(value) }
pub(super) fn get_bytes<'a>(bytes: &'a [u8], at: &mut usize) -> Option<&'a [u8]> { let len = get_u32(bytes, at)? as usize; let end = at.checked_add(len)?; let value = bytes.get(*at..end)?; *at = end; Some(value) }

