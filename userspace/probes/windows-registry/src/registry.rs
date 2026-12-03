//! Canonical registry database operations and persistence encoding.
use super::*;
impl Registry {
    /// Construct the predefined roots one hive serves (`31ac§3`). # C: O(1)
    pub fn new(hive: Hive) -> Self { Self::with_scope(Some(hive)) }

    /// Transfer snapshot decoded for a hive load: it names keys under any root
    /// and is never served. # C: O(1)
    pub(crate) fn snapshot() -> Self { Self::with_scope(None) }

    fn with_scope(hive: Option<Hive>) -> Self {
        let mut registry = Self { hive, keys: BTreeMap::new(), handles: BTreeMap::new(), deleted: BTreeSet::new(), next_handle: FIRST_HANDLE };
        for root in [Root::LocalMachine, Root::CurrentUser, Root::Classes] {
            if !registry.serves(root) { continue; }
            let path = root.path().to_string();
            let _ = registry.create_path(&path);
            registry.handles.insert(KeyHandle(root_handle(root)), canonical(&path));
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

    /// Create all missing path components and return the canonical key handle. # C: O(depth log N)
    pub fn create_key(&mut self, root: Root, subkey: &str) -> Result<String, Error> {
        let path = join_path(root.path(), subkey)?;
        if !self.serves(root) { return Err(Error::MissingKey); }
        self.create_path(&path)
    }

    /// Open an existing key and allocate a process-local 64-bit handle. # C: O(log N)
    pub fn open_handle(&mut self, root: Root, subkey: &str) -> Result<KeyHandle, Error> {
        let key = self.open_key(root, subkey)?; self.allocate_handle(key)
    }

    /// Create a key and allocate a process-local 64-bit handle. # C: O(depth log N)
    pub fn create_handle(&mut self, root: Root, subkey: &str) -> Result<KeyHandle, Error> {
        let key = self.create_key(root, subkey)?; self.allocate_handle(key)
    }

    /// Open a key relative to an existing opaque handle. # C: O(depth log N)
    pub fn open_relative_handle(&mut self, parent: KeyHandle, subkey: &str) -> Result<KeyHandle, Error> {
        let path = self.live_handle_path(parent)?;
        let child = canonical(&join_path(&path, subkey)?);
        if self.keys.contains_key(&child) { self.allocate_handle(child) } else { Err(Error::MissingKey) }
    }

    /// Create a key relative to an existing opaque handle. # C: O(depth log N)
    pub fn create_relative_handle(&mut self, parent: KeyHandle, subkey: &str) -> Result<KeyHandle, Error> {
        Ok(self.create_relative_handle_with(parent, subkey, 0)?.0)
    }

    /// `NtCreateKey` relative to a handle: missing components take the
    /// request's volatility; returns the handle and whether the key is new.
    /// # C: O(depth log N)
    pub fn create_relative_handle_with(&mut self, parent: KeyHandle, subkey: &str, options: u32) -> Result<(KeyHandle, bool), Error> {
        let parent = self.live_handle_path(parent)?;
        let display_parent = self.keys.get(&parent).ok_or(Error::MissingKey)?.path.clone();
        let path = join_path(&display_parent, subkey)?;
        let skip = display_parent.split('\\').count();
        let (child, created) = self.create_components(&path, skip, options & registry_wire::REG_OPTION_VOLATILE != 0)?;
        Ok((self.allocate_handle(child)?, created))
    }

    /// `NtCreateKey` below a predefined root. # C: O(depth log N)
    pub fn create_handle_with(&mut self, root: Root, subkey: &str, options: u32) -> Result<(KeyHandle, bool), Error> {
        let path = join_path(root.path(), subkey)?;
        if !self.serves(root) { return Err(Error::MissingKey); }
        let (child, created) = self.create_components(&path, root.path().split('\\').count(), options & registry_wire::REG_OPTION_VOLATILE != 0)?;
        Ok((self.allocate_handle(child)?, created))
    }

    /// Create the components of `path` after its first `skip`, each missing
    /// one volatile when `volatile`. A non-volatile key cannot be created
    /// below a volatile one. # C: O(depth log N)
    fn create_components(&mut self, path: &str, skip: usize, volatile: bool) -> Result<(String, bool), Error> {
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
        for component in components {
            if component.is_empty() { return Err(Error::InvalidPath); }
            current.push('\\'); current.push_str(component);
            let identity = canonical(&current);
            if let Some(existing) = self.keys.get(&identity) { parent_volatile = existing.volatile; created = false; continue; }
            if parent_volatile && !volatile { return Err(Error::ChildMustBeVolatile); }
            self.keys.insert(identity, Key { path: current.clone(), values: BTreeMap::new(), volatile });
            parent_volatile = volatile;
            created = true;
        }
        Ok((canonical(path), created))
    }

    /// Rename one key and every descendant while preserving open-handle identity. # C: O(N_subtree log N)
    pub fn rename_key_handle(&mut self, key: KeyHandle, name: &str) -> Result<(), Error> {
        if name.is_empty() || name.contains('\\') || name.contains('\0') { return Err(Error::InvalidPath); }
        let old = self.live_handle_path(key)?;
        if is_predefined(&old) { return Err(Error::InvalidPath); }
        let (parent, _) = old.rsplit_once('\\').ok_or(Error::InvalidPath)?;
        let new_path = format!("{}\\{}", parent, name); let new_identity = canonical(&new_path);
        let prefix = format!("{}\\", old);
        if self.keys.keys().any(|path| (*path == new_identity || path.starts_with(&format!("{}\\", new_identity))) && *path != old && !path.starts_with(&prefix)) { return Err(Error::InvalidPath); }
        let affected = self.keys.keys().filter(|path| **path == old || path.starts_with(&prefix)).cloned().collect::<Vec<_>>();
        for path in &affected {
            let mut key_record = self.keys.remove(path).ok_or(Error::MissingKey)?;
            let suffix = &key_record.path[old.len()..]; key_record.path = format!("{}{}", new_path, suffix);
            self.keys.insert(canonical(&key_record.path), key_record);
        }
        for handle_path in self.handles.values_mut() {
            if *handle_path == old || handle_path.starts_with(&prefix) { let suffix = &handle_path[old.len()..]; *handle_path = canonical(&format!("{}{}", new_path, suffix)); }
        }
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

    /// Delete one leaf key through an opaque handle. # C: O(N_subkeys)
    pub fn delete_key_handle(&mut self, key: KeyHandle) -> Result<(), Error> {
        if self.deleted.contains(&key) { return Ok(()); }
        let path = self.handles.get(&key).cloned().ok_or(Error::MissingKey)?;
        if is_predefined(&path) || !self.subkeys(&path)?.is_empty() { return Err(Error::InvalidPath); }
        self.keys.remove(&path).ok_or(Error::MissingKey)?;
        self.deleted.insert(key);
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
        let path = self.handles.get(&key).ok_or(Error::MissingKey)?;
        let values = &self.keys.get(path).ok_or(Error::MissingKey)?.values;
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
        Ok(KeyInfo { name: path.clone(), subkeys: subkeys.len() as u32, max_subkey: max_subkey as u32, values: values.len() as u32, max_value_name: max_value_name as u32, max_value_data: max_value_data as u32 })
    }

    /// Return the canonical display path retained by the registry owner. # C: O(log N)
    pub fn path_for_handle(&self, key: KeyHandle) -> Result<String, Error> {
        let path = self.live_handle_path(key)?;
        Ok(self.keys.get(&path).ok_or(Error::Deleted)?.path.clone())
    }

    /// Close one allocated handle; predefined roots remain valid. # C: O(log N)
    pub fn close_handle(&mut self, key: KeyHandle) -> Result<(), Error> {
        if matches!(key.0, HKEY_LOCAL_MACHINE | HKEY_CURRENT_USER | HKEY_CLASSES_ROOT) { return Err(Error::InvalidPath); }
        if self.deleted.remove(&key) { self.handles.remove(&key); return Ok(()); }
        if self.handles.remove(&key).is_some() { Ok(()) } else { Err(Error::MissingKey) }
    }

    pub(crate) fn live_handle_path(&self, key: KeyHandle) -> Result<String, Error> {
        if self.deleted.contains(&key) { return Err(Error::Deleted); }
        self.handles.get(&key).cloned().ok_or(Error::MissingKey)
    }

    fn allocate_handle(&mut self, path: String) -> Result<KeyHandle, Error> {
        // Allocated handles stay below the routing tag so an account service
        // can tell its own handles from the system service's (`31ac§3`).
        if self.next_handle >= crate::route::MACHINE_TAG { return Err(Error::InvalidFile); }
        let handle = KeyHandle(self.next_handle); self.next_handle += 1;
        self.handles.insert(handle, path); Ok(handle)
    }

    fn create_relative_path(&mut self, parent: &str, subkey: &str) -> Result<String, Error> {
        let display_parent = self.keys.get(parent).ok_or(Error::MissingKey)?.path.clone();
        let path = join_path(&display_parent, subkey)?; let mut current = display_parent;
        for component in path.split('\\').skip(parent.split('\\').count()) {
            if component.is_empty() { return Err(Error::InvalidPath); }
            current.push('\\'); current.push_str(component); let identity = canonical(&current);
            self.keys.entry(identity).or_insert_with(|| Key { path: current.clone(), values: BTreeMap::new(), volatile: false });
        }
        Ok(canonical(&path))
    }

    fn create_path(&mut self, path: &str) -> Result<String, Error> {
        let mut current = path.split('\\').next().unwrap_or(path).to_string();
        self.keys.entry(canonical(&current)).or_insert_with(|| Key { path: current.clone(), values: BTreeMap::new(), volatile: false });
        for component in path.split('\\').skip(1) {
            if component.is_empty() { return Err(Error::InvalidPath); }
            current.push('\\'); current.push_str(component); let identity = canonical(&current);
            self.keys.entry(identity).or_insert_with(|| Key { path: current.clone(), values: BTreeMap::new(), volatile: false });
        }
        Ok(canonical(path))
    }

    /// Set or replace one typed value. # C: O(log N)
    pub fn set_value(&mut self, key: &str, name: &str, value: Value) -> Result<(), Error> {
        if name.contains('\\') || name.contains('\0') { return Err(Error::InvalidPath); }
        let entry = self.keys.get_mut(&canonical(key)).ok_or(Error::MissingKey)?;
        entry.values.insert(canonical(name), (name.to_string(), value));
        Ok(())
    }

    /// Query one typed value by case-insensitive name. # C: O(log N)
    pub fn query_value(&self, key: &str, name: &str) -> Result<Value, Error> {
        self.keys.get(key).ok_or(Error::MissingKey)?.values.get(&canonical(name)).map(|(_, value)| value.clone()).ok_or(Error::MissingValue)
    }

    /// Delete one value by its case-insensitive canonical name. # C: O(log N)
    pub fn delete_value(&mut self, key: &str, name: &str) -> Result<(), Error> {
        if name.contains('\\') || name.contains('\0') { return Err(Error::InvalidPath); }
        let entry = self.keys.get_mut(&canonical(key)).ok_or(Error::MissingKey)?;
        if entry.values.remove(&canonical(name)).is_some() { Ok(()) } else { Err(Error::MissingValue) }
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

    /// Persist one registry database using a bounded, versioned binary format. # C: O(N_values)
    pub fn save(&self, path: &Path) -> Result<(), Error> {
        let bytes = self.encode()?;
        let mut selected = None;
        for attempt in 0..1024u32 {
            let temp = path.with_extension(format!("oxide-registry.tmp.{}.{}", std::process::id(), attempt));
            match OpenOptions::new().write(true).create_new(true).open(&temp) {
                Ok(file) => { selected = Some((temp, file)); break; }
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        }
        let (temp, mut file) = selected.ok_or_else(|| Error::Io("registry temporary-file namespace exhausted".into()))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        if let Err(error) = fs::rename(&temp, path) {
            let _ = fs::remove_file(&temp);
            return Err(error.into());
        }
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        File::open(parent)?.sync_all()?;
        Ok(())
    }

    /// Encode the canonical owner state for a typed hive transaction. # C: O(N_values)
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = Vec::new(); bytes.extend_from_slice(MAGIC);
        // Volatile keys live only as long as the service: never persisted.
        let persisted = |key: &&Key| !is_root(&key.path) && !key.volatile;
        let records = self.keys.values().filter(persisted).count() as u32;
        put_u32(&mut bytes, records);
        for key in self.keys.values().filter(persisted) {
            put_bytes(&mut bytes, key.path.as_bytes())?; put_u32(&mut bytes, key.values.len() as u32);
            for (display, value) in key.values.values() { put_bytes(&mut bytes, display.as_bytes())?; put_u32(&mut bytes, value.kind as u32); put_bytes(&mut bytes, &value.data)?; }
        }
        Ok(bytes)
    }

    /// Load a database for `hive`, retaining predefined roots and rejecting
    /// malformed input. Records under a root the hive does not serve are
    /// dropped and reported, so a database written when one file held every
    /// root sheds the copies another service now owns. # C: O(file bytes)
    pub fn load(path: &Path, hive: Hive) -> Result<(Self, bool), Error> {
        Self::decode_scoped(&fs::read(path)?, Some(hive))
    }

    /// Decode a complete owner snapshot for `hive` before it is committed. # C: O(file bytes)
    pub fn decode(bytes: &[u8], hive: Hive) -> Result<Self, Error> { Ok(Self::decode_scoped(bytes, Some(hive))?.0) }

    fn decode_scoped(bytes: &[u8], hive: Option<Hive>) -> Result<(Self, bool), Error> {
        let mut at = 0;
        if bytes.len() > MAX_BYTES as usize { return Err(Error::InvalidFile); }
        if bytes.get(..MAGIC.len()) != Some(MAGIC.as_slice()) { return Err(Error::InvalidFile); } at += MAGIC.len();
        let records = get_u32(&bytes, &mut at).ok_or(Error::InvalidFile)?; if records > MAX_RECORDS { return Err(Error::InvalidFile); }
        let mut registry = Self::with_scope(hive); let mut dropped = false;
        for _ in 0..records {
            let path = text(get_bytes(&bytes, &mut at).ok_or(Error::InvalidFile)?)?;
            let root = persisted_root(&path).ok_or(Error::InvalidFile)?;
            let relative = path.split_once('\\').map_or("", |(_, rest)| rest);
            let key = if registry.serves(root) { Some(registry.create_key(root, relative)?) } else { join_path(root.path(), relative)?; dropped = true; None };
            let values = get_u32(&bytes, &mut at).ok_or(Error::InvalidFile)?; if values > MAX_RECORDS { return Err(Error::InvalidFile); }
            for _ in 0..values {
                let name = text(get_bytes(&bytes, &mut at).ok_or(Error::InvalidFile)?)?;
                let kind = ValueType::decode(get_u32(&bytes, &mut at).ok_or(Error::InvalidFile)?).ok_or(Error::InvalidFile)?;
                let data = get_bytes(&bytes, &mut at).ok_or(Error::InvalidFile)?.to_vec();
                if let Some(key) = &key { registry.set_value(key, &name, Value { kind, data })?; }
            }
        }
        if at != bytes.len() { return Err(Error::InvalidFile); } Ok((registry, dropped))
    }

    pub(crate) fn export_handle(&self, handle: KeyHandle) -> Result<Vec<u8>, Error> {
        let path = self.handles.get(&handle).ok_or(Error::MissingKey)?;
        let mut subset = Self::snapshot();
        for key in self.keys.values().filter(|key| canonical(&key.path) == *path || canonical(&key.path).starts_with(&format!("{}\\", path))) {
            let root = persisted_root(&key.path).ok_or(Error::InvalidPath)?;
            let relative = key.path.split_once('\\').map_or("", |(_, rest)| rest);
            let target = subset.create_key(root, relative)?;
            for (display, value) in key.values.values() { subset.set_value(&target, display, value.clone())?; }
        }
        subset.keys.retain(|_, key| is_root(&key.path) || canonical(&key.path) == *path || canonical(&key.path).starts_with(&format!("{}\\", path)));
        let payload = subset.encode()?;
        let mut out = Vec::new(); out.extend_from_slice(SUBTREE_MAGIC); put_bytes(&mut out, path.as_bytes())?; out.extend_from_slice(&payload); Ok(out)
    }

    pub(crate) fn import_path(&mut self, target: &str, bytes: &[u8]) -> Result<(), Error> {
        if bytes.get(..SUBTREE_MAGIC.len()) != Some(SUBTREE_MAGIC.as_slice()) { return Err(Error::InvalidFile); }
        let mut at = SUBTREE_MAGIC.len(); let source = text(get_bytes(bytes, &mut at).ok_or(Error::InvalidFile)?)?;
        let (incoming, _) = Self::decode_scoped(bytes.get(at..).ok_or(Error::InvalidFile)?, None)?;
        let root = persisted_root(target).ok_or(Error::InvalidPath)?;
        let target_relative = target.split_once('\\').map_or("", |(_, rest)| rest);
        let target = self.create_key(root, target_relative)?;
        for key in incoming.keys.values() {
            let identity = canonical(&key.path);
            if is_root(&key.path) || (identity != canonical(&source) && !identity.starts_with(&format!("{}\\", canonical(&source)))) { continue; }
            let source_identity = canonical(&source);
            let relative = if identity == source_identity { String::new() } else { identity.strip_prefix(&(source_identity + "\\")).ok_or(Error::InvalidPath)?.to_string() };
            let destination = relative_for_target(&target, &relative);
            let created = self.create_key(root, &destination)?;
            for (display, value) in key.values.values() { self.set_value(&created, display, value.clone())?; }
        }
        Ok(())
    }
}

pub(super) fn relative_for_target(target: &str, relative: &str) -> String {
    let target = target.split_once('\\').map_or("", |(_, rest)| rest);
    if target.is_empty() { relative.to_string() } else if relative.is_empty() { target.to_string() } else { format!("{}\\{}", target, relative) }
}

pub(super) fn canonical(text: &str) -> String { text.to_ascii_uppercase() }
pub(super) fn is_root(path: &str) -> bool { matches!(path, "HKLM" | "HKCU" | "HKCR") }
/// A key a predefined handle names; it is never renamed or deleted.
pub(super) fn is_predefined(identity: &str) -> bool { is_root(identity) || identity == canonical(Root::Classes.path()) }
pub(super) fn persisted_root(path: &str) -> Option<Root> {
    let (root, suffix) = path.split_once('\\').map_or((path, ""), |(root, suffix)| (root, suffix));
    if suffix.is_empty() && !is_root(root) { return None; }
    match root { "HKLM" => Some(Root::LocalMachine), "HKCU" => Some(Root::CurrentUser), "HKCR" => Some(Root::Classes), _ => None }
}
pub(super) fn root_handle(root: Root) -> u64 { match root { Root::LocalMachine => HKEY_LOCAL_MACHINE, Root::CurrentUser => HKEY_CURRENT_USER, Root::Classes => HKEY_CLASSES_ROOT } }
pub(super) fn join_path(root: &str, subkey: &str) -> Result<String, Error> {
    if subkey.contains('\0') || subkey.split('\\').any(str::is_empty) { return if subkey.is_empty() { Ok(root.to_string()) } else { Err(Error::InvalidPath) }; }
    if subkey.is_empty() { Ok(root.to_string()) } else { Ok(format!("{}\\{}", root, subkey)) }
}
pub(super) fn text(bytes: &[u8]) -> Result<String, Error> { String::from_utf8(bytes.to_vec()).map_err(|_| Error::InvalidFile) }
pub(super) fn put_u32(out: &mut Vec<u8>, value: u32) { out.extend_from_slice(&value.to_le_bytes()); }
pub(super) fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> { if bytes.len() > u32::MAX as usize { return Err(Error::InvalidFile); } put_u32(out, bytes.len() as u32); out.extend_from_slice(bytes); Ok(()) }
pub(super) fn put_text(out: &mut Vec<u8>, text: &str) -> Result<(), Error> { put_bytes(out, text.as_bytes()) }
pub(super) fn get_u32(bytes: &[u8], at: &mut usize) -> Option<u32> { let end = at.checked_add(4)?; let value = u32::from_le_bytes(bytes.get(*at..end)?.try_into().ok()?); *at = end; Some(value) }
pub(super) fn get_bytes<'a>(bytes: &'a [u8], at: &mut usize) -> Option<&'a [u8]> { let len = get_u32(bytes, at)? as usize; let end = at.checked_add(len)?; let value = bytes.get(*at..end)?; *at = end; Some(value) }

