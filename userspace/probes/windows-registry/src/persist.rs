//! Registry database persistence and hive transfer encoding.
//!
//! Format 6 records every persisted key as display path, self-relative
//! security descriptor, class, last-write time, flags, then values; every
//! name is WTF-8 and every Unix-id SID domain relative. Formats 5
//! (`S-1-5-21-<id>` SIDs), 4 (UTF-8 names), 3 (no flags) and 2 (no class or
//! time) are read only to upgrade them: the store rewrites them in format 6
//! before serving. An upgrade from before format 6 rewrites each legacy SID
//! in descriptors, each key path element and each link target element that
//! is one in text. Format 1 (no descriptors) is read only to upgrade it: its keys
//! take the descriptors inheritance assigns below the hive roots, and the
//! store rewrites the file in the current format before serving (`31ac§3`).
use super::*;

/// Format `encode` writes.
const FORMAT: u8 = 6;

/// `path` with every element that is a legacy Unix-id SID's text in the
/// current form (an account's `HKU\<SID>` and `ProfileList\<SID>`).
/// # C: O(path)
fn legacy_sid_elements(path: &NameStr) -> Name {
    let mut out = Name::new();
    for (index, element) in path.split_separator().enumerate() {
        if index != 0 { out.push_separator(); }
        match element.as_str().and_then(ntsec::sid::upgrade_legacy_unix_text) { Some(sid) => out.push_str(&sid.to_string()), None => out.push(element) }
    }
    out
}

/// A link value's UTF-16 target with its legacy SID elements upgraded. # C: O(data)
fn legacy_link_target(data: &[u8]) -> Vec<u8> {
    if data.len() % 2 != 0 { return data.to_vec(); }
    let units: Vec<u16> = data.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    legacy_sid_elements(&Name::from_utf16(&units)).to_utf16().into_iter().flat_map(u16::to_le_bytes).collect()
}

impl Registry {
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
        let persisted = |key: &&Key| !key.volatile;
        let records = self.keys.values().filter(persisted).count() as u32;
        put_u32(&mut bytes, records);
        for key in self.keys.values().filter(persisted) {
            put_bytes(&mut bytes, key.path.as_bytes())?;
            put_bytes(&mut bytes, &key.security.encode().ok_or(Error::InvalidSecurity)?)?;
            put_bytes(&mut bytes, key.class.as_bytes())?;
            bytes.extend_from_slice(&key.modified.to_le_bytes());
            bytes.push(if key.link { KEY_FLAG_LINK } else { 0 });
            put_u32(&mut bytes, key.values.len() as u32);
            for (display, value) in key.values.values() { put_bytes(&mut bytes, display.as_bytes())?; put_u32(&mut bytes, value.kind.raw()); put_bytes(&mut bytes, &value.data)?; }
        }
        Ok(bytes)
    }

    /// Load a database for `hive`, retaining predefined roots and rejecting
    /// malformed input. The flag reports a load the store must rewrite: a
    /// file in an older format, or records under a root the hive does not serve (a
    /// database written when one file held every root). # C: O(file bytes)
    pub fn load(path: &Path, hive: Hive) -> Result<(Self, bool), Error> {
        Self::decode_scoped(&fs::read(path)?, Some(hive))
    }

    /// Decode a complete owner snapshot for `hive` before it is committed. # C: O(file bytes)
    pub fn decode(bytes: &[u8], hive: Hive) -> Result<Self, Error> { Ok(Self::decode_scoped(bytes, Some(hive))?.0) }

    pub(crate) fn decode_scoped(bytes: &[u8], hive: Option<Hive>) -> Result<(Self, bool), Error> {
        let mut at = 0;
        if bytes.len() > MAX_BYTES as usize { return Err(Error::InvalidFile); }
        let format = [(MAGIC, FORMAT), (MAGIC_V5, 5), (MAGIC_V4, 4), (MAGIC_V3, 3), (MAGIC_V2, 2), (MAGIC_V1, 1)].into_iter()
            .find(|(magic, _)| bytes.get(..MAGIC.len()) == Some(magic.as_slice())).map(|(_, format)| format).ok_or(Error::InvalidFile)?;
        let (secured, classed, flagged) = (format >= 2, format >= 3, format >= 4);
        // Before format 5 every name was UTF-8.
        let text = |bytes: &[u8]| text(bytes).and_then(|name| if format >= 5 || name.as_str().is_some() { Ok(name) } else { Err(Error::InvalidFile) });
        at += MAGIC.len();
        let records = get_u32(bytes, &mut at).ok_or(Error::InvalidFile)?; if records > MAX_RECORDS { return Err(Error::InvalidFile); }
        let mut registry = Self::with_scope(hive); let mut rewrite = format < FORMAT; let mut stamps = Vec::new();
        for _ in 0..records {
            let mut path = text(get_bytes(bytes, &mut at).ok_or(Error::InvalidFile)?)?;
            let mut security = if secured { Some(ntsec::Descriptor::decode(get_bytes(bytes, &mut at).ok_or(Error::InvalidFile)?).ok_or(Error::InvalidFile)?) } else { None };
            if format < 6 {
                path = legacy_sid_elements(&path);
                if let Some(security) = &mut security { security.map_sids(ntsec::sid::upgrade_legacy_unix_id); }
            }
            let stamp = if classed {
                let class = text(get_bytes(bytes, &mut at).ok_or(Error::InvalidFile)?)?;
                let end = at.checked_add(8).ok_or(Error::InvalidFile)?;
                let modified = u64::from_le_bytes(bytes.get(at..end).ok_or(Error::InvalidFile)?.try_into().map_err(|_| Error::InvalidFile)?);
                at = end;
                let flags = if flagged { let flags = *bytes.get(at).ok_or(Error::InvalidFile)?; at += 1; flags } else { 0 };
                if flags & !KEY_FLAG_LINK != 0 { return Err(Error::InvalidFile); }
                Some((class, modified, flags & KEY_FLAG_LINK != 0))
            } else { None };
            let root = persisted_root(&path).ok_or(Error::InvalidFile)?;
            let relative = path.split_once_separator().map_or(NameStr::new(""), |(_, rest)| rest);
            let key = if registry.serves(root) { Some(registry.create_key(root, relative)?) } else { join_path(root.path(), relative)?; rewrite = true; None };
            if let (Some(key), Some(security)) = (&key, security) { registry.keys.get_mut(key).ok_or(Error::MissingKey)?.security = security; }
            let values = get_u32(bytes, &mut at).ok_or(Error::InvalidFile)?; if values > MAX_RECORDS { return Err(Error::InvalidFile); }
            for _ in 0..values {
                let name = text(get_bytes(bytes, &mut at).ok_or(Error::InvalidFile)?)?;
                let kind = ValueType::decode(get_u32(bytes, &mut at).ok_or(Error::InvalidFile)?).ok_or(Error::InvalidFile)?;
                let mut data = get_bytes(bytes, &mut at).ok_or(Error::InvalidFile)?.to_vec();
                if format < 6 && kind.raw() == registry_wire::REG_LINK { data = legacy_link_target(&data); }
                if let Some(key) = &key { registry.set_value(key, &name, Value { kind, data })?; }
            }
            if let (Some(key), Some(stamp)) = (key, stamp) { stamps.push((key, stamp)); }
        }
        if at != bytes.len() { return Err(Error::InvalidFile); }
        // Applied once every key exists: loading a subkey or a value is not a
        // write to the key that holds it.
        for (key, (class, modified, link)) in stamps {
            let record = registry.keys.get_mut(&key).ok_or(Error::MissingKey)?;
            record.class = class; record.modified = modified; record.link = link;
        }
        Ok((registry, rewrite))
    }

    pub(crate) fn export_handle(&self, handle: KeyHandle) -> Result<Vec<u8>, Error> {
        let path = &self.live_handle_path(handle)?;
        let within = |key: &Key| { let identity = canonical(&key.path); identity == *path || below(&identity, path) };
        let mut subset = Self::snapshot();
        for key in self.keys.values().filter(|key| within(key)) {
            let root = persisted_root(&key.path).ok_or(Error::InvalidPath)?;
            let relative = key.path.split_once_separator().map_or(NameStr::new(""), |(_, rest)| rest);
            let target = subset.create_key(root, relative)?;
            let copy = subset.keys.get_mut(&target).ok_or(Error::MissingKey)?;
            copy.security = key.security.clone();
            for (display, value) in key.values.values() { copy.values.insert(canonical(display), (display.clone(), value.clone())); }
        }
        subset.keys.retain(|_, key| is_root(&key.path) || within(key));
        for (identity, copy) in subset.keys.iter_mut() {
            if let Some(source) = self.keys.get(identity) { copy.class = source.class.clone(); copy.modified = source.modified; copy.link = source.link; }
        }
        let payload = subset.encode()?;
        let mut out = Vec::new(); out.extend_from_slice(SUBTREE_MAGIC); put_bytes(&mut out, path.as_bytes())?; out.extend_from_slice(&payload); Ok(out)
    }

    /// Import an exported subtree below `target`; each key keeps the
    /// descriptor the export carried, as a loaded hive keeps its own.
    pub(crate) fn import_path(&mut self, target: &NameStr, bytes: &[u8]) -> Result<(), Error> {
        if bytes.get(..SUBTREE_MAGIC.len()) != Some(SUBTREE_MAGIC.as_slice()) { return Err(Error::InvalidFile); }
        let mut at = SUBTREE_MAGIC.len(); let source = text(get_bytes(bytes, &mut at).ok_or(Error::InvalidFile)?)?;
        let (incoming, _) = Self::decode_scoped(bytes.get(at..).ok_or(Error::InvalidFile)?, None)?;
        let root = persisted_root(target).ok_or(Error::InvalidPath)?;
        let target_relative = target.split_once_separator().map_or(NameStr::new(""), |(_, rest)| rest);
        let target = self.create_key(root, target_relative)?;
        let source_identity = canonical(&source);
        let mut stamps = Vec::new();
        for key in incoming.keys.values() {
            let identity = canonical(&key.path);
            if is_root(&key.path) || (identity != source_identity && !below(&identity, &source_identity)) { continue; }
            let relative = if identity == source_identity { Name::new() } else { identity.tail(source_identity.len() + 1).to_owned() };
            let destination = relative_for_target(&target, &relative);
            let created = self.create_key(root, &destination)?;
            self.keys.get_mut(&created).ok_or(Error::MissingKey)?.security = key.security.clone();
            for (display, value) in key.values.values() { self.set_value(&created, display, value.clone())?; }
            stamps.push((created, key.class.clone(), key.modified, key.link));
        }
        for (created, class, modified, link) in stamps {
            let record = self.keys.get_mut(&created).ok_or(Error::MissingKey)?;
            record.class = class; record.modified = modified; record.link = link;
        }
        Ok(())
    }
}
