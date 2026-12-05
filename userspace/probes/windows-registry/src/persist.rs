//! Registry database persistence and hive transfer encoding.
//!
//! Format 4 records every persisted key as display path, self-relative
//! security descriptor, class, last-write time, flags, then values.
//! Formats 3 (no flags) and 2 (no class or time) are read only to upgrade
//! them. Format 1 (no descriptors) is read only to upgrade it: its keys
//! take the descriptors inheritance assigns below the hive roots, and the
//! store rewrites the file in format 2 before serving (`31ac§3`).
use super::*;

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
    /// format-1 file, or records under a root the hive does not serve (a
    /// database written when one file held every root). # C: O(file bytes)
    pub fn load(path: &Path, hive: Hive) -> Result<(Self, bool), Error> {
        Self::decode_scoped(&fs::read(path)?, Some(hive))
    }

    /// Decode a complete owner snapshot for `hive` before it is committed. # C: O(file bytes)
    pub fn decode(bytes: &[u8], hive: Hive) -> Result<Self, Error> { Ok(Self::decode_scoped(bytes, Some(hive))?.0) }

    pub(crate) fn decode_scoped(bytes: &[u8], hive: Option<Hive>) -> Result<(Self, bool), Error> {
        let mut at = 0;
        if bytes.len() > MAX_BYTES as usize { return Err(Error::InvalidFile); }
        let (secured, classed, flagged) = match bytes.get(..MAGIC.len()) {
            Some(magic) if magic == MAGIC.as_slice() => (true, true, true),
            Some(magic) if magic == MAGIC_V3.as_slice() => (true, true, false),
            Some(magic) if magic == MAGIC_V2.as_slice() => (true, false, false),
            Some(magic) if magic == MAGIC_V1.as_slice() => (false, false, false),
            _ => return Err(Error::InvalidFile),
        };
        at += MAGIC.len();
        let records = get_u32(bytes, &mut at).ok_or(Error::InvalidFile)?; if records > MAX_RECORDS { return Err(Error::InvalidFile); }
        let mut registry = Self::with_scope(hive); let mut rewrite = !flagged; let mut stamps = Vec::new();
        for _ in 0..records {
            let path = text(get_bytes(bytes, &mut at).ok_or(Error::InvalidFile)?)?;
            let security = if secured { Some(ntsec::Descriptor::decode(get_bytes(bytes, &mut at).ok_or(Error::InvalidFile)?).ok_or(Error::InvalidFile)?) } else { None };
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
            let relative = path.split_once('\\').map_or("", |(_, rest)| rest);
            let key = if registry.serves(root) { Some(registry.create_key(root, relative)?) } else { join_path(root.path(), relative)?; rewrite = true; None };
            if let (Some(key), Some(security)) = (&key, security) { registry.keys.get_mut(key).ok_or(Error::MissingKey)?.security = security; }
            let values = get_u32(bytes, &mut at).ok_or(Error::InvalidFile)?; if values > MAX_RECORDS { return Err(Error::InvalidFile); }
            for _ in 0..values {
                let name = text(get_bytes(bytes, &mut at).ok_or(Error::InvalidFile)?)?;
                let kind = ValueType::decode(get_u32(bytes, &mut at).ok_or(Error::InvalidFile)?).ok_or(Error::InvalidFile)?;
                let data = get_bytes(bytes, &mut at).ok_or(Error::InvalidFile)?.to_vec();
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
        let within = |key: &Key| canonical(&key.path) == *path || canonical(&key.path).starts_with(&format!("{}\\", path));
        let mut subset = Self::snapshot();
        for key in self.keys.values().filter(|key| within(key)) {
            let root = persisted_root(&key.path).ok_or(Error::InvalidPath)?;
            let relative = key.path.split_once('\\').map_or("", |(_, rest)| rest);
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
    pub(crate) fn import_path(&mut self, target: &str, bytes: &[u8]) -> Result<(), Error> {
        if bytes.get(..SUBTREE_MAGIC.len()) != Some(SUBTREE_MAGIC.as_slice()) { return Err(Error::InvalidFile); }
        let mut at = SUBTREE_MAGIC.len(); let source = text(get_bytes(bytes, &mut at).ok_or(Error::InvalidFile)?)?;
        let (incoming, _) = Self::decode_scoped(bytes.get(at..).ok_or(Error::InvalidFile)?, None)?;
        let root = persisted_root(target).ok_or(Error::InvalidPath)?;
        let target_relative = target.split_once('\\').map_or("", |(_, rest)| rest);
        let target = self.create_key(root, target_relative)?;
        let source_identity = canonical(&source);
        let mut stamps = Vec::new();
        for key in incoming.keys.values() {
            let identity = canonical(&key.path);
            if is_root(&key.path) || (identity != source_identity && !identity.starts_with(&format!("{}\\", source_identity))) { continue; }
            let relative = if identity == source_identity { String::new() } else { identity.strip_prefix(&(source_identity.clone() + "\\")).ok_or(Error::InvalidPath)?.to_string() };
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
