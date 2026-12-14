//! One durable runtime registry owner.
use super::*;
use ntsec::Subject;
impl RegistryStore {
    /// Load an existing database for `hive` or create a new one holding only
    /// its predefined roots, waiting for a contending session to finish.
    /// # C: O(file bytes)
    pub fn open(path: &Path, hive: Hive) -> Result<Self, Error> { Self::open_with_wait(path, hive, None, true) }

    /// Open only if no other session owns this database. A held lock answers
    /// `AlreadyServing` rather than parking, which is what lets a service
    /// decide it is a duplicate before it touches any shared endpoint.
    /// # C: O(file bytes)
    pub fn open_exclusive(path: &Path, hive: Hive) -> Result<Self, Error> { Self::open_with_wait(path, hive, None, false) }

    /// Open an account database exclusively; an absent one is created from the
    /// Default user hive when that exists, as the profile service copies the
    /// Default profile at first logon (`31ac§3`). A malformed Default hive
    /// fails rather than yielding an empty account. # C: O(file bytes)
    pub fn open_account_exclusive(path: &Path, default_user: &Path) -> Result<Self, Error> {
        Self::open_with_wait(path, Hive::Account, Some(default_user), false)
    }

    fn open_with_wait(path: &Path, hive: Hive, template: Option<&Path>, wait: bool) -> Result<Self, Error> {
        let lock_path = path.with_extension("oxide-registry.lock");
        let lock = OpenOptions::new().read(true).write(true).create(true).open(lock_path)?;
        let fd = lock.as_raw_fd();
        let operation = if wait { libc::LOCK_EX } else { libc::LOCK_EX | libc::LOCK_NB };
        // SAFETY: the descriptor belongs to the live sidecar File and remains open for the session.
        if unsafe { libc::flock(fd, operation) } != 0 {
            let error = io::Error::last_os_error();
            let raw = error.raw_os_error();
            if !wait && (raw == Some(libc::EWOULDBLOCK) || raw == Some(libc::EAGAIN)) { return Err(Error::AlreadyServing); }
            return Err(error.into());
        }
        let (registry, dirty) = match fs::symlink_metadata(path) {
            // An older-format file or out-of-hive records are rewritten before the
            // store serves, so no older format outlives the open.
            Ok(_) => {
                let (mut registry, rewrite) = Registry::load(path, hive)?;
                if registry.ensure_default_user()? || rewrite { registry.save(path)?; }
                (registry, false)
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                // A new database holds the predefined roots or the Default
                // user hive. Machine contents are written by machine setup
                // (`31x§2`), never by a hand-kept subset of it here.
                let registry = match template.map(fs::read) {
                    // The copy is re-secured for the account it now belongs to.
                    Some(Ok(bytes)) => { let mut copy = Registry::decode(&bytes, hive)?; copy.reassign_account(&security::hive_owner(Some(hive)))?; copy }
                    Some(Err(error)) if error.kind() != ErrorKind::NotFound => return Err(error.into()),
                    _ => { let mut fresh = Registry::new(hive); if hive == Hive::Machine { fresh.seed_control_set_link()?; } fresh }
                };
                let mut registry = registry; registry.ensure_default_user()?;
                registry.save(path)?;
                (registry, false)
            }
            Err(error) => return Err(error.into()),
        };
        Ok(Self { registry, path: path.to_path_buf(), _lock: lock, dirty, subscriptions: BTreeMap::new(), next_subscription: 1, fired: Vec::new() })
    }

    /// Borrow the live canonical registry session. # C: O(1)
    pub fn registry(&self) -> &Registry { &self.registry }

    /// Borrow the live registry and mark the session dirty. # C: O(1)
    pub fn registry_mut(&mut self) -> &mut Registry { self.dirty = true; &mut self.registry }

    /// Persist changes atomically; unchanged sessions do no I/O. # C: O(N_values)
    pub fn flush(&mut self) -> Result<(), Error> {
        if self.dirty { self.registry.save(&self.path)?; self.dirty = false; } Ok(())
    }

    /// Return whether the session has unflushed mutations. # C: O(1)
    pub fn is_dirty(&self) -> bool { self.dirty }

    /// Execute one typed registry operation as the database's owner. # C: O(depth log N)
    pub fn execute(&mut self, request: Request) -> Response { let owner = self.registry.owner_subject(); self.execute_as(request, &owner) }

    /// Execute one operation for a caller acting as `subject` (`31ac§3`):
    /// opens and creates are access-checked against the key's descriptor,
    /// every other operation needs its right in the handle's grant, and hive
    /// save and load need the backup and restore privileges. # C: O(depth log N + ACEs)
    pub fn execute_as(&mut self, request: Request, subject: &Subject) -> Response {
        self.try_execute(request, subject).unwrap_or_else(Response::Failure)
    }

    fn try_execute(&mut self, request: Request, subject: &Subject) -> Result<Response, Error> {
        use ntsec::{access as rights, subject::{SE_BACKUP_PRIVILEGE, SE_RESTORE_PRIVILEGE}};
        let privileged = |luid| if subject.has_privilege(luid) { Ok(()) } else { Err(Error::PrivilegeNotHeld) };
        let registry = &mut self.registry;
        Ok(match request {
            // The connection may run a request as any token it may assert.
            Request::As { subject: asserted, request } => {
                if !subject.may_assert(&asserted) { return Err(Error::AccessDenied); }
                return self.try_execute(*request, &asserted);
            }
            Request::Open { root, subkey, access, options } => { let start = registry.root_identity(root)?; registry.open_below(&start, &subkey, access, options, subject)? }
            Request::OpenRelative { key, subkey, access, options } => { let start = registry.live_handle_path(key)?; registry.open_below(&start, &subkey, access, options, subject)? }
            Request::Create { root, subkey, options, access, security, class } => {
                let start = registry.root_identity(root)?;
                let response = registry.create_below(&start, &subkey, options, access, security.as_deref(), &class, subject)?;
                self.after_create(response)
            }
            Request::CreateRelative { key, subkey, options, access, security, class } => {
                let start = registry.live_handle_path(key)?;
                let response = registry.create_below(&start, &subkey, options, access, security.as_deref(), &class, subject)?;
                self.after_create(response)
            }
            Request::Rename { key, name } => {
                registry.require(key, subject, rights::KEY_WRITE)?; registry.rename_key_handle(key, &name)?; self.dirty = true;
                let path = self.registry.live_handle_path(key)?; self.mark_changed(&path, REG_NOTIFY_CHANGE_NAME); Response::Success
            }
            Request::Set { key, name, value } => {
                registry.require(key, subject, rights::KEY_SET_VALUE)?;
                registry.admits_value(&registry.live_handle_path(key)?, &name, value.kind)?;
                registry.set_value_handle(key, &name, value)?; self.dirty = true;
                let path = self.registry.live_handle_path(key)?; self.mark_changed(&path, REG_NOTIFY_CHANGE_LAST_SET); Response::Success
            }
            Request::DeleteValue { key, name } => {
                registry.require(key, subject, rights::KEY_SET_VALUE)?; registry.delete_value_handle(key, &name)?; self.dirty = true;
                let path = self.registry.live_handle_path(key)?; self.mark_changed(&path, REG_NOTIFY_CHANGE_LAST_SET); Response::Success
            }
            Request::DeleteKey { key } => {
                registry.require(key, subject, rights::DELETE)?;
                let path = registry.live_handle_path(key).ok();
                registry.delete_key_handle(key)?; self.dirty = true;
                if let Some((parent, _)) = path.as_deref().and_then(|path| path.rsplit_once_separator()) { self.mark_changed(parent, REG_NOTIFY_CHANGE_NAME); }
                Response::Success
            }
            Request::Query { key, name } => { registry.require(key, subject, rights::KEY_QUERY_VALUE)?; Response::Value(registry.query_value_handle(key, &name)?) }
            Request::EnumKeys { key } => { registry.require(key, subject, rights::KEY_ENUMERATE_SUB_KEYS)?; Response::Keys(registry.subkeys_handle(key)?) }
            Request::EnumValues { key } => { registry.require(key, subject, rights::KEY_QUERY_VALUE)?; Response::Values(registry.values_handle(key)?) }
            Request::QueryKey { key } => Response::KeyInfo(registry.query_key_handle(key)?),
            Request::Close { key } => { registry.close_handle(key)?; self.subscriptions.retain(|_, state| state.key != key); Response::Success }
            Request::Flush { key } => {
                // A flush through a deleted key's handle reports the deletion.
                registry.live_handle_path(key)?;
                self.flush()?; Response::Success
            }
            Request::SaveHive { key } => { registry.live_handle_path(key)?; privileged(SE_BACKUP_PRIVILEGE)?; Response::Bytes(registry.export_handle(key)?) }
            Request::LoadHive { root, subkey, bytes } => { join_path(root.path(), &subkey)?; privileged(SE_RESTORE_PRIVILEGE)?; self.load_hive(root, &subkey, &bytes)?; Response::Success }
            Request::LoadHiveRelative { key, subkey, bytes } => { registry.live_handle_path(key)?; privileged(SE_RESTORE_PRIVILEGE)?; self.load_hive_relative(key, &subkey, &bytes)?; Response::Success }
            Request::QueryPath { key } => Response::Text(registry.path_for_handle(key)?),
            Request::Subscribe { key, filter, subtree } => {
                // Any filter is admitted; a change outside it simply never
                // completes this subscription.
                registry.live_handle_path(key)?;
                registry.require(key, subject, rights::KEY_NOTIFY)?;
                let id = self.next_subscription; self.next_subscription = self.next_subscription.saturating_add(1);
                self.subscriptions.insert(id, Subscription { key, filter, subtree }); Response::Subscription(id)
            }
            // Connection requests: the service answers them, never the store.
            Request::NotifyToken | Request::NotifyAttach { .. } => return Err(Error::InvalidFile),
            Request::Unsubscribe { subscription } => if self.subscriptions.remove(&subscription).is_some() { Response::Success } else { return Err(Error::MissingKey) },
            Request::QuerySecurity { key, info } => Response::Bytes(registry.query_security(key, info, subject)?),
            Request::SetSecurity { key, info, descriptor } => { registry.set_security(key, info, &descriptor, subject)?; self.dirty = true; Response::Success }
            Request::Unload { root, subkey } => { privileged(SE_RESTORE_PRIVILEGE)?; let path = registry.open_key(root, &subkey)?; registry.unload(&path)?; self.dirty = true; Response::Success }
            Request::UnloadRelative { key, subkey } => {
                let parent = registry.live_handle_path(key)?; privileged(SE_RESTORE_PRIVILEGE)?;
                let path = canonical(&join_path(&parent, &subkey)?); registry.unload(&path)?; self.dirty = true; Response::Success
            }
            Request::SetWriteTime { key, time } => {
                registry.require(key, subject, rights::KEY_SET_VALUE)?; let path = registry.live_handle_path(key)?;
                registry.keys.get_mut(&path).ok_or(Error::Deleted)?.modified = time; self.dirty = true; Response::Success
            }
            Request::Restore { key, bytes } => {
                let path = registry.live_handle_path(key)?; privileged(SE_RESTORE_PRIVILEGE)?;
                self.restore(&path, &bytes)?; Response::Success
            }
        })
    }

    /// Close every handle and watch one departed connection still held, as a
    /// process's key handles close when it exits. # C: O(N log N)
    pub(crate) fn release(&mut self, handles: impl IntoIterator<Item = KeyHandle>, subscriptions: impl IntoIterator<Item = u64>) {
        for handle in handles { let _ = self.execute(Request::Close { key: handle }); }
        for subscription in subscriptions { self.subscriptions.remove(&subscription); }
    }

    /// A change of kind `change` to the key at identity `changed`: every
    /// subscription on that key whose filter holds the change, and every one
    /// on a key above it that watches its subtree, fires, whoever subscribed
    /// and through whichever handle. A fired subscription is gone (one
    /// notification per request) and waits in `fired` for delivery.
    /// # C: O(N_subscriptions)
    fn mark_changed(&mut self, changed: &NameStr, change: u64) {
        let registry = &self.registry;
        // Native callers use a zero filter to request every change class.
        // Treating it as an empty mask silently leaves the one-shot watch
        // pending, which differs from Wine/Windows and is especially visible
        // to callers that omit REG_NOTIFY_CHANGE_* flags.
        let hit = |state: &Subscription| (state.filter == 0 || state.filter & change != 0) && registry.live_handle_path(state.key)
            .is_ok_and(|watched| *watched == *changed || state.subtree && below(changed, &watched));
        let fired: Vec<u64> = self.subscriptions.iter().filter(|(_, state)| hit(state)).map(|(id, _)| *id).collect();
        for id in &fired { self.subscriptions.remove(id); }
        self.fired.extend(fired);
    }

    /// The subscriptions fired since the last call, oldest first. # C: O(N)
    pub fn take_fired(&mut self) -> Vec<u64> { core::mem::take(&mut self.fired) }

    /// A key a create made is a new name in its parent and dirties the
    /// session. # C: O(N_subscriptions)
    fn after_create(&mut self, response: Response) -> Response {
        if let Response::Created { handle, created: true, .. } = response { self.dirty = true; self.created(handle); }
        response
    }

    fn created(&mut self, handle: KeyHandle) {
        let Ok(path) = self.registry.live_handle_path(handle) else { return };
        if let Some((parent, _)) = path.rsplit_once_separator() { let parent = parent.to_owned(); self.mark_changed(&parent, REG_NOTIFY_CHANGE_NAME); }
    }

    /// Replace the key at `path`'s values and subkeys with an exported
    /// hive's, atomically. # C: O(N_subtree + bytes)
    fn restore(&mut self, path: &NameStr, bytes: &[u8]) -> Result<(), Error> {
        let mut candidate = self.registry.clone();
        candidate.keys.retain(|identity, _| !below(identity, path));
        let display = { let key = candidate.keys.get_mut(path).ok_or(Error::Deleted)?; key.values.clear(); key.path.clone() };
        candidate.import_path(&display, bytes)?;
        self.registry = candidate; self.dirty = true;
        self.mark_changed(path, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET);
        Ok(())
    }

    fn load_hive(&mut self, root: Root, subkey: &NameStr, bytes: &[u8]) -> Result<(), Error> {
        let target = join_path(root.path(), subkey)?;
        self.commit_hive(target, bytes)
    }

    fn load_hive_relative(&mut self, key: KeyHandle, subkey: &NameStr, bytes: &[u8]) -> Result<(), Error> {
        let parent = self.registry.live_handle_path(key)?;
        // The loaded keys take the parent's own spelling, not its identity.
        let parent = self.registry.keys.get(&parent).ok_or(Error::Deleted)?.path.clone();
        let target = join_path(&parent, subkey)?;
        self.commit_hive(target, bytes)
    }

    fn commit_hive(&mut self, target: Name, bytes: &[u8]) -> Result<(), Error> {
        let mut candidate = self.registry.clone();
        candidate.import_path(&target, bytes)?;
        self.registry = candidate;
        self.dirty = true;
        Ok(())
    }
}
