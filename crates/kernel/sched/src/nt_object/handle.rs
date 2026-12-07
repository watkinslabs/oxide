use alloc::{string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use sync::{Spinlock, TaskList as TaskListClass};

#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
use crate::live::WaitList;
use super::{namespace, lookup_directory, NtCompletionPort, NtDeleteOnClose, NtFileInfo, NtFileShare,
    NtJob, NtObject, NtObjectType, NtPipeEndpoint, NtSection, NtToken};

/// Largest number of entries one table holds.
const MAX_HANDLE_ENTRIES: usize = 0x00ff_ffff;
/// Low handle bits that carry caller tags and never select an entry.
const HANDLE_TAG_SHIFT: u32 = 2;
const INVALID_HANDLE: u32 = u32::MAX;

/// Opaque process-local NT handle. A value is `(slot + 1) << 2`: handles are
/// multiples of four, the two low tag bits are ignored, and the lowest free
/// slot is reused, as the object server numbers them.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct NtHandle(u32);

impl NtHandle {
    /// The invalid native handle sentinel. # C: O(1)
    pub const fn invalid() -> Self { Self(INVALID_HANDLE) }

    /// Return the ABI representation of this handle. # C: O(1)
    pub const fn raw(self) -> u32 { self.0 }

    /// Construct a handle from its native ABI representation. # C: O(1)
    pub const fn from_raw(raw: u32) -> Self { Self(raw) }

    pub(super) const fn from_slot(slot: usize) -> Self { Self(((slot as u32) + 1) << HANDLE_TAG_SHIFT) }

    /// Table slot this value names, tag bits ignored. # C: O(1)
    pub(super) const fn slot(self) -> Option<usize> {
        let index = self.0 >> HANDLE_TAG_SHIFT;
        if index == 0 || index as usize > MAX_HANDLE_ENTRIES { None } else { Some(index as usize - 1) }
    }
}

/// One live handle as a table snapshot lists it.
pub struct HandleEntry { pub handle: NtHandle, pub object: Arc<NtObject>, pub access: u32, pub flags: u32 }

#[derive(Default)]
struct Entry {
    object: Option<Arc<NtObject>>,
    access: u32,
    flags: u32,
}

/// Process-local native handle table.
pub struct NtHandleTable {
    entries: Spinlock<Vec<Entry>, TaskListClass>,
    /// The process terminated: its handles were closed and the table admits
    /// none. Written and read under `entries`.
    terminated: AtomicBool,
    next_object_id: AtomicU64,
    /// Identity of this table among every process's, naming the process a
    /// per-handle close hook belongs to.
    id: u64,
    /// Process id of the owning process (0: none), the scope a close's
    /// cancellation names.
    pid: u32,
    /// The single per-process wait list: every synchronizable object this
    /// table holds and every window queue of the same process signal here, so
    /// one wait covers both (`31i§1` fanout).
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    waiters: Arc<WaitList>,
}

impl NtHandleTable {
    /// Create an empty handle table owned by no process. # C: O(1)
    pub fn new() -> Self { Self::for_process(0) }

    /// Create the empty handle table of process `pid`. # C: O(1)
    pub fn for_process(pid: u32) -> Self {
        static NEXT_TABLE: AtomicU64 = AtomicU64::new(1);
        Self { entries: Spinlock::new(Vec::new()), terminated: AtomicBool::new(false), next_object_id: AtomicU64::new(1),
            id: NEXT_TABLE.fetch_add(1, Ordering::Relaxed), pid,
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            waiters: Arc::new(WaitList::new()) }
    }

    /// Allocate a fresh stable object identity from this process. # C: O(1)
    pub fn new_object(&self, kind: NtObjectType) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        NtObject::new(kind, id)
    }

    /// Resolve a named NT directory in the canonical object namespace and
    /// install a process-local handle for it. # C: O(N_namespace + N_handles)
    pub fn open_directory(&self, path: &str, access: u32) -> Option<NtHandle> {
        let object = lookup_directory(path)?;
        self.insert(object, access)
    }

    /// Allocate an event object with a process-local identity. # C: O(1)
    pub fn new_event(&self, manual_reset: bool, initial_state: bool) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        NtObject::new_event(id, manual_reset, initial_state)
    }

    /// Allocate a counting semaphore with a stable native object identity. # C: O(1)
    pub fn new_semaphore(&self, initial: i64, maximum: i64) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        NtObject::new_semaphore(id, initial, maximum)
    }

    /// Allocate a keyed-event rendezvous point with a stable identity. # C: O(1)
    pub fn new_keyed_event(&self) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        NtObject::new_keyed_event(id)
    }

    /// Allocate a thread-owned or unowned mutant with a stable identity. # C: O(1)
    pub fn new_mutant(&self, owner: Option<u64>) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        NtObject::new_mutant(id, owner)
    }

    /// Allocate one console-device object; waits observe `sync`. # C: O(1)
    pub fn new_condrv(&self, object: super::condrv::ConDrvObject, sync: Option<Arc<super::NtEvent>>) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        NtObject::new_condrv(id, object, sync)
    }

    /// Allocate one debug object with `flags`. # C: O(1)
    pub fn new_debug_object(&self, flags: u32) -> Arc<NtObject> {
        NtObject::new_debug_object(self.next_object_id.fetch_add(1, Ordering::Relaxed), flags)
    }

    /// Allocate one job object; waits on it observe the job's own signal. # C: O(1)
    pub fn new_job(&self) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        let job = NtJob::new();
        Arc::new(NtObject { event: Some(job.sync()), job: Some(job), ..NtObject::bare(NtObjectType::Job, id) })
    }

    /// Wrap one pipe end in a handle object. # C: O(1)
    pub fn new_named_pipe_endpoint(&self, endpoint: NtPipeEndpoint) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        let pipe = Arc::clone(endpoint.pipe());
        Arc::new(NtObject { pipe: Some(pipe), pipe_endpoint: Some(Arc::new(endpoint)), event: Some(super::object::fd_sync()), ..NtObject::bare(NtObjectType::NamedPipe, id) })
    }

    /// A writer handle object on a mailslot. # C: O(1)
    pub fn new_mailslot_writer(&self, writer: super::NtMailslotWriter) -> Arc<NtObject> {
        NtObject::new_mailslot_end(self.next_object_id.fetch_add(1, Ordering::Relaxed), super::NtMailslotEnd::Writer(writer))
    }

    /// A file object opening a file-system device itself. # C: O(1)
    pub fn new_fs_device_file(&self, device: super::NtFsDevice) -> Arc<NtObject> {
        NtObject::new_fs_device_file(self.next_object_id.fetch_add(1, Ordering::Relaxed), device)
    }

    /// Allocate a waitable NT timer with a stable identity. # C: O(1)
    pub fn new_timer(&self, manual_reset: bool) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        NtObject::new_timer(id, manual_reset)
    }

    pub fn new_completion_port(&self, concurrency: u32) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        Arc::new(NtObject { completion: Some(Arc::new(NtCompletionPort::new(concurrency))), ..NtObject::bare(NtObjectType::CompletionPort, id) })
    }

    /// Allocate an activation-context identity with one caller reference. # C: O(1)
    pub fn new_activation_context(&self) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        NtObject::new_activation_context(id)
    }

    /// Allocate a registry-key object identity for the NT registry owner. # C: O(1)
    pub fn new_key(&self) -> Arc<NtObject> {
        self.new_object(NtObjectType::Key)
    }
    /// A handle-table object naming `token`. # C: O(1)
    pub fn duplicate_token(&self, token: Arc<NtToken>) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        NtObject::duplicate_token(id, token)
    }

    /// A fresh Windows socket file object (an open of `\\Device\\Afd`). # C: O(1)
    pub fn new_socket(&self, options: u32) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        NtObject::new_socket(id, super::NtSocket::new(options), options)
    }

    /// Wrap one VFS open description in a process-local NT object. # C: O(1)
    pub fn new_file(&self, file: vfs::FileRef) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        NtObject::new_file(id, file)
    }

    /// Wrap a VFS open description with a claimed Windows sharing mode. # C: O(1)
    pub fn new_file_with_share(&self, file: vfs::FileRef, share: Arc<NtFileShare>) -> Arc<NtObject> {
        self.new_file_with_share_and_delete(file, share, false)
    }

    /// Wrap a VFS file with sharing and final-close deletion state. # C: O(1)
    pub fn new_file_with_share_and_delete(&self, file: vfs::FileRef, share: Arc<NtFileShare>, delete: bool) -> Arc<NtObject> {
        let info = NtFileInfo::from_file(file.as_ref(), 0);
        self.new_file_with_share_and_delete_and_info(file, share, delete, info)
    }

    /// Wrap a VFS file with sharing, deletion, and Windows descriptor metadata. # C: O(1)
    pub fn new_file_with_share_and_delete_and_info(&self, file: vfs::FileRef, share: Arc<NtFileShare>, delete: bool, info: NtFileInfo) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        let delete_state = NtDeleteOnClose::new(file.as_ref(), delete);
        NtObject::new_file_with_share_and_info(id, file, info, Some(share), delete_state)
    }

    /// Allocate a pagefile-backed section object over `memory`. # C: O(1)
    pub fn new_section(&self, size: usize, memory: super::SectionMemory) -> Option<Arc<NtObject>> {
        self.new_section_with_flags(size, 0, memory)
    }
    /// Allocate a pagefile-backed section with protocol-visible flags. # C: O(1)
    pub fn new_section_with_flags(&self, size: usize, flags: u32, memory: super::SectionMemory) -> Option<Arc<NtObject>> {
        self.new_section_with_protection(size, flags, vmm::VmaProt::READ | vmm::VmaProt::WRITE | vmm::VmaProt::EXEC, memory)
    }
    /// Allocate a pagefile-backed section with maximum view protection. # C: O(1)
    pub fn new_section_with_protection(&self, size: usize, flags: u32, protection: vmm::VmaProt, memory: super::SectionMemory) -> Option<Arc<NtObject>> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        Some(NtObject::new_section(id, NtSection::new_with_protection(size, flags, protection, memory)?))
    }

    /// Wrap a VFS file in a section object. # C: O(1)
    pub fn new_file_section(&self, file: vfs::FileRef, size: usize) -> Arc<NtObject> {
        self.new_file_section_with_flags(file, size, 0)
    }
    /// Wrap a VFS file in a section carrying protocol-visible flags. # C: O(1)
    pub fn new_file_section_with_flags(&self, file: vfs::FileRef, size: usize, flags: u32) -> Arc<NtObject> {
        self.new_file_section_with_protection(file, size, flags, vmm::VmaProt::READ | vmm::VmaProt::WRITE | vmm::VmaProt::EXEC)
    }
    /// Wrap a VFS file in a section with maximum view protection. # C: O(1)
    pub fn new_file_section_with_protection(&self, file: vfs::FileRef, size: usize, flags: u32, protection: vmm::VmaProt) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        NtObject::new_section(id, NtSection::from_file_with_protection(file, size, flags, protection))
    }

    /// Wrap a VFS file in a section while retaining its mapping share claim. # C: O(1)
    pub fn new_file_section_with_share(&self, file: vfs::FileRef, size: usize, flags: u32, share: Arc<NtFileShare>) -> Arc<NtObject> {
        self.new_file_section_with_share_and_protection(file, size, flags, vmm::VmaProt::READ | vmm::VmaProt::WRITE | vmm::VmaProt::EXEC, share)
    }
    /// Wrap a VFS file in a section with sharing and maximum protection. # C: O(1)
    pub fn new_file_section_with_share_and_protection(&self, file: vfs::FileRef, size: usize, flags: u32, protection: vmm::VmaProt, share: Arc<NtFileShare>) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        NtObject::new_section(id, NtSection::from_file_with_share_and_protection(file, size, flags, protection, share))
    }

    /// Wrap one parsed image in an image-attributed section object; views
    /// hold `pages_share` when the image is laid out from another file.
    /// # C: O(1)
    pub fn new_image_section(&self, image: Arc<pe::ImageSection>, file: vfs::FileRef, pages: Arc<dyn vmm::FileBacking>, flags: u32,
        share: Option<Arc<NtFileShare>>, pages_share: Option<Arc<NtFileShare>>) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        NtObject::new_section(id, NtSection::from_image(image, file, pages, flags, share, pages_share))
    }

    /// Allocate a symbolic-link object with one immutable target. # C: O(1)
    pub fn new_symbolic_link(&self, target: String) -> Arc<NtObject> {
        let id = self.next_object_id.fetch_add(1, Ordering::Relaxed);
        NtObject::new_symbolic_link(id, target)
    }

    /// Insert an object with its granted access mask and return its handle. # C: O(N)
    pub fn insert(&self, object: Arc<NtObject>, access: u32) -> Option<NtHandle> {
        if !namespace::retain_handle(&object) { return None; }
        let result = { let mut entries = self.entries.lock(); self.insert_locked(&mut entries, object.clone(), access) };
        if result.is_none() { release(&object); }
        result
    }

    fn insert_locked(&self, entries: &mut Vec<Entry>, object: Arc<NtObject>, access: u32) -> Option<NtHandle> {
        if self.terminated.load(Ordering::Acquire) { return None; }
        let index = entries.iter().position(|entry| entry.object.is_none()).unwrap_or(entries.len());
        if index >= MAX_HANDLE_ENTRIES { return None; }
        if index == entries.len() {
            entries.try_reserve(1).ok()?;
            entries.push(Entry::default());
        }
        let entry = &mut entries[index];
        entry.object = Some(object);
        entry.access = access;
        entry.flags = 0;
        Some(NtHandle::from_slot(index))
    }

    /// Resolve a live handle whose granted rights include `required_access`. # C: O(1)
    pub fn get(&self, handle: NtHandle, required_access: u32) -> Option<Arc<NtObject>> {
        let index = handle.slot()?;
        let entries = self.entries.lock();
        let entry = entries.get(index)?;
        if entry.access & required_access != required_access { return None; }
        entry.object.clone()
    }

    /// Object and granted rights of one live entry, from one snapshot. # C: O(1)
    pub(super) fn entry(&self, handle: NtHandle) -> Option<(Arc<NtObject>, u32)> {
        let index = handle.slot()?;
        let entries = self.entries.lock();
        let entry = entries.get(index)?;
        Some((entry.object.clone()?, entry.access))
    }

    pub fn contains(&self, handle: NtHandle) -> bool {
        self.get(handle, 0).is_some()
    }

    /// Return every live handle value, in table order, from one
    /// lock-consistent snapshot. # C: O(N)
    pub fn live_handles(&self) -> Vec<NtHandle> {
        self.entries.lock().iter().enumerate()
            .filter(|(_, entry)| entry.object.is_some())
            .map(|(index, _)| NtHandle::from_slot(index))
            .collect()
    }

    /// Every live entry, in table order, from one snapshot. # C: O(N)
    pub fn snapshot(&self) -> Vec<HandleEntry> {
        self.entries.lock().iter().enumerate().filter_map(|(slot, entry)| entry.object.as_ref().map(|object|
            HandleEntry { handle: NtHandle::from_slot(slot), object: Arc::clone(object), access: entry.access, flags: entry.flags })).collect()
    }

    /// Return the number of live handles in this process table from one
    /// lock-consistent snapshot. # C: O(N)
    pub fn live_handle_count(&self) -> u32 {
        self.entries.lock().iter().filter(|entry| entry.object.is_some()).count() as u32
    }

    /// Return the widest rights this table grants over `object`, or `None` when
    /// it holds no handle to it. Inheritance uses this so a child receives the
    /// rights its parent actually holds, never a mask chosen by the caller.
    /// # C: O(N)
    pub fn granted_access_for(&self, object: &Arc<NtObject>) -> Option<u32> {
        let entries = self.entries.lock();
        entries.iter()
            .filter(|entry| entry.object.as_ref().is_some_and(|held| Arc::ptr_eq(held, object)))
            .map(|entry| entry.access)
            .reduce(|widest, access| widest | access)
    }

    /// Return the rights granted to a live handle without resolving its object.
    /// # C: O(1)
    pub fn access(&self, handle: NtHandle) -> Option<u32> {
        let index = handle.slot()?;
        let entries = self.entries.lock();
        let entry = entries.get(index)?;
        if entry.object.is_none() { return None; }
        Some(entry.access)
    }

    /// Return the live handle count for the object named by `handle` while
    /// holding the table lock, so object queries cannot observe a torn count.
    /// # C: O(N)
    pub fn handle_count(&self, handle: NtHandle) -> Option<u32> {
        let index = handle.slot()?;
        let entries = self.entries.lock();
        let entry = entries.get(index)?;
        let object = entry.object.as_ref()?;
        Some(object.handle_refs.load(Ordering::Acquire) as u32)
    }

    /// Return the granted rights and live object-handle count from one table
    /// snapshot for `NtQueryObject`. # C: O(N)
    pub fn access_and_handle_count(&self, handle: NtHandle) -> Option<(u32, u32)> {
        let index = handle.slot()?;
        let entries = self.entries.lock();
        let entry = entries.get(index)?;
        let object = entry.object.as_ref()?;
        let count = object.handle_refs.load(Ordering::Acquire) as u32;
        Some((entry.access, count))
    }

    /// Return the user-visible handle flags. # C: O(1)
    pub fn flags(&self, handle: NtHandle) -> Option<u32> {
        let index = handle.slot()?;
        let entries = self.entries.lock();
        let entry = entries.get(index)?;
        (entry.object.is_some()).then_some(entry.flags)
    }

    /// Update the user-visible inherit/protect-from-close flags. # C: O(1)
    pub fn set_flags(&self, handle: NtHandle, flags: u32) -> Option<()> {
        let index = handle.slot()?;
        let mut entries = self.entries.lock();
        let entry = entries.get_mut(index)?;
        if entry.object.is_none() { return None; }
        entry.flags = flags;
        Some(())
    }

    /// Give a live, closable handle new rights and flags in place: a
    /// same-process duplicate that closes its source keeps the source's value.
    /// # C: O(1)
    pub fn reassign(&self, handle: NtHandle, access: u32, flags: u32) -> Option<()> {
        let index = handle.slot()?;
        let mut entries = self.entries.lock();
        let entry = entries.get_mut(index)?;
        if entry.object.is_none() || entry.flags & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0 { return None; }
        entry.access = access;
        entry.flags = flags;
        Some(())
    }

    /// Test whether a user close is prohibited by the handle flags. # C: O(1)
    pub fn is_protected_from_close(&self, handle: NtHandle) -> bool {
        self.flags(handle).is_some_and(|flags| flags & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0)
    }

    /// Close one handle and release its object reference after table removal. # C: O(1)
    pub fn close(&self, handle: NtHandle) -> bool {
        self.close_with_last(handle).is_some()
    }

    /// Consume a source handle as part of a successful duplicate operation.
    /// # C: O(N_handles)
    pub fn close_duplicate_source(&self, handle: NtHandle) -> bool {
        self.close_with_last_inner(handle, false).is_some()
    }

    /// Close one handle and report whether it was the final handle for its
    /// shared object. The result is computed while table removal is
    /// serialized, so paired external resources are released exactly once.
    /// # C: O(N_handles)
    pub fn close_with_last(&self, handle: NtHandle) -> Option<bool> {
        self.close_with_last_inner(handle, false)
    }

    fn close_with_last_inner(&self, handle: NtHandle, duplicate_source: bool) -> Option<bool> {
        let object = self.take_entry(handle, duplicate_source).ok()?;
        self.handle_closed(&object, handle);
        self.process_handle_closed(&object);
        Some(release(&object))
    }

    /// Identity of this table among every process's. # C: O(1)
    pub fn id(&self) -> u64 { self.id }

    /// Per-handle close hook, run for every handle this table drops: a key
    /// retires the notification registered through this very handle.
    /// # C: O(N_watches)
    fn handle_closed(&self, object: &Arc<NtObject>, handle: NtHandle) {
        if let Some(key) = object.registry_key() { key.handle_closed(self.id, handle.raw()); }
    }

    /// Close hook of one handle a user close removed: the process's last
    /// handle to an object other processes keep cancels its operations
    /// that report only through a completion port. # C: O(N_handles)
    fn process_handle_closed(&self, object: &Arc<NtObject>) {
        if object.handle_count() <= 1 { return; }
        let held = self.entries.lock().iter().any(|entry| entry.object.as_ref().is_some_and(|held| Arc::ptr_eq(held, object)));
        if !held { object.cancel_io(super::IoCancel::PortClose { pid: self.pid }); }
    }

    /// Close one handle with a single table decision: an absent entry is
    /// `Invalid`, a protected one `AccessDenied` (not closable) and stays.
    /// Returns the closed object and whether this was its last handle.
    /// # C: O(1)
    pub fn close_checked(&self, handle: NtHandle) -> Result<(Arc<NtObject>, bool), HandleError> {
        let object = self.take_entry(handle, false)?;
        self.handle_closed(&object, handle);
        self.process_handle_closed(&object);
        let last = release(&object);
        Ok((object, last))
    }

    fn take_entry(&self, handle: NtHandle, duplicate_source: bool) -> Result<Arc<NtObject>, HandleError> {
        let index = handle.slot().ok_or(HandleError::Invalid)?;
        let mut entries = self.entries.lock();
        let entry = entries.get_mut(index).ok_or(HandleError::Invalid)?;
        if entry.object.is_none() { return Err(HandleError::Invalid); }
        if !duplicate_source && entry.flags & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0 { return Err(HandleError::AccessDenied); }
        let object = entry.object.take().ok_or(HandleError::Invalid)?;
        entry.access = 0;
        entry.flags = 0;
        Ok(object)
    }
    /// Duplicate a handle with a subset of its granted rights. # C: O(1)
    pub fn duplicate(&self, handle: NtHandle, desired_access: u32) -> Option<NtHandle> {
        let index = handle.slot()?;
        let object = {
            let entries = self.entries.lock();
            let entry = entries.get(index)?;
            if entry.access & desired_access != desired_access {
                return None;
            }
            entry.object.clone()?
        };
        if !namespace::retain_handle(&object) { return None; }
        let result = {
            let mut entries = self.entries.lock();
            let valid = entries.get(index).is_some_and(|entry|
                entry.access & desired_access == desired_access
                && entry.object.as_ref().is_some_and(|candidate| Arc::ptr_eq(candidate, &object)));
            if valid { self.insert_locked(&mut entries, object.clone(), desired_access) } else { None }
        };
        if result.is_none() { release(&object); }
        result
    }

    /// Wake wait-multiple callers after a state-bearing object changes. # C: O(N_waiters)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub fn wake_waiters(&self) { self.waiters.wake_all(); }

    /// Return the process-local fanout list used by wait-multiple predicates. # C: O(1)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub fn waiters(&self) -> &WaitList { &self.waiters }

    /// Share the process wait list with another signaller of the same process,
    /// so a window message queue and the objects wake one list. # C: O(1)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub fn waiter_list(&self) -> Arc<WaitList> { Arc::clone(&self.waiters) }
}

impl NtHandleTable {
    /// Process termination closes every handle the process holds: the object
    /// table goes with the process, not with the last reference to the
    /// process, so an object a dead process kept open (its own thread or
    /// process, a named event) is released and its name unlinked now. The
    /// table admits no handle afterwards. # C: O(N_handles + N_namespace)
    pub fn close_all(&self) {
        let entries = {
            let mut entries = self.entries.lock();
            self.terminated.store(true, Ordering::Release);
            core::mem::take(&mut *entries)
        };
        self.release_all(entries);
    }

    fn release_all(&self, entries: Vec<Entry>) {
        for (slot, entry) in entries.into_iter().enumerate() {
            if let Some(object) = entry.object { self.handle_closed(&object, NtHandle::from_slot(slot)); release(&object); }
        }
    }
}

impl Drop for NtHandleTable {
    fn drop(&mut self) {
        let entries = core::mem::take(&mut *self.entries.lock());
        self.release_all(entries);
    }
}

#[path = "handle/checked.rs"]
mod checked;
pub use checked::HandleError;
#[path = "handle/inherit.rs"]
mod inherit;
pub use inherit::HANDLE_FLAG_INHERIT;
/// Handle flag refusing a user close.
pub const HANDLE_FLAG_PROTECT_FROM_CLOSE: u32 = 0x2;
#[cfg(test)]
#[path = "handle/inherit_tests.rs"]
mod inherit_tests;

#[cfg(test)]
#[path = "handle/lifetime_tests.rs"]
mod lifetime_tests;

#[cfg(test)]
#[path = "handle/granted_access_tests.rs"]
mod granted_access_tests;

/// Drop one handle reference; the last handle to a job runs its close
/// rule, to a device file queues its CLOSE IRP, to a device manager
/// destroys it (`31gi§2`).
/// # C: O(N_namespace) plus a kill-on-close termination or manager teardown
fn release(object: &Arc<NtObject>) -> bool {
    let last = namespace::release_handle(object);
    if last {
        if let Some(job) = object.job() { job.last_handle_closed(); }
        if let Some(debug) = object.debug() { super::debug_close(&debug); }
        if let Some(port) = object.completion() { port.last_handle_closed(); }
        if let Some(endpoint) = object.pipe_endpoint() { endpoint.close_end(); }
        if let Some(end) = object.mailslot_end() { end.close_end(); }
        if let Some(key) = object.registry_key() { key.last_handle_closed(super::STATUS_HANDLES_CLOSED); }
        if let Some(socket) = object.socket() { super::socket::last_handle_closed(socket); }
        object.close_dir_watches();
        if object.device_file().is_some() {
            super::driver::NtDeviceManager::file_closed(object, crate::current().and_then(super::driver::NtDeviceManager::requester));
        }
        if let Some(manager) = object.device_manager() { manager.destroy(); }
    }
    last
}

impl Default for NtHandleTable {
    fn default() -> Self { Self::new() }
}
