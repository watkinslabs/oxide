//! Per-file syncobj handle tables (`drm_file.syncobj_xa`): handles start at
//! 1 and reuse the lowest free number, as an allocating xarray does.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use sync::Spinlock;

use super::object::Syncobj;

struct FileTable { card_id: u32, token: u64, handles: BTreeMap<u32, Arc<Syncobj>> }

/// Handle-table lock: a leaf below the syncobj slots of the objects it holds.
struct TableLock;
impl sync::LockClass for TableLock { fn rank() -> u16 { 97 } fn name() -> &'static str { "SyncobjTable" } }

static TABLES: Spinlock<Vec<FileTable>, TableLock> = Spinlock::new(Vec::new());

/// Look up `handle` in one file's table. # C: O(files + log handles)
pub(crate) fn find(card_id: u32, token: u64, handle: u32) -> Option<Arc<Syncobj>> {
    TABLES.lock().iter().find(|t| t.card_id == card_id && t.token == token)
        .and_then(|t| t.handles.get(&handle).cloned())
}

/// Publish `obj` under the lowest free handle. # C: O(files + handles)
pub(crate) fn insert(card_id: u32, token: u64, obj: Arc<Syncobj>) -> u32 {
    let mut tables = TABLES.lock();
    let idx = match tables.iter().position(|t| t.card_id == card_id && t.token == token) {
        Some(i) => i,
        None => { tables.push(FileTable { card_id, token, handles: BTreeMap::new() }); tables.len() - 1 }
    };
    let handles = &mut tables[idx].handles;
    let mut handle = 1u32;
    for k in handles.keys() { if *k != handle { break; } handle += 1; }
    handles.insert(handle, obj);
    handle
}

/// Withdraw `handle`; the reference is dropped by the caller after unlock.
/// # C: O(files + log handles)
pub(crate) fn remove(card_id: u32, token: u64, handle: u32) -> Option<Arc<Syncobj>> {
    TABLES.lock().iter_mut().find(|t| t.card_id == card_id && t.token == token)
        .and_then(|t| t.handles.remove(&handle))
}

/// File release: drop every handle of the file. # C: O(files + handles)
pub(crate) fn release_file(card_id: u32, token: u64) {
    let gone = {
        let mut tables = TABLES.lock();
        tables.iter().position(|t| t.card_id == card_id && t.token == token).map(|i| tables.swap_remove(i))
    };
    drop(gone);
}
