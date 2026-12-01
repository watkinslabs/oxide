//! Directory search filter carried by the NT file object, so every handle to
//! one open shares it as it shares the directory cursor.
use alloc::vec::Vec;
use super::NtObject;
impl NtObject {
    /// Stored filter: `None` = never queried, `Some(None)` = every entry.
    /// # C: O(mask); # Lk: dir_query
    pub fn dir_query_mask(&self) -> Option<Option<Vec<u16>>> { self.dir_query.lock().clone() }
    /// Record the filter the latest query established. # C: O(1); # Lk: dir_query
    pub fn set_dir_query_mask(&self, mask: Option<Vec<u16>>) { *self.dir_query.lock() = Some(mask); }
}
