//! The handles a new process starts with, planned before its image is
//! built so the parameter block carries their child-side values: the
//! parent's inheritable handles at their own values (all, or a handle list
//! plus the standard handles) when inheritance is asked for, a duplicate
//! of the parent's console reference, and otherwise duplicates of the
//! standard handles. The returned table is moved into the child's.

use sched::nt_object::NtHandleTable;
use crate::nt_process_create_attrs as attrs;

/// Child handle table seed and the console and standard handle values the
/// child's parameters carry.
pub(crate) struct ChildHandles { pub table: NtHandleTable, pub console: u64, pub standard: [u64; 3] }

fn handle_value(raw: u64) -> Option<u32> { (raw != 0 && raw <= u32::MAX as u64).then_some(raw as u32) }

/// Plan the child's handles from `parent`'s table. # C: O(N_parent + N_list)
pub(crate) fn plan(parent: &NtHandleTable, inherit: bool, list: Option<alloc::vec::Vec<u32>>, console: u64, standard: [u64; 3]) -> ChildHandles {
    let table = NtHandleTable::new();
    let mut standard = standard;
    if inherit {
        let list = list.map(|mut list| { list.extend(standard.iter().filter_map(|raw| handle_value(*raw))); list });
        table.inherit_from(parent, list.as_deref());
    }
    let console = if attrs::console_is_handle(console) {
        table.duplicate_from(parent, console as u32).map_or(0, |handle| u64::from(handle.raw()))
    } else { console };
    if !inherit {
        for slot in &mut standard {
            *slot = handle_value(*slot).and_then(|raw| table.duplicate_from(parent, raw)).map_or(0, |handle| u64::from(handle.raw()));
        }
    }
    ChildHandles { table, console, standard }
}

/// The handle list a creation's handle-list record names. # C: O(N_list)
pub(crate) fn read_list(record: attrs::PsAttribute) -> Result<alloc::vec::Vec<u32>, u64> {
    let count = attrs::handle_list_count(record.size).ok_or(super::INVALID_PARAMETER)?;
    (0..count).map(|index| {
        let address = record.value.checked_add(index * 8).ok_or(super::INVALID_PARAMETER)?;
        uaccess::get_user_u64(address).map(|raw| raw as u32).map_err(|_| super::INVALID_PARAMETER)
    }).collect()
}
