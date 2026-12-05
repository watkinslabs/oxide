//! Object-wide handle count: how many handles in every process table
//! reference one object. A name's lifetime is the object's own (`tree`).
use super::*;
const MAX_OBJECT_HANDLES: u32 = u32::MAX;

pub(in super::super) fn retain_handle(object: &NtObject) -> bool {
    let retained = object.handle_refs.fetch_update(Ordering::AcqRel, Ordering::Acquire,
        |count| if count < MAX_OBJECT_HANDLES { Some(count + 1) } else { None }).is_ok();
    if retained { object.type_count.handle_opened(); }
    retained
}

/// Drop one handle reference; true when it was the object's last handle.
pub(in super::super) fn release_handle(object: &Arc<NtObject>) -> bool {
    let previous = object.handle_refs.fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| count.checked_sub(1));
    hal::kassert!(previous.is_ok(), "NT object handle count underflow");
    object.type_count.handle_closed();
    previous == Ok(1)
}
