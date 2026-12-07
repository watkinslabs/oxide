//! Queue classes accepted by a message wait, shared before and after parking.
use ipc::win32_window::queue_status::QS_SENDMESSAGE;

/// A wait is satisfied by posted work in `wake`, a posted arrival in
/// `changed`, or sent work in either. # C: O(queued messages + windows + sent work)
pub(super) fn queue(entry:&super::super::GuiEntry,tid:u64,wake:u32,changed:u32)->bool{
    let value = entry.windows.lock().queue_satisfies(tid,wake,changed)||((wake|changed)&QS_SENDMESSAGE!=0&&entry.sent.has_for_tid(tid));
    value
}
