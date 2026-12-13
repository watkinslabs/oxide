//! Publish a D3DKMT bitmap and its DC under a single client lifetime gate.
//! No caller access or projection takes place under the GDI spinlock.
use super::{client, lifecycle::{ClientGate, entry_for_current}, GDI};
use ipc::win32_gdi::{CallerPixels, MemoryDcLayout, Rgb, GdiError};
use alloc::vec::Vec;

/// A failed output write must retire both client entries and both objects.
/// # C: O(processes + objects + palette entries)
pub(crate) fn create_memory_dc_for_current(device: u32, layout: MemoryDcLayout, pixels: CallerPixels, table: Vec<Rgb>,
    output: impl FnOnce(u32,u32) -> bool) -> Result<(),GdiError> {
    let invalid = GdiError::NoSuchObject;
    let gate = ClientGate::acquire_current().map_err(|_| invalid)?;
    let cur = sched::live::current().ok_or(invalid)?;
    let pid = client::current_process_id().map_err(|_| invalid)?;
    let (binding, dc, bitmap, state) = {
        let mut entries = GDI.lock();
        let index = entry_for_current(&mut entries,&cur.thread_group).map_err(|_| invalid)?;
        let entry = &mut entries[index];
        let (dc, bitmap) = entry.state.create_memory_dc(device,layout,pixels,table)?;
        let state = match entry.state.text_state(dc) {
            Ok(state) => state,
            Err(error) => { entry.state.destroy_memory_dc(dc,bitmap)?; return Err(error); }
        };
        (entry.client,dc,bitmap,state)
    };
    let published = binding.is_none_or(|b| b.publish_handle(&gate,bitmap,pid).is_ok()
        && b.publish_dc_state(&gate,dc,pid,state).is_ok());
    if published && output(dc,bitmap) { return Ok(()); }
    if let Some(b) = binding {
        let _ = b.delete_handle(&gate,dc);
        let _ = b.delete_handle(&gate,bitmap);
    }
    let mut entries = GDI.lock();
    let index = entry_for_current(&mut entries,&cur.thread_group).map_err(|_| invalid)?;
    entries[index].state.destroy_memory_dc(dc,bitmap)?;
    Err(invalid)
}
