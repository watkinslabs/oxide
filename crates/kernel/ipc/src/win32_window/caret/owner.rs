//! Canonical per-message-queue caret ownership.

use alloc::vec::Vec;
use super::{CaretImage, CaretPattern};
use super::super::{CaretCommit, CaretError, MessageQueue, WindowId, WindowManager};

fn queue_mut<'a>(manager: &'a mut WindowManager, tid: u64) -> Result<&'a mut MessageQueue, CaretError> {
    manager.queues.iter_mut().find(|(owner, _)| *owner == tid).map(|(_, queue)| queue).ok_or(CaretError::NoQueue)
}

fn owned_window(manager: &WindowManager, tid: u64, hwnd: WindowId) -> Result<(), CaretError> {
    let record = manager.get(hwnd).ok_or(CaretError::InvalidWindow)?;
    if record.owner_tid != tid { return Err(CaretError::WrongThread); }
    Ok(())
}

impl WindowManager {
    pub fn create_caret(&mut self, tid: u64, hwnd: WindowId, width: i32, height: i32) -> Result<CaretCommit, CaretError> {
        self.create_caret_pattern(tid,hwnd,width,height,super::CaretPattern::Solid)
    }

    /// Pattern belongs to the same queue state as caret geometry and visibility. # C: O(windows + queues)
    pub fn create_caret_pattern(&mut self,tid:u64,hwnd:WindowId,width:i32,height:i32,pattern:super::CaretPattern)->Result<CaretCommit,CaretError>{
        owned_window(self, tid, hwnd)?;
        let queue = queue_mut(self, tid)?;
        let transition = queue.caret.create_pattern(hwnd, width, height, pattern);
        queue.caret_image = None;
        queue.caret_generation = queue.caret_generation.wrapping_add(1);
        Ok(CaretCommit { transition, generation: queue.caret_generation })
    }

    /// Replace the caret with a private bitmap copy whose extent is the
    /// caret's; the image lives with the queue until the next creation.
    /// # C: O(windows + queues)
    pub fn create_caret_bitmap(&mut self, tid: u64, hwnd: WindowId, width: i32, height: i32, pixels: Vec<u32>) -> Result<CaretCommit, CaretError> {
        if width <= 0 || height <= 0 || pixels.len() != width as usize * height as usize { return Err(CaretError::InvalidImage); }
        owned_window(self, tid, hwnd)?;
        let queue = queue_mut(self, tid)?;
        let serial = queue.caret_generation.wrapping_add(1);
        let transition = queue.caret.create_pattern(hwnd, width, height, CaretPattern::Bitmap { serial });
        queue.caret_image = Some(CaretImage { serial, width, height, pixels });
        queue.caret_generation = serial;
        Ok(CaretCommit { transition, generation: serial })
    }

    /// The caller queue's bitmap copy, when `serial` still names it. # C: O(queues)
    pub fn caret_image(&self, tid: u64, serial: u64) -> Option<&CaretImage> {
        self.queues.iter().find(|(owner, _)| *owner == tid)?.1.caret_image.as_ref().filter(|image| image.serial == serial)
    }

    pub fn destroy_caret(&mut self, tid: u64) -> Result<CaretCommit, CaretError> {
        let queue = queue_mut(self, tid)?;
        let transition = queue.caret.destroy().ok_or(CaretError::NoCaret)?;
        queue.caret_generation = queue.caret_generation.wrapping_add(1);
        Ok(CaretCommit { transition, generation: queue.caret_generation })
    }

    pub fn set_caret_pos(&mut self, tid: u64, x: i32, y: i32) -> Result<CaretCommit, CaretError> {
        let queue = queue_mut(self, tid)?;
        let transition = queue.caret.set_pos(x, y).ok_or(CaretError::NoCaret)?;
        queue.caret_generation = queue.caret_generation.wrapping_add(1);
        Ok(CaretCommit { transition, generation: queue.caret_generation })
    }

    pub fn show_caret(&mut self, tid: u64, hwnd: Option<WindowId>) -> Result<CaretCommit, CaretError> {
        if let Some(hwnd) = hwnd { owned_window(self, tid, hwnd)?; }
        let queue = queue_mut(self, tid)?;
        let transition = queue.caret.show(hwnd).ok_or(CaretError::NoCaret)?;
        queue.caret_generation = queue.caret_generation.wrapping_add(1);
        Ok(CaretCommit { transition, generation: queue.caret_generation })
    }

    pub fn hide_caret(&mut self, tid: u64, hwnd: Option<WindowId>) -> Result<CaretCommit, CaretError> {
        if let Some(hwnd) = hwnd { owned_window(self, tid, hwnd)?; }
        let queue = queue_mut(self, tid)?;
        let transition = queue.caret.hide(hwnd).ok_or(CaretError::NoCaret)?;
        queue.caret_generation = queue.caret_generation.wrapping_add(1);
        Ok(CaretCommit { transition, generation: queue.caret_generation })
    }
}
