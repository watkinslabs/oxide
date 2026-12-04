use std::cell::Cell;
use std::sync::{Arc, Mutex};

use block::{BlockDevice, BlockError, BlockOp, BlockRequest, KResult};
use drv_loop::{Backing, LoopDevice, Window};

std::thread_local! {
    static PREEMPT_DEPTH: Cell<i64> = const { Cell::new(0) };
}

fn preempt_up() { PREEMPT_DEPTH.with(|depth| depth.set(depth.get() + 1)); }
fn preempt_down() { PREEMPT_DEPTH.with(|depth| depth.set(depth.get() - 1)); }
static COUNTING_PREEMPT: sync::PreemptOps =
    sync::PreemptOps { disable: preempt_up, enable: preempt_down };

struct Probe { bytes: Mutex<Vec<u8>> }

impl Probe {
    fn new(len: usize) -> Arc<Self> { Arc::new(Self { bytes: Mutex::new(vec![0; len]) }) }

    fn assert_sleepable() {
        assert_eq!(PREEMPT_DEPTH.with(Cell::get), 0,
            "loop backing callbacks may sleep and must run with preemption enabled");
    }
}

impl Backing for Probe {
    fn size_bytes(&self) -> u64 { Self::assert_sleepable(); self.bytes.lock().unwrap().len() as u64 }

    fn read_at(&self, off: u64, buf: &mut [u8]) -> KResult<usize> {
        Self::assert_sleepable();
        let bytes = self.bytes.lock().unwrap();
        let start = usize::try_from(off).map_err(|_| BlockError::Eio)?;
        if start >= bytes.len() { return Ok(0); }
        let len = buf.len().min(bytes.len() - start);
        buf[..len].copy_from_slice(&bytes[start..start + len]);
        Ok(len)
    }

    fn write_at(&self, off: u64, buf: &[u8]) -> KResult<usize> {
        Self::assert_sleepable();
        let mut bytes = self.bytes.lock().unwrap();
        let start = usize::try_from(off).map_err(|_| BlockError::Eio)?;
        let end = start.checked_add(buf.len()).ok_or(BlockError::Eio)?;
        if end > bytes.len() { return Err(BlockError::Eio); }
        bytes[start..end].copy_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&self) -> KResult<()> { Self::assert_sleepable(); Ok(()) }
    fn writable(&self) -> bool { Self::assert_sleepable(); true }
}

/// Backing files are ordinary filesystem objects: reads, writes and barriers
/// can all park on page, journal or device completion. The loop configuration
/// guard must serialize replacement without turning that whole span atomic.
#[test]
fn backing_callbacks_run_with_preemption_enabled() {
    sync::set_preempt_ops(&COUNTING_PREEMPT);
    PREEMPT_DEPTH.with(|depth| depth.set(0));
    let dev = LoopDevice::new(0);
    dev.bind(Probe::new(4096), Window::default(), 0, 512).expect("bind");
    let mut write = BlockRequest { op: BlockOp::Write, len_blocks: 1,
        buffer: vec![0x5a; 512], ..Default::default() };
    dev.submit_sync(&mut write).expect("write");
    let mut read = BlockRequest { op: BlockOp::Read, len_blocks: 1, ..Default::default() };
    dev.submit_sync(&mut read).expect("read");
    assert_eq!(read.buffer[0], 0x5a);
    dev.flush().expect("flush");
    assert_eq!(PREEMPT_DEPTH.with(Cell::get), 0);
}
