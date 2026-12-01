use alloc::vec::Vec;

use block::{BlockDevice, BlockRequest};
#[cfg(not(target_os = "oxide-kernel"))]
use core::sync::atomic::Ordering;

use super::{Mount, MountError};

impl Mount {
    pub(crate) fn immediate_data_allocation(&self) -> bool {
        let options = self.behaviour();
        !options.delalloc || options.data.journals_data()
    }


    pub(crate) fn has_data_journal(&self) -> bool {
        self.journal_format.is_some()
    }

    /// Select the effective data mode for this inode. # C: O(1)
    pub(crate) fn inode_data_mode(&self, mode: u16, flags: u32) -> crate::DataMode {
        use crate::inode::{flags::{EXT4_EA_INODE_FL, EXT4_ENCRYPT_FL, EXT4_JOURNAL_DATA_FL}, S_IFMT, S_IFREG};
        let options = self.behaviour();
        if !self.has_data_journal() {
            return crate::DataMode::Writeback;
        }
        let regular = mode & S_IFMT == S_IFREG;
        if !regular || flags & EXT4_EA_INODE_FL != 0 || options.data.journals_data()
            || (flags & EXT4_JOURNAL_DATA_FL != 0 && !options.delalloc) {
            if regular && flags & EXT4_ENCRYPT_FL != 0 { crate::DataMode::Ordered } else { crate::DataMode::Journal }
        } else {
            options.data
        }
    }

    pub(crate) fn write_data_byte_range(&self, mode: crate::DataMode, byte_off: u64, data: &[u8]) -> Result<(), MountError> {
        self.write_plain_data_range(mode, byte_off, 0, data, None)
    }

    /// Submit plaintext file contents at their physical and logical positions.
    /// Software fscrypt transforms a private bounce buffer; inline fscrypt
    /// attaches the one block-layer context derived from the logical position.
    /// # C: O(data.len()) software crypto or one block request
    pub(crate) fn write_plain_data_range(&self, mode: crate::DataMode, byte_off: u64,
        logical_off: u64, data: &[u8], crypt: Option<&fscrypt::Info>) -> Result<(), MountError> {
        if data.is_empty() { return Ok(()); }
        #[cfg(not(target_os = "oxide-kernel"))]
        if self.faults.data_write_after.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1)) == Ok(1) {
            return Err(self.data_write_error(MountError::BlockIo));
        }
        // `data=journal`: file data goes through the journal WITH the metadata
        // that references it, which is the whole difference the mode buys — a
        // crash can then never expose a block whose extent committed but whose
        // contents never reached the disk. The other two modes write the data
        // straight to its target and differ only in when.
        if mode.journals_data() {
            if crypt.is_some() { return Err(MountError::BlockIo); }
            return self.metadata_write(byte_off, data);
        }
        #[cfg(feature = "debug-faultcost")]
        let _src = crate::WriteSource::data_direct();
        if let Some(info) = crypt {
            if info.uses_inline_crypto() {
                let bs = u64::from(self.dev.block_size());
                if bs == 0 || byte_off % bs != 0 || data.len() as u64 % bs != 0 {
                    return Err(self.data_write_error(MountError::BlockIo));
                }
                let blocks = u32::try_from(data.len() as u64 / bs)
                    .map_err(|_| self.data_write_error(MountError::BlockIo))?;
                let first_unit = logical_off / info.data_unit_size() as u64;
                let ctx = info.crypt_ctx(first_unit)
                    .ok_or_else(|| self.data_write_error(MountError::BlockIo))?;
                let mut req = BlockRequest::new_write(byte_off / bs, blocks, data.to_vec())
                    .with_crypt(ctx);
                block::crypto::submit_sync(&*self.dev, &mut req)
                    .map_err(|_| self.data_write_error(MountError::BlockIo))?;
            } else {
                let mut cipher = data.to_vec();
                let first_unit = logical_off / info.data_unit_size() as u64;
                info.crypt_contents(first_unit, &mut cipher, true).map_err(MountError::Fscrypt)?;
                write_byte_range(&*self.dev, byte_off, &cipher)
                    .map_err(|error| self.data_write_error(error))?;
            }
        } else {
            write_byte_range(&*self.dev, byte_off, data)
                .map_err(|error| self.data_write_error(error))?;
        }
        // Quota files and directories use the metadata path for their blocks,
        // but a normal write may still target one of those blocks. Keep the
        // two cache views coherent by making the next metadata read reload it.
        self.invalidate_metadata_cache_range(byte_off, data.len());
        if mode.orders_data() { self.ordered_data_completed(); }
        Ok(())
    }

    /// Retain the device-cache dependency of completed physical data in its
    /// current metadata transaction. No future dirty-file work is enrolled.
    /// # C: O(1)
    pub(crate) fn ordered_data_completed(&self) {
        if !self.has_data_journal() { return; }
        let mut state = self.state.lock();
        if state.running_buffers.is_some() { state.data_flush_pending = true; }
    }

    /// Write one journal block, carrying this mount's `journal_ioprio=`.
    ///
    /// The priority is the point of the option: journal writeback competes with
    /// everything else the device is doing, and a mount that asked for its
    /// commits to be scheduled ahead of (or behind) ordinary file I/O gets that
    /// only if the priority rides on the REQUEST the queue chooses between.
    /// # C: O(data.len() / sector_size) I/O
    pub(crate) fn write_journal_byte_range(&self, dev: &dyn BlockDevice, byte_off: u64, data: &[u8])
        -> Result<(), MountError>
    {
        self.write_prioritized_owned(dev, byte_off, data.to_vec())
    }

    /// Transfer one complete priority-tagged request to its selected device.
    /// # C: one device write; no payload copy
    pub(crate) fn write_prioritized_owned(&self, dev: &dyn BlockDevice, byte_off: u64, data: Vec<u8>) -> Result<(), MountError> {
        let mut req = self.journal_write_request(dev, byte_off, data)?;
        dev.submit_sync(&mut req).map_err(|_| MountError::BlockIo)
    }

    /// Build one aligned journal write without submitting it. JBD2's async
    /// commit path uses this to post body and commit requests independently.
    /// # C: O(1); transfers payload allocation without copying
    pub(crate) fn journal_write_request(&self, dev: &dyn BlockDevice, byte_off: u64, data: Vec<u8>)
        -> Result<BlockRequest, MountError>
    {
        let bs = dev.block_size() as u64;
        if bs == 0 || byte_off % bs != 0 || data.is_empty()
            || data.len() as u64 % bs != 0 {
            return Err(MountError::BlockIo);
        }
        let blocks = data.len() as u64 / bs;
        if blocks > u32::MAX as u64 { return Err(MountError::BlockIo); }
        let mut req = BlockRequest::new_write(byte_off / bs, blocks as u32, data);
        req.ioprio = self.journal_request_ioprio();
        Ok(req)
    }

    /// This mount's journal I/O priority in the packed request encoding. The
    /// option names a LEVEL; the class is best-effort, the class ordinary
    /// writeback runs at. # C: O(1)
    pub(crate) fn journal_request_ioprio(&self) -> i32 {
        sched::ioprio::prio_value(sched::ioprio::CLASS_BE, self.behaviour().journal_ioprio)
    }
}

/// Write `data` to `dev` at byte offset `byte_off`. RMW for any
/// partial-block write — `data` need not be sector-multiple. A
/// block-aligned, whole-block-multiple write SKIPS the RMW read
/// (the read-back would be fully overwritten): a fresh large-file
/// write (systemd-hwdb's 13.5MB) is all full-block writes, so the
/// pre-read doubled every data op — 27k useless serialized reads.
/// Direct device write only — does NOT consult any journal scope.
/// # C: O(data.len() / sector_size) I/O (+1 RMW read only if unaligned)
pub(crate) fn write_byte_range(dev: &dyn BlockDevice, byte_off: u64, data: &[u8])
    -> Result<(), MountError>
{
    write_byte_range_prio(dev, byte_off, data, sched::ioprio::DEFAULT)
}

/// [`write_byte_range`], with an explicit I/O priority stamped on every request
/// it submits — including the read half of an unaligned read-modify-write,
/// which the write waits on and which therefore inherits the write's urgency.
/// # C: same as `write_byte_range`
pub(crate) fn write_byte_range_prio(dev: &dyn BlockDevice, byte_off: u64, data: &[u8], ioprio: i32)
    -> Result<(), MountError>
{
    let bs = dev.block_size() as u64;
    let first_blk = byte_off / bs;
    let last_byte = byte_off + data.len() as u64;
    let last_blk_excl = (last_byte + bs - 1) / bs;
    let n_blocks = (last_blk_excl - first_blk) as u32;
    // Fast path: byte_off block-aligned AND data covers whole blocks → the
    // write fully specifies every touched block, so the pre-read is dead I/O.
    if byte_off % bs == 0 && (data.len() as u64) % bs == 0 {
        let mut wreq = BlockRequest::new_write(first_blk, n_blocks, data.to_vec());
        wreq.ioprio = ioprio;
        dev.submit_sync(&mut wreq).map_err(|_| MountError::BlockIo)?;
        return Ok(());
    }
    let mut full = BlockRequest::new_read(first_blk, n_blocks, dev.block_size());
    full.ioprio = ioprio;
    dev.submit_sync(&mut full).map_err(|_| MountError::BlockIo)?;
    let inner_off = (byte_off - first_blk * bs) as usize;
    full.buffer[inner_off .. inner_off + data.len()].copy_from_slice(data);
    let mut wreq = BlockRequest::new_write(first_blk, n_blocks, full.buffer);
    wreq.ioprio = ioprio;
    dev.submit_sync(&mut wreq).map_err(|_| MountError::BlockIo)?;
    Ok(())
}

/// Write an aligned whole-block range as a journal durability point. The
/// block layer places its preflush before this write and supplies FUA or its
/// required postflush according to the device topology.
/// # C: one durable device write plus required cache barriers
pub(crate) fn write_durable_block(
    dev: &dyn BlockDevice, byte_off: u64, data: &[u8], ioprio: i32,
) -> Result<(), MountError> {
    let bs = dev.block_size() as u64;
    if bs == 0 { return Err(MountError::BlockIo); }
    let n_blocks = data.len() / bs as usize;
    if byte_off % bs != 0 || data.is_empty()
        || data.len() % bs as usize != 0 || n_blocks > u32::MAX as usize {
        return Err(MountError::BlockIo);
    }
    let mut req = BlockRequest::new_write(byte_off / bs, n_blocks as u32, data.to_vec())
        .with_durability(block::durability::PREFLUSH | block::durability::FUA);
    req.ioprio = ioprio;
    block::durability::submit::submit_durable(dev, &mut req)
        .map_err(|_| MountError::BlockIo)
}

/// Read `len` bytes from `dev` starting at byte `byte_off`.
/// Translates to whole-block reads under the hood.
/// # C: O(1)
pub(super) fn read_byte_range(dev: &dyn BlockDevice, byte_off: u64, len: usize)
    -> Result<Vec<u8>, MountError>
{
    let bs = dev.block_size() as u64;
    let first_blk = byte_off / bs;
    let last_byte = byte_off + len as u64;
    let last_blk_excl = (last_byte + bs - 1) / bs;
    let n_blocks = (last_blk_excl - first_blk) as u32;
    let req = BlockRequest::new_read(first_blk, n_blocks, dev.block_size());
    // Hand the request to the device's own queue and sleep, rather than
    // holding the device-wide turn for the whole transfer: the turnstile
    // admits one request at a time, which caps every reader on this device at
    // a queue depth of one.
    let (req, result) = block::submit_wait::submit_and_wait(dev, req);
    result.map_err(|_| MountError::BlockIo)?;
    let inner_off = (byte_off - first_blk * bs) as usize;
    let end = inner_off.checked_add(len).ok_or(MountError::BlockIo)?;
    if end > req.buffer.len() {
        // A successful completion must still return the complete block window
        // requested by the filesystem. Treat a short payload as I/O failure;
        // never let a malformed completion become an out-of-bounds slice.
        return Err(MountError::BlockIo);
    }
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&req.buffer[inner_off .. end]);
    Ok(out)
}

/// Crate-public alias so submodules (`balloc`, `extent_rw`, …) can
/// call the read helper without re-implementing block-window math.
#[inline]
pub(crate) fn read_byte_range_pub(dev: &dyn BlockDevice, byte_off: u64, len: usize)
    -> Result<Vec<u8>, MountError>
{
    read_byte_range(dev, byte_off, len)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use alloc::vec;
    use block::BlockDevice;
    use block::{BlockError, BlockOp, BlockRequest, KResult, QueueFeatures, QueueLimits};
    use core::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;
    use super::{read_byte_range, write_durable_block};

    struct TraceDisk(Mutex<Vec<&'static str>>);

    struct ShortReadDisk;

    struct ConcurrentReadDisk {
        inner: Arc<block::MemDisk<sync::TaskList>>,
        active: AtomicU32,
        max_active: AtomicU32,
    }

    struct CryptTraceDisk {
        inner: Arc<block::MemDisk<sync::TaskList>>,
        seen: Mutex<Vec<block::crypto::Dun>>,
    }

    impl BlockDevice for CryptTraceDisk {
        fn block_size(&self) -> u32 { self.inner.block_size() }
        fn capacity_blocks(&self) -> u64 { self.inner.capacity_blocks() }
        fn submit(&self, request: BlockRequest, completion: block::BlockCompletion) {
            self.inner.submit(request, completion)
        }
        fn submit_sync(&self, req: &mut BlockRequest) -> KResult<()> {
            if let Some(ctx) = req.crypt.as_ref() { self.seen.lock().unwrap().push(ctx.dun()); }
            self.inner.submit_sync(req)
        }
        fn flush(&self) -> KResult<()> { self.inner.flush() }
    }

    fn inline_info(blkbits: u8) -> fscrypt::Info {
        use fscrypt::policy::{Context, FsFacts, InodeFacts, KeyId, Policy};
        use fscrypt::uapi::{FLAGS_PAD_4, MODE_AES_256_CTS, MODE_AES_256_XTS, POLICY_V2};
        let master = fscrypt::MasterKey::new(&[0x41; 64]).unwrap();
        let policy = Policy { version: POLICY_V2, contents_mode: MODE_AES_256_XTS,
            filenames_mode: MODE_AES_256_CTS, flags: FLAGS_PAD_4,
            log2_data_unit_size: 0, key: KeyId::Identifier(master.identifier()) };
        let context = Context { policy, nonce: [0x23; fscrypt::uapi::FILE_NONCE_SIZE] };
        let fs = FsFacts { max_file_bytes: 1 << 42, blkbits, max_name_len: 255,
            stable_inodes: true, inodes_32bit: true, subblock_data_units: true };
        let inode = InodeFacts { is_dir: false, is_reg: true, is_symlink: false, casefolded: false };
        fscrypt::Info::setup_inline(&context, &inode, &fs, &master, &[0x51; 16], 17,
            &fscrypt::inline::Inline { enabled: true, profile: None }).unwrap()
    }

    impl BlockDevice for ConcurrentReadDisk {
        fn block_size(&self) -> u32 { 512 }
        fn capacity_blocks(&self) -> u64 { 4 }
        fn submit(&self, request: BlockRequest, completion: block::BlockCompletion) {
            let active = self.active.fetch_add(1, Ordering::AcqRel) + 1;
            let mut old = self.max_active.load(Ordering::Acquire);
            while active > old {
                match self.max_active.compare_exchange_weak(
                    old, active, Ordering::AcqRel, Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(observed) => old = observed,
                }
            }
            thread::sleep(Duration::from_millis(20));
            self.inner.submit(request, completion);
            self.active.fetch_sub(1, Ordering::AcqRel);
        }
        fn submit_sync(&self, _request: &mut BlockRequest) -> KResult<()> {
            Err(BlockError::Eio)
        }
        fn flush(&self) -> KResult<()> { Ok(()) }
    }

    impl BlockDevice for ShortReadDisk {
        fn block_size(&self) -> u32 { 512 }
        fn capacity_blocks(&self) -> u64 { 8 }
        fn submit(&self, mut request: BlockRequest, completion: block::BlockCompletion) {
            request.buffer.truncate(request.buffer.len().saturating_sub(1));
            completion(request, Ok(()));
        }
        fn submit_sync(&self, _request: &mut BlockRequest) -> KResult<()> { Ok(()) }
        fn flush(&self) -> KResult<()> { Ok(()) }
    }

    impl BlockDevice for TraceDisk {
        fn block_size(&self) -> u32 { 512 }
        fn queue_limits(&self) -> KResult<QueueLimits> {
            Ok(QueueLimits::for_logical_block_size(512).unwrap()
                .with_features(QueueFeatures::WRITE_CACHE))
        }
        fn capacity_blocks(&self) -> u64 { 8 }
        fn submit_sync(&self, req: &mut BlockRequest) -> KResult<()> {
            if req.op != BlockOp::Write || req.len_blocks != 1 || req.buffer.len() != 512 {
                return Err(BlockError::Einval);
            }
            self.0.lock().unwrap().push("write");
            Ok(())
        }
        fn flush(&self) -> KResult<()> {
            self.0.lock().unwrap().push("flush");
            Ok(())
        }
    }

    #[test]
    fn durable_journal_block_requires_aligned_device_blocks() {
        let disk = block::MemDisk::<sync::TaskList>::new(512, 4);
        assert_eq!(write_durable_block(&*disk, 1, &[0; 512], sched::ioprio::DEFAULT),
                   Err(crate::MountError::BlockIo));
        assert_eq!(write_durable_block(&*disk, 0, &[0; 511], sched::ioprio::DEFAULT),
                   Err(crate::MountError::BlockIo));
    }

    #[test]
    fn plaintext_data_submission_carries_logical_inline_context() {
        const IMAGE: &[u8] = include_bytes!("../../tests/mini.img");
        let inner = block::MemDisk::<sync::TaskList>::new(512, IMAGE.len() as u64 / 512);
        let mut seed = BlockRequest::new_write(0, inner.capacity_blocks() as u32, IMAGE.to_vec());
        inner.submit_sync(&mut seed).unwrap();
        let disk = Arc::new(CryptTraceDisk { inner, seen: Mutex::new(Vec::new()) });
        let mount = crate::Mount::open(disk.clone()).unwrap();
        let info = inline_info(mount.sb.block_size.trailing_zeros() as u8);
        let logical = 2 * u64::from(mount.sb.block_size);
        mount.write_plain_data_range(crate::DataMode::Writeback,
            4 * u64::from(mount.sb.block_size), logical,
            &vec![0x7a; mount.sb.block_size as usize], Some(&info)).unwrap();
        assert_eq!(disk.seen.lock().unwrap().as_slice(),
            &[info.crypt_ctx(logical / info.data_unit_size() as u64).unwrap().dun()]);
    }

    #[test]
    fn short_successful_read_is_an_io_error_not_a_slice_panic() {
        assert_eq!(read_byte_range(&ShortReadDisk, 0, 512), Err(crate::MountError::BlockIo));
    }

    #[test]
    fn cold_reads_keep_owned_requests_in_flight_concurrently() {
        let inner = block::MemDisk::<sync::TaskList>::new(512, 4);
        let mut left = BlockRequest::new_write(0, 1, vec![0x11; 512]);
        let mut right = BlockRequest::new_write(1, 1, vec![0x22; 512]);
        inner.submit_sync(&mut left).unwrap();
        inner.submit_sync(&mut right).unwrap();
        let disk = Arc::new(ConcurrentReadDisk {
            inner,
            active: AtomicU32::new(0),
            max_active: AtomicU32::new(0),
        });
        let a = Arc::clone(&disk);
        let b = Arc::clone(&disk);
        let first = thread::spawn(move || read_byte_range(&*a, 0, 512).unwrap());
        let second = thread::spawn(move || read_byte_range(&*b, 512, 512).unwrap());
        assert_eq!(first.join().unwrap(), vec![0x11; 512]);
        assert_eq!(second.join().unwrap(), vec![0x22; 512]);
        assert_eq!(disk.max_active.load(Ordering::Acquire), 2);
    }

    #[test]
    fn durable_journal_block_writes_the_requested_block() {
        let disk = block::MemDisk::<sync::TaskList>::new(512, 4);
        write_durable_block(&*disk, 512, &[0x5a; 512], sched::ioprio::DEFAULT).unwrap();
        let mut req = block::BlockRequest::new_read(1, 1, 512);
        disk.submit_sync(&mut req).unwrap();
        assert_eq!(req.buffer, alloc::vec![0x5a; 512]);
    }

    #[test]
    fn durable_journal_block_orders_cache_barriers_around_publication() {
        let disk = TraceDisk(Mutex::new(Vec::new()));
        write_durable_block(&disk, 0, &[0x5a; 512], sched::ioprio::DEFAULT).unwrap();
        assert_eq!(*disk.0.lock().unwrap(), ["flush", "write", "flush"]);
    }
}
