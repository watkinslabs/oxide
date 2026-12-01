//! A committed logical prefix and an interrupted suffix on a checksummed ext4 volume.
use super::*;
use common::powercut::PowerCutDisk;
use ext4::{Mount, MountError};
use std::{fs, process::Command};

const BS: usize = 1024;

pub(super) fn fixture() -> Vec<u8> {
    static NEXT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    let id = NEXT.fetch_add(1,core::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("oxide-fc-{}-{id}.img", std::process::id()));
    let file = fs::File::create_new(&path).unwrap();
    file.set_len(8 << 20).unwrap();
    let mkfs = Command::new("mke2fs").args(["-q","-F","-t","ext4","-b","1024","-O","fast_commit,inline_data,^orphan_file"])
        .arg(&path).output().unwrap();
    assert!(mkfs.status.success(), "{}", String::from_utf8_lossy(&mkfs.stderr));
    let seed = path.with_extension("data");
    fs::write(&seed, [0x81; 23]).unwrap();
    let debug = Command::new("debugfs").arg("-w").arg("-R")
        .arg(format!("write {} resident",seed.display())).arg(&path).output().unwrap();
    fs::remove_file(seed).unwrap();
    assert!(debug.status.success());
    let bytes = fs::read(&path).unwrap();
    fs::remove_file(path).unwrap();
    bytes
}

fn record(b: &mut Vec<u8>, op: u16, v: &[u8]) {
    b.extend(op.to_le_bytes());
    b.extend((v.len() as u16).to_le_bytes());
    b.extend(v);
}
fn dentry(b: &mut Vec<u8>, op: u16, ino: u32, name: &[u8]) {
    let mut payload = 2u32.to_le_bytes().to_vec();
    payload.extend(ino.to_le_bytes());
    payload.extend(name);
    record(b,op,&payload);
}
fn inode(b: &mut Vec<u8>, ino: u32, raw: &[u8]) {
    let mut v = ino.to_le_bytes().to_vec();
    v.extend(raw);
    record(b,6,&v);
}

struct Expected { inline: u32, old: u32, new: u32, phys: u64, free: u64, journal: u64, first_fast: u64 }

fn seal(block: &mut Vec<u8>, tid: u32) {
    let len = (BS-block.len()-4) as u16;
    block.extend(8u16.to_le_bytes());
    block.extend(len.to_le_bytes());
    block.extend(tid.to_le_bytes());
    block.extend(crc::crc32c_update(0,block).to_le_bytes());
    block.resize(BS,0);
}

fn dirty() -> (Vec<u8>, Expected) {
    let backing = PowerCutDisk::new(&fixture(), SECTOR);
    let disk: Arc<dyn BlockDevice> = backing.clone();
    let m = Mount::open(disk.clone()).unwrap();
    m.mark_state_dirty().unwrap();
    let old = m.create_file(2,b"origin",0o600,0,0).unwrap();
    m.write_at(old,0,&[0x38; BS]).unwrap();
    let (mut raw,_) = m.read_inode_bytes(old).unwrap();
    let new = m.alloc_inode(0).unwrap();
    m.free_inode(new).unwrap();
    let phys = m.extent_map(old).unwrap()[0].1;
    let journal = m.extent_map(m.sb.journal_inum).unwrap();
    let map = |n: u32| journal.iter().find_map(|&(lb,p,len,_)|
        (n >= lb && n-lb < len).then(|| p + u64::from(n-lb))).unwrap();
    let jsb = map(0);
    let mut header = read_fs_block(&disk,jsb,BS);
    let word = |off: usize| u32::from_be_bytes(header[off..off+4].try_into().unwrap());
    let (full_tid,first,normal_end,flags) = (word(24),word(20),word(16)-word(84),word(40));
    let prior = ext4::jbd2::JournalSuperblock::parse(&header).unwrap();
    header[28..32].copy_from_slice(&first.to_be_bytes());
    header[40..44].copy_from_slice(&(flags|32).to_be_bytes());
    assert!(prior.stamp_checksum(&mut header));
    let parsed = ext4::jbd2::JournalSuperblock::parse(&header).unwrap();
    let mut pos = first;
    let staged = [ext4::StagedBlock { target_lba: phys, data: vec![0x67; BS] }];
    ext4::jbd2::emit_transaction_for(full_tid, &staged, BS, parsed.feature_incompat & 2 != 0,
        &parsed.uuid, parsed.checksum_mode(), |bytes| {
            write_fs_block(&disk,map(pos),bytes);
            pos += 1;
            Ok::<_, ()>(())
        }).unwrap();
    write_fs_block(&disk,map(pos),&[0; BS]);
    let tid = full_tid.wrapping_add(1);
    write_fs_block(&disk,jsb,&header);
    let mut block = Vec::new();
    let mut head = vec![0;4];
    head.extend(tid.to_le_bytes());
    record(&mut block,9,&head);
    dentry(&mut block,4,old,b"moved");
    dentry(&mut block,5,old,b"origin");
    let mut del = old.to_le_bytes().to_vec();
    del.extend(0u32.to_le_bytes());
    del.extend(1u32.to_le_bytes());
    record(&mut block,2,&del);
    inode(&mut block,new,&raw);
    let mut add = new.to_le_bytes().to_vec();
    add.extend(0u32.to_le_bytes());
    add.extend(1u16.to_le_bytes());
    add.extend(((phys>>32) as u16).to_le_bytes());
    add.extend((phys as u32).to_le_bytes());
    record(&mut block,1,&add);
    dentry(&mut block,3,new,b"received");
    raw[4..8].fill(0);
    inode(&mut block,old,&raw);
    seal(&mut block,tid);
    write_fs_block(&disk,map(normal_end+1),&block);
    let mut second = Vec::new();
    let inline = m.lookup_path(b"/resident").unwrap();
    let (mut inline_raw,_) = m.read_inode_bytes(inline).unwrap();
    assert_ne!(u32::from_le_bytes(inline_raw[0x20..0x24].try_into().unwrap()) & ext4::inode::EXT4_INLINE_DATA_FL,0);
    inline_raw[0x28..0x28+23].fill(0x62);
    inline_raw[0x64..0x68].copy_from_slice(&0xabc134u32.to_le_bytes());
    inode(&mut second,inline,&inline_raw);
    dentry(&mut second,4,new,b"received");
    dentry(&mut second,5,old,b"origin");
    // An absent inode's ADD range cannot release another file's already allocated block.
    let absent = m.sb.inodes_count;
    let mut stale = absent.to_le_bytes().to_vec();
    stale.extend(0u32.to_le_bytes());
    stale.extend(1u16.to_le_bytes());
    stale.extend(0u16.to_le_bytes());
    let uninvolved = m.extent_map(m.lookup_path(b"/lost+found").unwrap()).unwrap()[0].1;
    stale.extend((uninvolved as u32).to_le_bytes());
    record(&mut second,1,&stale);
    seal(&mut second,tid);
    write_fs_block(&disk,map(normal_end+2),&second);
    let mut interrupted = Vec::new();
    dentry(&mut interrupted,5,old,b"moved");
    interrupted.resize(BS,0);
    write_fs_block(&disk,map(normal_end+3),&interrupted);
    (backing.snapshot(), Expected { inline,old,new,phys,free:m.state_free_blocks(),journal:jsb, first_fast:map(normal_end+1) })
}

fn recovered(disk: Arc<dyn BlockDevice>, e: &Expected) {
    let m = Mount::open(disk.clone()).unwrap();
    assert_eq!(m.lookup_path(b"/moved").unwrap(),e.old);
    assert!(matches!(m.lookup_path(b"/origin"),Err(MountError::NotFound)));
    assert_eq!(m.lookup_path(b"/received").unwrap(),e.new);
    assert_eq!(m.extent_map(e.new).unwrap(),vec![(0,e.phys,1,false)]);
    assert!(m.extent_map(e.old).unwrap().is_empty());
    assert_eq!(m.read_file_block(&m.read_inode(e.new).unwrap(),0).unwrap(),vec![0x67; BS]);
    assert_eq!(m.read_inode(e.old).unwrap().links_count,1);
    assert_eq!(m.read_inode(e.new).unwrap().links_count,1);
    let inline = m.read_inode(e.inline).unwrap();
    assert_eq!(inline.generation,0xabc134);
    assert_eq!(&m.read_file_block(&inline,0).unwrap()[..23],&[0x62;23]);
    assert_eq!(m.state_free_blocks(),e.free);
    let h = read_fs_block(&disk,e.journal,BS);
    assert_eq!(&h[28..32],&[0;4]);
    assert_eq!(u32::from_be_bytes(h[40..44].try_into().unwrap()) & 32,0);
}

struct ReplayReadFault {
    disk: Arc<dyn BlockDevice>,
    sector: u64,
    remaining: core::sync::atomic::AtomicU32,
}
impl BlockDevice for ReplayReadFault {
    fn block_size(&self) -> u32 { self.disk.block_size() }
    fn capacity_blocks(&self) -> u64 { self.disk.capacity_blocks() }
    fn flush(&self) -> block::KResult<()> { self.disk.flush() }
    fn submit_sync(&self, req: &mut BlockRequest) -> block::KResult<()> {
        use core::sync::atomic::Ordering;
        if req.op == BlockOp::Read && req.start_block == self.sector
            && self.remaining.fetch_update(Ordering::AcqRel, Ordering::Acquire, |left| left.checked_sub(1)) == Ok(1) {
            return Err(block::BlockError::Eio);
        }
        self.disk.submit_sync(req)
    }
}

#[test]
fn committed_logical_prefix_survives_every_recovery_write_cut() {
    let (image, expected) = dirty();
    let whole = PowerCutDisk::new(&image,SECTOR);
    whole.watch();
    recovered(whole.clone(),&expected);
    let writes = whole.writes();
    assert!(writes > 2);
    for cut in 0..writes {
        let disk = PowerCutDisk::new(&image,SECTOR);
        disk.cut_after(cut);
        let _ = Mount::open(disk.clone());
        assert!(disk.crashed(),"cut {cut} was reached");
        recovered(PowerCutDisk::new(&disk.snapshot(),SECTOR),&expected);
    }
    let check = Mount::open(whole.clone()).unwrap();
    check.mark_state_clean().unwrap();
    let path = std::env::temp_dir().join(format!("oxide-fc-check-{}.img",std::process::id()));
    fs::write(&path,whole.snapshot()).unwrap();
    let check = Command::new("e2fsck").arg("-fn").arg(&path).output().unwrap();
    fs::remove_file(path).unwrap();
    assert!(check.status.success(), "{}",String::from_utf8_lossy(&check.stdout));
    // Scan, excluded-range collection, and logical application each read the
    // recorded block. A failure at any one of them must leave a usable anchor.
    for read in 1..=3 {
        let disk: Arc<dyn BlockDevice> = PowerCutDisk::new(&image,SECTOR);
        let fault = Arc::new(ReplayReadFault {
            disk: disk.clone(), sector: expected.first_fast * BS as u64 / u64::from(SECTOR),
            remaining: core::sync::atomic::AtomicU32::new(read),
        });
        assert!(matches!(Mount::open(fault.clone()), Err(MountError::BlockIo)));
        assert_eq!(fault.remaining.load(core::sync::atomic::Ordering::Acquire),0);
        assert_ne!(&read_fs_block(&disk,expected.journal,BS)[28..32],&[0;4]);
        recovered(disk,&expected);
    }
    let mut damaged = image.clone();
    let offset = expected.first_fast as usize*BS;
    damaged[offset+24] ^= 1;
    let disk = PowerCutDisk::new(&damaged,SECTOR);
    assert!(matches!(Mount::open(disk.clone()),Err(MountError::BadChecksum)));
    assert_eq!(disk.snapshot(),damaged);
}

#[test]
fn range_replacement_preserves_a_tree_with_more_than_four_external_leaves() {
    let disk = build_disk();
    let m = Mount::open(disk.clone()).unwrap();
    let bs = u64::from(m.sb.block_size);
    let leaf = (m.sb.block_size as usize-12)/12;
    let nr = 4*leaf+3;
    let ino = m.create_file(2,b"fragmented",0o600,0,0).unwrap();
    m.run_journaled(ext4::JournalCredits::new(nr + 8, 0), |m| {
        for i in 0..nr { m.write_at(ino,2*i as u64*bs,&[(i%251) as u8])?; }
        Ok(())
    }).unwrap();
    let before = m.extent_map(ino).unwrap();
    assert_eq!(before.len(),nr);
    let remove = nr/2;
    m.punch_hole_inode(ino,2*remove as u64*bs,bs).unwrap();
    let other = Mount::open(disk).unwrap();
    let mut expected = before;
    expected.remove(remove);
    assert_eq!(other.extent_map(ino).unwrap(),expected);
    assert!(ext4::parse_extent_header(&other.read_inode(ino).unwrap().i_block).unwrap().depth >= 2);
}


#[test]
fn dirty_journal_publishes_fast_geometry_and_clean_checkpoint_retires_it() {
    let disk = CrashDisk::new(&fixture(),SECTOR);
    let raw: Arc<dyn BlockDevice> = disk.clone();
    let m = Mount::open(disk.clone()).unwrap();
    let journal = m.extent_map(m.sb.journal_inum).unwrap()[0].1;
    let initial = read_fs_block(&raw,journal,BS);
    let clean = ext4::jbd2::JournalSuperblock::parse(&initial).unwrap();
    assert_eq!(clean.fc_blocks,0);
    let mut bad_clean = disk.snapshot();
    let off = journal as usize * BS;
    bad_clean[off+84..off+88].copy_from_slice(&clean.maxlen.to_be_bytes());
    let malformed = PowerCutDisk::new(&bad_clean,SECTOR);
    assert!(Mount::open(malformed.clone()).is_err());
    assert_eq!(malformed.snapshot(),bad_clean);
    let configured = u32::from_be_bytes(initial[84..88].try_into().unwrap());
    assert!(configured > 0);
    m.mark_state_dirty().unwrap();
    disk.arm(journal * BS as u64 / u64::from(SECTOR),CrashPoint::AfterPublish);
    let ino = m.create_file(2,b"survives",0o600,0,0).unwrap();
    assert!(disk.crashed());
    let captured = disk.snapshot();
    let active = ext4::jbd2::JournalSuperblock::parse(&captured[off..off+BS]).unwrap();
    assert!(active.needs_recovery());
    assert_eq!(active.full_log_end(),active.maxlen-configured);
    let disk: Arc<dyn BlockDevice> = PowerCutDisk::new(&captured,SECTOR);
    let recovered = Mount::open(disk.clone()).unwrap();
    assert_eq!(recovered.lookup_path(b"/survives").unwrap(),ino);
    let empty = ext4::jbd2::JournalSuperblock::parse(&read_fs_block(&disk,journal,BS)).unwrap();
    assert!(!empty.needs_recovery());
    assert_eq!(empty.fc_blocks,0);
    for (pos,value) in [(12,2 * BS as u32),(16,active.maxlen+1),(28,active.full_log_end()),(40,1<<31),(44,1)] {
        let mut bad = captured.clone();
        bad[off+pos..off+pos+4].copy_from_slice(&value.to_be_bytes());
        let disk = PowerCutDisk::new(&bad,SECTOR);
        assert!(Mount::open(disk.clone()).is_err(),"accepted journal word at {pos}");
        assert_eq!(disk.snapshot(),bad);
    }
}

#[test]
fn checkpointed_fast_geometry_rearms_for_successive_transactions() {
    let image = fixture();
    let disk: Arc<dyn BlockDevice> = PowerCutDisk::new(&image, SECTOR);
    let mounted = Mount::open(disk.clone()).unwrap();
    let journal = mounted.extent_map(mounted.sb.journal_inum).unwrap()[0].1;
    let initial = read_fs_block(&disk, journal, BS);
    assert!(mounted.sb.has_metadata_csum());
    assert_eq!(ext4::jbd2::JournalSuperblock::parse(&initial).unwrap().checksum_mode(), ext4::jbd2::checksum::ChecksumMode::V3);
    let configured = u32::from_be_bytes(initial[84..88].try_into().unwrap());
    assert!(configured > 0);
    let ino = mounted.create_file(2, b"twice", 0o600, 0, 0).unwrap();
    for byte in [0x71, 0x92] {
        mounted.write_at(ino, 0, &[byte]).unwrap();
        let clean = ext4::jbd2::JournalSuperblock::parse(&read_fs_block(&disk, journal, BS)).unwrap();
        assert_eq!(clean.start, 0);
        assert_eq!(clean.fc_blocks, 0, "clean marker suppresses the active tail");
        assert_eq!(mounted.read_file_block(&mounted.read_inode(ino).unwrap(), 0).unwrap()[0], byte);
    }
    drop(mounted);
    let reopened = Mount::open(disk).unwrap();
    assert_eq!(reopened.read_file_block(&reopened.read_inode(ino).unwrap(), 0).unwrap()[0], 0x92);
}

#[test]
fn first_revoke_capability_keeps_clean_fast_marker_suppressed() {
    const FEATURE_INCOMPAT_OFFSET: usize = 0x28;
    use ext4::jbd2::superblock::{JournalSuperblock, JBD2_INCOMPAT_REVOKE};
    let base = PowerCutDisk::new(&fixture(), SECTOR);
    let mounted = Mount::open(base.clone()).unwrap();
    let journal = mounted.extent_map(mounted.sb.journal_inum).unwrap()[0].1;
    drop(mounted);
    let mut image = base.snapshot();
    let raw = &mut image[journal as usize * BS..(journal as usize + 1) * BS];
    let mut parsed = JournalSuperblock::parse(raw).unwrap();
    parsed.feature_incompat &= !JBD2_INCOMPAT_REVOKE;
    raw[FEATURE_INCOMPAT_OFFSET..FEATURE_INCOMPAT_OFFSET + 4].copy_from_slice(&parsed.feature_incompat.to_be_bytes());
    assert!(parsed.stamp_checksum(raw));
    let disk = CrashDisk::new(&image, SECTOR);
    let mounted = Mount::open(disk.clone()).unwrap();
    let block = mounted.alloc_block(0).unwrap();
    disk.arm(journal * BS as u64 / u64::from(SECTOR), CrashPoint::AfterCheckpoint);
    let _interrupted = mounted.run_journaled(ext4::JournalCredits::new(4, 1), |mounted| {
        mounted.metadata_write(block * BS as u64, &vec![0xA7; BS])?;
        mounted.free_block(block)?;
        Ok(())
    });
    assert!(disk.crashed(), "first-use capability publication must hit the clean-header cut");
    let captured: Arc<dyn BlockDevice> = disk;
    let clean = JournalSuperblock::parse(&read_fs_block(&captured, journal, BS)).unwrap();
    assert_eq!(clean.start, 0);
    assert_ne!(clean.feature_incompat & JBD2_INCOMPAT_REVOKE, 0);
    assert_eq!(clean.fc_blocks, 0, "capability publication cannot arm a dirty fast-log anchor");
}
