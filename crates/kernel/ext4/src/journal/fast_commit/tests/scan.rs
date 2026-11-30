use super::*;
use alloc::vec::Vec;
use crate::jbd2::superblock::{JournalSuperblockError, JBD2_INCOMPAT_FAST_COMMIT};

const TID: u32 = 19;

fn super_bytes() -> Vec<u8> {
    let mut b = alloc::vec![0; 1024];
    for (off, word) in [(0, crate::jbd2::JBD2_MAGIC), (4, 4), (12, 1024), (16, 2048),
                        (20, 1), (24, TID), (40, JBD2_INCOMPAT_FAST_COMMIT), (84, 16)] {
        b[off..off + 4].copy_from_slice(&word.to_be_bytes());
    }
    b
}

#[test]
fn journal_admission_checks_features_capacity_and_fast_log_geometry() {
    let mut b = super_bytes();
    b[36..40].copy_from_slice(&0x80000000u32.to_be_bytes());
    for off in [40, 44] {
        let mut invalid = b.clone();
        invalid[off..off + 4].copy_from_slice(&0x80000000u32.to_be_bytes());
        assert_eq!(JournalSuperblock::parse(&invalid), Err(JournalSuperblockError::BadFeatures));
    }
    for (count, end) in [(0u32, 1792), (16, 2032)] {
        b[84..88].copy_from_slice(&count.to_be_bytes());
        let sb = JournalSuperblock::parse(&b).unwrap();
        assert_eq!(sb.full_log_end(), end);
        assert_eq!(sb.fast_log(), end + 1..2048);
        assert!(sb.validate_backing(1024, 2048).is_ok());
        assert!(sb.validate_backing(4096, 2048).is_err());
        assert!(sb.validate_backing(1024, 2047).is_err());
    }
    b[84..88].copy_from_slice(&1025u32.to_be_bytes());
    assert_eq!(JournalSuperblock::parse(&b), Err(JournalSuperblockError::BadGeometry));
}

struct Log { base: u32, blocks: Vec<Vec<u8>> }
impl JournalLogReader for Log {
    fn read_journal_block(&self, pos: u32) -> Result<Vec<u8>, ReplayError> {
        self.blocks.get((pos - self.base) as usize).cloned().ok_or(ReplayError::BlockIo)
    }
}

fn append(buf: &mut Vec<u8>, tag: u16, v: &[u8]) {
    buf.extend(tag.to_le_bytes());
    buf.extend((v.len() as u16).to_le_bytes());
    buf.extend(v);
}

fn segment(ino: u32) -> Vec<u8> {
    let mut b = Vec::new();
    append(&mut b, HEAD, &[0, 0, 0, 0, TID as u8, 0, 0, 0]);
    append(&mut b, LINK, &[2, 0, 0, 0, ino as u8, 0, 0, 0, b'z']);
    let len = (1024 - b.len() - TL) as u16;
    b.extend(TAIL.to_le_bytes());
    b.extend(len.to_le_bytes());
    b.extend(TID.to_le_bytes());
    b.extend(crc::crc32c_update(0, &b).to_le_bytes());
    b.resize(1024, 0xaa);
    b
}

#[test]
fn only_complete_tails_apply_and_log_io_errors_propagate() {
    let sb = JournalSuperblock::parse(&super_bytes()).unwrap();
    let mut log = Log { base: sb.fast_log().start, blocks: alloc::vec![segment(5), segment(6)] };
    assert_eq!(scan(&log, &sb, TID, 256), Err(MountError::BlockIo));
    log.blocks[1][25 + TL + 4] ^= 1;
    let valid = scan(&log, &sb, TID, 256).unwrap();
    let mut links = Vec::new();
    valid.walk(&log, &sb, 256, |r| {
        if let Record::Name { op: NameOp::Link, parent, ino, name } = r { links.push((parent, ino, name.to_vec())); }
        Ok(())
    }).unwrap();
    assert_eq!(links, [(2, 5, b"z".to_vec())]);
    log.blocks[0][25 + TL + 4] ^= 1;
    assert_eq!(scan(&log, &sb, TID, 256), Err(MountError::BadChecksum));
    assert_eq!(scan(&log, &sb, TID + 1, 256), Ok(Committed::default()));
    log.blocks[0][4] = 1;
    assert_eq!(scan(&log, &sb, TID, 256), Err(MountError::UnsupportedFeature));
}
