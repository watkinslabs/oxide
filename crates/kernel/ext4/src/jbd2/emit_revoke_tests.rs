use super::*;
use crate::jbd2::checksum::{self, ChecksumMode};

const UUID: [u8; 16] = [0x91; 16];

fn stream(staged: &[StagedBlock], revokes: &[u64], bit64: bool, mode: ChecksumMode)
    -> alloc::vec::Vec<(bool, alloc::vec::Vec<u8>)> {
    let mut output = alloc::vec::Vec::new();
    emit_transaction_with_revokes_split(17, staged, revokes, 1024, bit64, &UUID, mode,
        |commit, bytes| { output.push((commit, bytes.to_vec())); Ok::<_, ()>(()) }).unwrap();
    output
}

#[test]
fn revoke_layout_32_64_and_checksum_tails() {
    for bit64 in [false, true] {
        for mode in [ChecksumMode::None, ChecksumMode::V1, ChecksumMode::V2, ChecksumMode::V3] {
            let entries = if bit64 { [0x1_2345_6789, 9] } else { [0x2345_6789, 9] };
            let seed = checksum::checksum_seed(&UUID);
            let bytes = build_revoke_block_for(17, &entries, 1024, bit64, mode, seed).unwrap();
            assert_eq!(&bytes[..12], &[0xc0, 0x3b, 0x39, 0x98, 0, 0, 0, 5, 0, 0, 0, 17]);
            let stride = if bit64 { 8 } else { 4 };
            assert_eq!(u32::from_be_bytes(bytes[12..16].try_into().unwrap()), (16 + stride * 2) as u32);
            if bit64 { assert_eq!(&bytes[16..24], &entries[0].to_be_bytes()); }
            else { assert_eq!(&bytes[16..20], &(entries[0] as u32).to_be_bytes()); }
            if mode.has_block_checksums() {
                let mut independent = bytes.clone();
                let stored = u32::from_be_bytes(bytes[1020..].try_into().unwrap());
                independent[1020..].fill(0);
                assert_eq!(stored, crc::crc32c_update(seed, &independent));
                independent[16] ^= 1;
                assert_ne!(stored, crc::crc32c_update(seed, &independent));
            }
        }
    }
}

#[test]
fn revoke_only_boundary_slot_count_and_terminal_commit() {
    for bit64 in [false, true] {
        for mode in [ChecksumMode::None, ChecksumMode::V1, ChecksumMode::V2, ChecksumMode::V3] {
            let cap = revoke_capacity_for(1024, bit64, mode);
            let entries = alloc::vec![7; cap + 1];
            let output = stream(&[], &entries, bit64, mode);
            assert_eq!(output.len(), 3);
            assert_eq!(transaction_block_count_with_revokes_for(0, entries.len(), 1024, bit64, mode), Ok(3));
            assert!(!output[0].0 && !output[1].0 && output[2].0);
            if mode == ChecksumMode::V1 { assert_eq!(&output[2].1[16..20], &u32::MAX.to_be_bytes()); }
        }
    }
}

#[test]
fn wrappers_delegate_and_v1_revokes_do_not_enter_transaction_crc() {
    let staged = [StagedBlock { target_lba: 99, data: alloc::vec![0x71; 1024] }];
    for mode in [ChecksumMode::None, ChecksumMode::V1, ChecksumMode::V2, ChecksumMode::V3] {
        let expected = stream(&staged, &[], false, mode);
        let mut ordinary = alloc::vec::Vec::new();
        emit_transaction_for(17, &staged, 1024, false, &UUID, mode,
            |b| { ordinary.push(b.to_vec()); Ok::<_, ()>(()) }).unwrap();
        assert_eq!(ordinary, expected.iter().map(|(_, b)| b.clone()).collect::<alloc::vec::Vec<_>>());
        let mut split = alloc::vec::Vec::new();
        emit_transaction_split(17, &staged, 1024, false, &UUID, mode,
            |c, b| { split.push((c, b.to_vec())); Ok::<_, ()>(()) }).unwrap();
        assert_eq!(split, expected);
        if mode == ChecksumMode::V1 {
            let revoked = stream(&staged, &[22], false, mode);
            assert_eq!(revoked.last(), expected.last());
        }
    }
}

#[test]
fn rejects_before_output_and_stops_before_commit_on_sink_error() {
    let mut writes = 0;
    let result = emit_transaction_with_revokes_split(17, &[], &[u64::MAX], 1024, false,
        &UUID, ChecksumMode::None, |_, _| { writes += 1; Ok::<_, ()>(()) });
    assert_eq!(result, Err(TransactionError::Emit(EmitError::BlockNumber)));
    assert_eq!(writes, 0);
    assert_eq!(transaction_block_count_with_revokes_for(0, 0, 1024, false, ChecksumMode::None), Err(EmitError::Empty));
    assert!(transaction_block_count_with_revokes_for(usize::MAX, 1, 1024, false, ChecksumMode::None).is_err());
    let result = emit_transaction_with_revokes_split(17, &[], &[7], 1024, false,
        &UUID, ChecksumMode::None, |commit, _| { assert!(!commit); Err(42) });
    assert_eq!(result, Err(TransactionError::Write(42)));
}
