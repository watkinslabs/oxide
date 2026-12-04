use super::*;

/// Areas of a configured interleaved stream follow the frame layout; an
/// unconfigured stream and an out-of-range channel are refused in that order.
#[test]
fn channel_areas_follow_the_interleaved_frame() {
    assert_eq!(channel_area(STATE_PREPARED, 2, 4, true, 1), Ok(ChannelArea { offset: 0, first: 16, step: 32 }));
    assert_eq!(channel_area(STATE_SETUP, 6, 24, true, 5), Ok(ChannelArea { offset: 0, first: 160, step: 192 }));
    assert_eq!(channel_area(STATE_SETUP, 2, 8, true, 0), Ok(ChannelArea { offset: 0, first: 0, step: 64 }));
    assert_eq!(channel_area(STATE_SETUP, 2, 4, false, 0), Ok(ChannelArea { offset: -1, first: 0, step: 0 }));
    assert_eq!(channel_area(STATE_OPEN, 2, 4, true, 9), Err(Errno::Ebadfd));
    assert_eq!(channel_area(STATE_SETUP, 2, 4, true, 2), Err(Errno::Einval));
}

#[test]
fn channel_info_record_round_trips_the_channel() {
    let mut record = [0xffu8; CHANNEL_INFO_SIZE];
    record[..4].copy_from_slice(&1u32.to_ne_bytes());
    assert_eq!(channel_info(record.as_mut_ptr() as u64, |ch| channel_area(STATE_SETUP, 2, 4, true, ch)), 0);
    let word = |o: usize| u32::from_ne_bytes(record[o..o + 4].try_into().unwrap());
    assert_eq!((word(CHI_CHANNEL), word(CHI_FIRST), word(CHI_STEP)), (1, 16, 32));
    assert_eq!(u64::from_ne_bytes(record[CHI_OFFSET..CHI_OFFSET + 8].try_into().unwrap()), 0);
    assert_eq!(channel_info(0, |_| unreachable!()), -(Errno::Efault.as_i32() as i64));
}

/// The extended status answers the ordinary status with the requested
/// audio-timestamp word preserved.
#[test]
fn status_ext_keeps_the_requested_timestamp_config() {
    let mut record = [0u8; STATUS_SIZE];
    record[ST_AUDIO_TSTAMP_DATA..ST_AUDIO_TSTAMP_DATA + 4].copy_from_slice(&0x21u32.to_ne_bytes());
    let base = record.as_mut_ptr() as u64;
    let result = status_ext(base, |arg| {
        let b = UserBuf::new(arg, STATUS_SIZE).unwrap();
        b.zero(0, STATUS_SIZE); b.w32(ST_STATE, STATE_RUNNING); 0
    });
    assert_eq!(result, 0);
    assert_eq!(u32::from_ne_bytes(record[ST_AUDIO_TSTAMP_DATA..ST_AUDIO_TSTAMP_DATA + 4].try_into().unwrap()), 0x21);
    assert_eq!(u32::from_ne_bytes(record[ST_STATE..ST_STATE + 4].try_into().unwrap()), STATE_RUNNING);
}
