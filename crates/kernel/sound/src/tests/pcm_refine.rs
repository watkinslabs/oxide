//! Parameter negotiation as alsa-lib drives it: `HW_REFINE` narrows without
//! choosing, a later restriction still fits, and `HW_PARAMS` chooses.
use super::*;
use crate::pcm_interval::{Interval, Mask};

const RATES_44_48: u64 = (1 << 6) | (1 << 7);
fn hw() -> Hw {
    Hw::new((1 << FMT_S16_LE) | (1 << FMT_S32_LE), RATES_44_48, 1, 2,
        &Limits::new(8192, 65536, 1), PCM_INFO_MMAP | PCM_INFO_MMAP_VALID)
}
/// A caller record; the buffer must stay where the view points.
fn record(raw: &mut [u8; HW_PARAMS_SIZE]) -> UserBuf { UserBuf::new(raw.as_mut_ptr() as u64, raw.len()).unwrap() }

/// `snd_pcm_hw_params_any`: every access, format and range the card offers
/// survives, so the caller can still pick among them.
#[test]
fn refine_narrows_without_choosing() {
    let mut p = Params::any();
    refine(&mut p, &hw()).unwrap();
    assert!(p.mask(P_ACCESS).test(ACCESS_MMAP_INTERLEAVED) && p.mask(P_ACCESS).test(ACCESS_RW_INTERLEAVED));
    assert!(!p.mask(P_ACCESS).test(ACCESS_MMAP_NONINTERLEAVED));
    assert!(p.mask(P_FORMAT).test(FMT_S16_LE) && p.mask(P_FORMAT).test(FMT_S32_LE) && !p.mask(P_FORMAT).test(FMT_U8));
    assert_eq!((p.iv(P_CHANNELS).min, p.iv(P_CHANNELS).max), (1, 2));
    assert_eq!((p.iv(P_RATE).min, p.iv(P_RATE).max), (44_100, 48_000));
    assert_eq!((p.iv(P_SAMPLE_BITS).min, p.iv(P_SAMPLE_BITS).max), (16, 32));
    assert_eq!((p.iv(P_FRAME_BITS).min, p.iv(P_FRAME_BITS).max), (16, 64));
    assert!(p.iv(P_BUFFER_BYTES).max <= 65536 && p.iv(P_PERIOD_BYTES).max <= 8192);
    assert_eq!(p.rmask, 0);
}

/// speaker-test's sequence: any, then RW interleaved access, S16, 2
/// channels, 48 kHz — each a refine of the previous answer.
#[test]
fn a_later_restriction_still_fits() {
    let hw = hw();
    let mut p = Params::any();
    refine(&mut p, &hw).unwrap();
    p.set_mask(P_ACCESS, Mask::of(1 << ACCESS_RW_INTERLEAVED)); p.rmask = 1 << P_ACCESS;
    refine(&mut p, &hw).unwrap();
    p.set_mask(P_FORMAT, Mask::of(1 << FMT_S16_LE)); p.rmask = 1 << P_FORMAT;
    refine(&mut p, &hw).unwrap();
    p.set_iv(P_CHANNELS, Interval::range(2, 2, true)); p.rmask = 1 << P_CHANNELS;
    refine(&mut p, &hw).unwrap();
    p.set_iv(P_RATE, Interval::range(48_000, 48_000, true)); p.rmask = 1 << P_RATE;
    refine(&mut p, &hw).unwrap();
    assert_eq!(p.iv(P_FRAME_BITS).value(), 32);
    p.set_iv(P_RATE, Interval::range(96_000, 96_000, true)); p.rmask = 1 << P_RATE;
    assert_eq!(refine(&mut p, &hw), Err(Errno::Einval));
}

/// `HW_PARAMS` on an open request chooses the first access, format,
/// channels and rate and the largest buffer, and writes the choice back.
#[test]
fn hw_params_chooses_one_configuration() {
    let mut raw = [0u8; HW_PARAMS_SIZE];
    let b = record(&mut raw);
    Params::any().store(&b);
    let r = refine_params(&b, &hw(), true).unwrap().unwrap();
    assert_eq!((r.access, r.format, r.channels, r.rate), (ACCESS_MMAP_INTERLEAVED, FMT_S16_LE, 1, 44_100));
    assert_eq!(r.frame_bytes, 2);
    assert!(r.period_bytes <= 8192 && r.buffer_bytes <= 65536 && r.buffer_frames % r.period_frames == 0);
    let back = Params::load(&b);
    assert!(back.mask(P_ACCESS).single() && back.iv(P_BUFFER_SIZE).single());
    assert_eq!((back.rate_num, back.rate_den, back.msbits), (44_100, 1, 16));
    assert_eq!(back.info & PCM_INFO_MMAP, PCM_INFO_MMAP);
}

/// A fully specified request is committed as asked.
#[test]
fn hw_params_keeps_an_exact_request() {
    let mut raw = [0u8; HW_PARAMS_SIZE];
    let b = record(&mut raw);
    let mut p = Params::any();
    p.set_mask(P_ACCESS, Mask::of(1 << ACCESS_RW_INTERLEAVED));
    p.set_mask(P_FORMAT, Mask::of(1 << FMT_S16_LE));
    p.set_iv(P_CHANNELS, Interval::range(2, 2, true));
    p.set_iv(P_RATE, Interval::range(48_000, 48_000, true));
    p.set_iv(P_PERIOD_SIZE, Interval::range(1024, 1024, true));
    p.set_iv(P_PERIODS, Interval::range(4, 4, true));
    p.store(&b);
    let r = refine_params(&b, &hw(), true).unwrap().unwrap();
    assert_eq!((r.access, r.rate, r.channels, r.period_frames, r.buffer_frames), (ACCESS_RW_INTERLEAVED, 48_000, 2, 1024, 4096));
    assert_eq!((r.period_bytes, r.buffer_bytes), (4096, 16384));
}

/// Refining a record that names no supported value fails.
#[test]
fn refine_refuses_what_the_card_lacks() {
    let mut raw = [0u8; HW_PARAMS_SIZE];
    let b = record(&mut raw);
    let mut p = Params::any();
    p.set_mask(P_FORMAT, Mask::of(1 << FMT_U8));
    p.store(&b);
    assert!(refine_params(&b, &hw(), false).is_err());
    let mut p = Params::any();
    p.set_iv(P_PERIOD_BYTES, Interval::range(1 << 20, 1 << 20, true));
    p.store(&b);
    assert!(refine_params(&b, &hw(), false).is_err());
}

/// `HW_REFINE` through the ioctl body writes the narrowed, unchosen space back.
#[test]
fn refine_ioctl_leaves_choices_open() {
    let mut raw = [0u8; HW_PARAMS_SIZE];
    let b = record(&mut raw);
    Params::any().store(&b);
    assert!(refine_params(&b, &hw(), false).unwrap().is_none());
    let back = Params::load(&b);
    assert!(!back.mask(P_ACCESS).single() && !back.iv(P_RATE).single());
}

/// A card whose DMA engine walks 128-byte blocks: every period and buffer
/// `HW_PARAMS` commits is a whole number of blocks, and a request for one
/// that is not is refused rather than silently resized.
#[test]
fn byte_step_constrains_period_and_buffer_bytes() {
    let stepped = Hw::new(1 << FMT_S16_LE, RATES_44_48, 2, 2, &Limits::new(4096, 16384, 128), PCM_INFO_MMAP | PCM_INFO_MMAP_VALID);
    let mut raw = [0u8; HW_PARAMS_SIZE];
    let b = record(&mut raw);
    let mut p = Params::any();
    p.set_iv(P_RATE, Interval::range(48_000, 48_000, true));
    p.set_iv(P_PERIOD_SIZE, Interval::range(100, 1024, true));
    p.store(&b);
    let r = refine_params(&b, &stepped, true).unwrap().unwrap();
    assert_eq!(r.period_bytes % 128, 0);
    assert_eq!(r.buffer_bytes % 128, 0);
    assert_eq!(r.buffer_bytes % r.period_bytes, 0);

    let mut p = Params::any();
    p.set_iv(P_PERIOD_BYTES, Interval::range(1000, 1000, true));
    p.store(&b);
    assert!(refine_params(&b, &stepped, false).is_err());

    let mut p = Params::any();
    p.set_iv(P_PERIOD_BYTES, Interval::range(1000, 1000, true));
    p.store(&b);
    assert!(refine_params(&b, &hw(), false).is_ok(), "an unstepped card keeps the request");
}

/// A buffer that is not a whole number of periods has no integer PERIODS
/// value: refining it fails instead of committing a ring the driver cannot
/// split into period messages.
#[test]
fn a_buffer_of_fractional_periods_is_refused() {
    let one_page = Hw::new(1 << FMT_S16_LE, RATES_44_48, 2, 2, &Limits::new(4096, 4096, 1), PCM_INFO_MMAP | PCM_INFO_MMAP_VALID);
    let mut raw = [0u8; HW_PARAMS_SIZE];
    let b = record(&mut raw);
    let mut p = Params::any();
    p.set_iv(P_RATE, Interval::range(48_000, 48_000, true));
    p.set_iv(P_PERIOD_SIZE, Interval::range(255, 255, true));
    p.set_iv(P_BUFFER_SIZE, Interval::range(1023, 1023, true));
    p.store(&b);
    assert!(refine_params(&b, &one_page, false).is_err());
}

/// aplay's request on a one-page card: 4 periods near 5.33 ms leave the
/// period size between 255 and 256 frames over a 1023-frame buffer. With a
/// byte step the card can slice, HW_PARAMS commits a buffer of whole periods
/// (or refuses); without one it commits 255 x 4 over 1023 frames.
#[test]
fn a_stepped_card_commits_a_buffer_of_whole_periods() {
    let request = |b: &UserBuf| {
        let mut p = Params::any();
        p.set_mask(P_ACCESS, Mask::of(1 << ACCESS_RW_INTERLEAVED));
        p.set_mask(P_FORMAT, Mask::of(1 << FMT_S16_LE));
        p.set_iv(P_CHANNELS, Interval::range(2, 2, true));
        p.set_iv(P_RATE, Interval::range(48_000, 48_000, true));
        p.set_iv(P_PERIOD_TIME, Interval::range(5333, 5333, false));
        p.set_iv(P_PERIOD_SIZE, Interval { openmin: true, openmax: true, ..Interval::range(255, 256, false) });
        p.set_iv(P_PERIODS, Interval::range(4, 4, true));
        p.set_iv(P_BUFFER_TIME, Interval { openmin: true, openmax: true, ..Interval::range(21312, 21313, false) });
        p.set_iv(P_BUFFER_SIZE, Interval::range(1023, 1024, true));
        p.store(b);
    };
    let stepped = Hw::new(1 << FMT_S16_LE, RATES_44_48, 2, 2, &Limits::new(4096, 4096, 64), PCM_INFO_MMAP | PCM_INFO_MMAP_VALID);
    let mut raw = [0u8; HW_PARAMS_SIZE];
    let b = record(&mut raw);
    request(&b);
    assert!(refine_params(&b, &stepped, true).is_err(), "no 64-byte period lies in that space");
    // The same intent with the slack alsa-lib's near-search leaves.
    let mut raw = [0u8; HW_PARAMS_SIZE];
    let b = record(&mut raw);
    let mut p = Params::any();
    p.set_mask(P_FORMAT, Mask::of(1 << FMT_S16_LE));
    p.set_iv(P_CHANNELS, Interval::range(2, 2, true));
    p.set_iv(P_RATE, Interval::range(48_000, 48_000, true));
    p.set_iv(P_PERIOD_TIME, Interval::range(5000, 6000, false));
    p.set_iv(P_PERIODS, Interval::range(4, 4, true));
    p.store(&b);
    let r = refine_params(&b, &stepped, true).ok().flatten().expect("the stepped card commits");
    assert_eq!(r.buffer_frames % r.period_frames, 0);
    assert_eq!(r.period_bytes % 64, 0);
    let unstepped = Hw::new(1 << FMT_S16_LE, RATES_44_48, 2, 2, &Limits::new(4096, 4096, 1), PCM_INFO_MMAP | PCM_INFO_MMAP_VALID);
    let mut raw = [0u8; HW_PARAMS_SIZE];
    let b = record(&mut raw);
    request(&b);
    let r = refine_params(&b, &unstepped, true).ok().flatten().expect("the unstepped card commits");
    assert_ne!(r.buffer_bytes % r.period_bytes, 0, "the failure the step exists to prevent");
}

/// A card that takes at most 32 periods: a request for more is refused, and
/// a large buffer chosen freely keeps whole periods within the limit.
#[test]
fn the_card_period_limit_bounds_periods() {
    let capped = Hw::new(1 << FMT_S16_LE, RATES_44_48, 2, 2,
        &Limits::new(256 * 1024, 512 * 1024, 128).with_max_periods(32), PCM_INFO_MMAP | PCM_INFO_MMAP_VALID);
    let mut raw = [0u8; HW_PARAMS_SIZE];
    let b = record(&mut raw);
    let mut p = Params::any();
    p.set_iv(P_PERIODS, Interval::range(33, 33, true));
    p.store(&b);
    assert!(refine_params(&b, &capped, false).is_err());
    let mut p = Params::any();
    p.set_iv(P_RATE, Interval::range(48_000, 48_000, true));
    p.set_iv(P_BUFFER_SIZE, Interval::range(65_536, 65_536, true));
    p.store(&b);
    let r = refine_params(&b, &capped, true).unwrap().unwrap();
    assert_eq!(r.buffer_frames, 65_536);
    assert!(r.buffer_frames / r.period_frames <= 32);
}
