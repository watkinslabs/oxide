//! Hardware-parameter negotiation (`HW_REFINE` / `HW_PARAMS`). A card's
//! capabilities become constraints; refinement narrows the caller's
//! parameter space through the standard parameter rules until nothing
//! changes, and only `HW_PARAMS` chooses one value per parameter.
use syscall::errno::Errno;

use crate::format;
use crate::pcm_interval::{iv_div, iv_mul, iv_muldivk, iv_mulkdiv, Interval, Mask};
use crate::uapi::*;

/// Transfer model this core implements for every card: interleaved, whole
/// blocks. Card-specific capabilities are ORed in from the card's ops.
const CORE_INFO_FLAGS: u32 = PCM_INFO_INTERLEAVED | PCM_INFO_BLOCK_TRANSFER;
/// Smallest period the transfer path schedules, in bytes.
const PERIOD_BYTES_MIN: u32 = 64;
/// A ring needs one period in flight and one being refilled.
const PERIODS_MIN: u32 = 2;
/// `snd_pcm_subformat_t` standard.
const SUBFORMAT_STD: u32 = 0;
const USEC_PER_SEC: u32 = 1_000_000;
const BITS_PER_BYTE: u32 = 8;
const MASK_PARAMS: usize = 3;
const FIRST_INTERVAL: usize = P_SAMPLE_BITS;
const LAST_INTERVAL: usize = P_TICK_TIME;
const INTERVAL_PARAMS: usize = LAST_INTERVAL - FIRST_INTERVAL + 1;

fn err(e: Errno) -> i64 { -(e.as_i32() as i64) }
fn bit(param: usize) -> u32 { 1 << param }

/// One `struct snd_pcm_hw_params`, decoded.
#[derive(Clone, Debug)]
pub(crate) struct Params {
    masks: [Mask; MASK_PARAMS],
    iv: [Interval; INTERVAL_PARAMS],
    pub rmask: u32,
    pub cmask: u32,
    pub info: u32,
    pub msbits: u32,
    pub rate_num: u32,
    pub rate_den: u32,
}

impl Params {
    pub(crate) fn load(b: &UserBuf) -> Self {
        let masks = core::array::from_fn(|k| Mask(core::array::from_fn(|w| b.r32(HWP_MASKS + k * HWP_MASK_STRIDE + w * 4))));
        let iv = core::array::from_fn(|i| {
            let o = HWP_INTERVALS + i * HWP_INTERVAL_STRIDE;
            Interval::decode(b.r32(o), b.r32(o + 4), b.r32(o + 8))
        });
        Params { masks, iv, rmask: b.r32(HWP_RMASK), cmask: b.r32(HWP_CMASK), info: b.r32(HWP_INFO), msbits: b.r32(HWP_MSBITS),
            rate_num: b.r32(HWP_RATE_NUM), rate_den: b.r32(HWP_RATE_DEN) }
    }
    pub(crate) fn store(&self, b: &UserBuf) {
        for (k, mask) in self.masks.iter().enumerate() { for (w, word) in mask.0.iter().enumerate() { b.w32(HWP_MASKS + k * HWP_MASK_STRIDE + w * 4, *word); } }
        for (i, iv) in self.iv.iter().enumerate() {
            let o = HWP_INTERVALS + i * HWP_INTERVAL_STRIDE;
            b.w32(o, iv.min); b.w32(o + 4, iv.max); b.w32(o + 8, iv.flags());
        }
        b.w32(HWP_RMASK, self.rmask); b.w32(HWP_CMASK, self.cmask); b.w32(HWP_INFO, self.info); b.w32(HWP_MSBITS, self.msbits);
        b.w32(HWP_RATE_NUM, self.rate_num); b.w32(HWP_RATE_DEN, self.rate_den); b.w64(HWP_FIFO_SIZE, 0);
    }
    pub(crate) fn mask(&self, k: usize) -> &Mask { &self.masks[k] }
    pub(crate) fn iv(&self, k: usize) -> &Interval { &self.iv[k - FIRST_INTERVAL] }
    fn iv_mut(&mut self, k: usize) -> &mut Interval { &mut self.iv[k - FIRST_INTERVAL] }
    #[cfg(test)]
    pub(crate) fn any() -> Self {
        Params { masks: [Mask::any(); MASK_PARAMS], iv: [Interval::any(); INTERVAL_PARAMS], rmask: u32::MAX, cmask: 0, info: 0, msbits: 0, rate_num: 0, rate_den: 0 }
    }
    #[cfg(test)]
    pub(crate) fn set_mask(&mut self, k: usize, mask: Mask) { self.masks[k] = mask; }
    #[cfg(test)]
    pub(crate) fn set_iv(&mut self, k: usize, iv: Interval) { *self.iv_mut(k) = iv; }
}

/// A card stream's capabilities as hardware constraints.
pub(crate) struct Hw {
    access: Mask,
    formats: Mask,
    rates: u64,
    channels: (u32, u32),
    period_bytes_max: u32,
    buffer_bytes_max: u32,
    byte_step: u32,
    periods_max: u32,
    info: u32,
}

/// Transfer geometry the card driver reports.
pub(crate) type Limits = crate::ops::HwLimits;

impl Hw {
    /// Constraints of a stream offering `formats` (ALSA format bits), `rates`
    /// (`format::RATE_HZ` index bits), `ch_min..=ch_max` channels, the
    /// card's transfer limits and info flags (mmap included when offered).
    /// # C: O(1)
    pub(crate) fn new(formats: u64, rates: u64, ch_min: u8, ch_max: u8, limits: &Limits, info_flags: u32) -> Self {
        let info = CORE_INFO_FLAGS | info_flags;
        let mut access = 1u64 << ACCESS_RW_INTERLEAVED;
        if info & PCM_INFO_MMAP != 0 { access |= 1 << ACCESS_MMAP_INTERLEAVED; }
        let negotiable = (0..64).filter(|f| format::mask_has(formats, *f)).fold(0u64, |m, f| m | 1 << f);
        Hw { access: Mask::of(access), formats: Mask::of(negotiable), rates, channels: (ch_min as u32, ch_max as u32),
            period_bytes_max: limits.max_period_bytes.max(PERIOD_BYTES_MIN),
            buffer_bytes_max: limits.max_buffer_bytes.max(PERIOD_BYTES_MIN * PERIODS_MIN),
            byte_step: limits.byte_step.max(1), periods_max: limits.max_periods.max(PERIODS_MIN), info }
    }
    fn rate_list(&self) -> impl Iterator<Item = u32> + '_ {
        format::RATE_HZ.iter().enumerate().filter(|(i, _)| self.rates >> i & 1 != 0).map(|(_, hz)| *hz)
    }
    fn mask(&self, k: usize) -> Mask {
        match k { P_ACCESS => self.access, P_FORMAT => self.formats, _ => Mask::of(1 << SUBFORMAT_STD) }
    }
    fn interval(&self, k: usize) -> Interval {
        let rate = (self.rate_list().min().unwrap_or(0), self.rate_list().max().unwrap_or(0));
        match k {
            P_CHANNELS => Interval::range(self.channels.0, self.channels.1, true),
            P_RATE => Interval::range(rate.0, rate.1, false),
            P_PERIOD_BYTES => Interval::range(PERIOD_BYTES_MIN, self.period_bytes_max, false),
            P_PERIODS => Interval::range(PERIODS_MIN, (self.buffer_bytes_max / PERIOD_BYTES_MIN).min(self.periods_max), true),
            P_BUFFER_BYTES => Interval::range(PERIOD_BYTES_MIN, self.buffer_bytes_max, true),
            P_BUFFER_SIZE | P_SAMPLE_BITS | P_FRAME_BITS => Interval { integer: true, ..Interval::any() },
            _ => Interval::any(),
        }
    }
}

/// The relation one rule applies to its target parameter.
#[derive(Clone, Copy)]
enum Op { Format, SampleBits, Mul(usize, usize), Div(usize, usize), MulDivK(usize, usize, u32), MulKDiv(usize, u32, usize), RateList, BufferBytesMax, ByteStep }

/// Target, relation and dependencies, in the order the core installs them.
const RULES: [(usize, Op, &[usize]); 24] = [
    (P_FORMAT, Op::Format, &[P_SAMPLE_BITS]),
    (P_SAMPLE_BITS, Op::SampleBits, &[P_FORMAT, P_SAMPLE_BITS]),
    (P_SAMPLE_BITS, Op::Div(P_FRAME_BITS, P_CHANNELS), &[P_FRAME_BITS, P_CHANNELS]),
    (P_FRAME_BITS, Op::Mul(P_SAMPLE_BITS, P_CHANNELS), &[P_SAMPLE_BITS, P_CHANNELS]),
    (P_FRAME_BITS, Op::MulKDiv(P_PERIOD_BYTES, BITS_PER_BYTE, P_PERIOD_SIZE), &[P_PERIOD_BYTES, P_PERIOD_SIZE]),
    (P_FRAME_BITS, Op::MulKDiv(P_BUFFER_BYTES, BITS_PER_BYTE, P_BUFFER_SIZE), &[P_BUFFER_BYTES, P_BUFFER_SIZE]),
    (P_CHANNELS, Op::Div(P_FRAME_BITS, P_SAMPLE_BITS), &[P_FRAME_BITS, P_SAMPLE_BITS]),
    (P_RATE, Op::MulKDiv(P_PERIOD_SIZE, USEC_PER_SEC, P_PERIOD_TIME), &[P_PERIOD_SIZE, P_PERIOD_TIME]),
    (P_RATE, Op::MulKDiv(P_BUFFER_SIZE, USEC_PER_SEC, P_BUFFER_TIME), &[P_BUFFER_SIZE, P_BUFFER_TIME]),
    (P_PERIODS, Op::Div(P_BUFFER_SIZE, P_PERIOD_SIZE), &[P_BUFFER_SIZE, P_PERIOD_SIZE]),
    (P_PERIOD_SIZE, Op::Div(P_BUFFER_SIZE, P_PERIODS), &[P_BUFFER_SIZE, P_PERIODS]),
    (P_PERIOD_SIZE, Op::MulKDiv(P_PERIOD_BYTES, BITS_PER_BYTE, P_FRAME_BITS), &[P_PERIOD_BYTES, P_FRAME_BITS]),
    (P_PERIOD_SIZE, Op::MulDivK(P_PERIOD_TIME, P_RATE, USEC_PER_SEC), &[P_PERIOD_TIME, P_RATE]),
    (P_BUFFER_SIZE, Op::Mul(P_PERIOD_SIZE, P_PERIODS), &[P_PERIOD_SIZE, P_PERIODS]),
    (P_BUFFER_SIZE, Op::MulKDiv(P_BUFFER_BYTES, BITS_PER_BYTE, P_FRAME_BITS), &[P_BUFFER_BYTES, P_FRAME_BITS]),
    (P_BUFFER_SIZE, Op::MulDivK(P_BUFFER_TIME, P_RATE, USEC_PER_SEC), &[P_BUFFER_TIME, P_RATE]),
    (P_PERIOD_BYTES, Op::MulDivK(P_PERIOD_SIZE, P_FRAME_BITS, BITS_PER_BYTE), &[P_PERIOD_SIZE, P_FRAME_BITS]),
    (P_BUFFER_BYTES, Op::MulDivK(P_BUFFER_SIZE, P_FRAME_BITS, BITS_PER_BYTE), &[P_BUFFER_SIZE, P_FRAME_BITS]),
    (P_PERIOD_TIME, Op::MulKDiv(P_PERIOD_SIZE, USEC_PER_SEC, P_RATE), &[P_PERIOD_SIZE, P_RATE]),
    (P_BUFFER_TIME, Op::MulKDiv(P_BUFFER_SIZE, USEC_PER_SEC, P_RATE), &[P_BUFFER_SIZE, P_RATE]),
    (P_BUFFER_BYTES, Op::BufferBytesMax, &[P_BUFFER_BYTES]),
    (P_RATE, Op::RateList, &[P_RATE]),
    (P_PERIOD_BYTES, Op::ByteStep, &[P_PERIOD_BYTES]),
    (P_BUFFER_BYTES, Op::ByteStep, &[P_BUFFER_BYTES]),
];

fn apply(p: &mut Params, hw: &Hw, var: usize, op: Op) -> Result<bool, Errno> {
    match op {
        Op::Format => {
            let bits = *p.iv(P_SAMPLE_BITS);
            let mut keep = Mask::any();
            for f in 0..64u32 {
                if !p.mask(P_FORMAT).test(f) { continue; }
                if let Some(w) = format::phys_bits(f) { if w < bits.min || w > bits.max { keep.reset(f); } }
            }
            p.masks[P_FORMAT].refine(&keep)
        }
        Op::SampleBits => {
            let widths = (0..64u32).filter(|f| p.mask(P_FORMAT).test(*f)).filter_map(format::phys_bits);
            let (lo, hi) = widths.fold((u32::MAX, 0), |(lo, hi), w| (lo.min(w), hi.max(w)));
            p.iv_mut(var).refine(&Interval::range(lo, hi, true))
        }
        Op::Mul(a, b) => { let t = iv_mul(p.iv(a), p.iv(b)); p.iv_mut(var).refine(&t) }
        Op::Div(a, b) => { let t = iv_div(p.iv(a), p.iv(b)); p.iv_mut(var).refine(&t) }
        Op::MulDivK(a, b, k) => { let t = iv_muldivk(p.iv(a), p.iv(b), k); p.iv_mut(var).refine(&t) }
        Op::MulKDiv(a, k, b) => { let t = iv_mulkdiv(p.iv(a), k, p.iv(b)); p.iv_mut(var).refine(&t) }
        Op::RateList => p.iv_mut(var).refine_list(hw.rate_list()),
        Op::BufferBytesMax => p.iv_mut(var).refine(&Interval::range(0, hw.buffer_bytes_max, true)),
        Op::ByteStep => p.iv_mut(var).step(hw.byte_step),
    }
}

/// `snd_pcm_hw_refine`: narrow the requested (`rmask`) parameters to the
/// hardware, then run the rules until no parameter changes. # C: O(rules × passes)
pub(crate) fn refine(p: &mut Params, hw: &Hw) -> Result<(), Errno> {
    p.info = 0;
    if p.rmask & bit(P_SAMPLE_BITS) != 0 { p.msbits = 0; }
    if p.rmask & bit(P_RATE) != 0 { p.rate_num = 0; p.rate_den = 0; }
    for k in 0..MASK_PARAMS {
        if p.masks[k].empty() { return Err(Errno::Einval); }
        if p.rmask & bit(k) == 0 { continue; }
        if p.masks[k].refine(&hw.mask(k))? { p.cmask |= bit(k); }
    }
    for k in FIRST_INTERVAL..=LAST_INTERVAL {
        if p.iv(k).empty { return Err(Errno::Einval); }
        if p.rmask & bit(k) == 0 { continue; }
        if p.iv_mut(k).refine(&hw.interval(k))? { p.cmask |= bit(k); }
    }
    let mut vstamps = [0u32; LAST_INTERVAL + 1];
    for (k, stamp) in vstamps.iter_mut().enumerate() { if p.rmask & bit(k) != 0 { *stamp = 1; } }
    let mut rstamps = [0u32; RULES.len()];
    let mut stamp = 2u32;
    loop {
        let mut again = false;
        for (r, (var, op, deps)) in RULES.iter().enumerate() {
            if !deps.iter().any(|d| vstamps[*d] > rstamps[r]) { continue; }
            if apply(p, hw, *var, *op)? { p.cmask |= bit(*var); vstamps[*var] = stamp; again = true; }
            rstamps[r] = stamp;
            stamp += 1;
        }
        if !again { break; }
    }
    p.rmask = 0;
    Ok(())
}

/// `fixup_unreferenced_params`: msbits, the exact rate and the stream's
/// info once the parameters pin them. # C: O(formats)
pub(crate) fn fixup(p: &mut Params, hw: &Hw) {
    if p.msbits == 0 {
        if p.iv(P_SAMPLE_BITS).single() { p.msbits = p.iv(P_SAMPLE_BITS).value(); }
        if p.mask(P_FORMAT).single() { p.msbits = p.mask(P_FORMAT).min().map_or(p.msbits, format::msbits); }
    }
    if p.rate_den == 0 && p.iv(P_RATE).single() { p.rate_num = p.iv(P_RATE).value(); p.rate_den = 1; }
    if p.info == 0 { p.info = hw.info; }
}

/// `snd_pcm_hw_params_choose`: one value per parameter, first of each except
/// the largest buffer, refining after each choice. # C: O(choices × refine)
pub(crate) fn choose(p: &mut Params, hw: &Hw) -> Result<(), Errno> {
    for var in [P_ACCESS, P_FORMAT, P_SUBFORMAT, P_CHANNELS, P_RATE, P_PERIOD_TIME, P_BUFFER_SIZE, P_TICK_TIME] {
        let changed = if var < MASK_PARAMS { p.masks[var].refine_first()? }
            else if var == P_BUFFER_SIZE { p.iv_mut(var).refine_last()? } else { p.iv_mut(var).refine_first()? };
        if changed { p.cmask |= bit(var); p.rmask |= bit(var); refine(p, hw)?; }
    }
    Ok(())
}

/// Concrete geometry a committed parameter set names (ALSA format enum + Hz).
pub(crate) struct Resolved {
    pub format: u32,
    pub rate: u32,
    pub channels: u32,
    pub frame_bytes: u32,
    pub access: u32,
    pub period_frames: u32,
    pub buffer_frames: u32,
    pub period_bytes: u32,
    pub buffer_bytes: u32,
    pub subformat: u32,
    pub rate_num: u32,
    pub rate_den: u32,
}

/// `HW_REFINE` (`commit` false) or `HW_PARAMS` on the caller's record: the
/// refined (and for `HW_PARAMS`, chosen) parameters are written back.
/// # C: O(choices × rules × passes)
pub(crate) fn refine_params(b: &UserBuf, hw: &Hw, commit: bool) -> Result<Option<Resolved>, i64> {
    let mut p = Params::load(b);
    if commit { p.rmask = u32::MAX; }
    refine(&mut p, hw).map_err(err)?;
    if commit { choose(&mut p, hw).map_err(err)?; }
    fixup(&mut p, hw);
    p.store(b);
    if !commit { return Ok(None); }
    resolved(&p).map(Some).ok_or(err(Errno::Einval))
}

/// The single values of a chosen parameter set. # C: O(1)
pub(crate) fn resolved(p: &Params) -> Option<Resolved> {
    let access = p.mask(P_ACCESS).min()?;
    let format = p.mask(P_FORMAT).min()?;
    let channels = p.iv(P_CHANNELS).value();
    let frame_bytes = p.iv(P_FRAME_BITS).value() / BITS_PER_BYTE;
    let period_frames = p.iv(P_PERIOD_SIZE).value();
    let buffer_frames = p.iv(P_BUFFER_SIZE).value();
    if frame_bytes == 0 || period_frames == 0 || buffer_frames < period_frames { return None; }
    Some(Resolved { format, rate: p.iv(P_RATE).value(), channels, frame_bytes, access, period_frames, buffer_frames,
        period_bytes: period_frames * frame_bytes, buffer_bytes: buffer_frames * frame_bytes,
        subformat: p.mask(P_SUBFORMAT).min().unwrap_or(SUBFORMAT_STD), rate_num: p.rate_num, rate_den: p.rate_den })
}

/// Limits from the card's ops, falling back to a one-page period.
/// # C: O(1)
pub(crate) fn limits_for(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> Limits {
    match crate::ops::hw_limits_for(owner, device) {
        Some(limits) => limits,
        None => Limits::new(hal::PAGE_SIZE_BYTES as u32, hal::PAGE_SIZE_BYTES as u32 * PERIODS_MIN, 1),
    }
}

#[cfg(test)]
#[path = "tests/pcm_refine.rs"]
mod tests;
