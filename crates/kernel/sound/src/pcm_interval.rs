//! `snd_mask` / `snd_interval` arithmetic of the hardware-parameter space:
//! refinement, the products and quotients the parameter rules apply, and
//! the first/last choice. A refinement answers whether it narrowed the value
//! (`Ok(true)`) and fails with EINVAL when it empties it.

use syscall::errno::Errno;

/// Bits in one `snd_mask` (`SNDRV_MASK_MAX`).
pub(crate) const MASK_BITS: usize = 256;
const MASK_WORDS: usize = MASK_BITS / 32;
/// `struct snd_interval` flag bits after `min`/`max`.
pub(crate) const IV_OPENMIN: u32 = 1 << 0;
pub(crate) const IV_OPENMAX: u32 = 1 << 1;
pub(crate) const IV_INTEGER: u32 = 1 << 2;
pub(crate) const IV_EMPTY: u32 = 1 << 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Mask(pub [u32; MASK_WORDS]);

impl Mask {
    pub(crate) const fn any() -> Self { Mask([u32::MAX; MASK_WORDS]) }
    pub(crate) const fn none() -> Self { Mask([0; MASK_WORDS]) }
    /// The mask holding bits `0..64` of `bits`. # C: O(1)
    pub(crate) fn of(bits: u64) -> Self { let mut m = Self::none(); m.0[0] = bits as u32; m.0[1] = (bits >> 32) as u32; m }
    pub(crate) fn test(&self, v: u32) -> bool { (v as usize) < MASK_BITS && self.0[v as usize / 32] >> (v % 32) & 1 != 0 }
    pub(crate) fn reset(&mut self, v: u32) { if (v as usize) < MASK_BITS { self.0[v as usize / 32] &= !(1 << (v % 32)); } }
    pub(crate) fn empty(&self) -> bool { self.0.iter().all(|w| *w == 0) }
    pub(crate) fn min(&self) -> Option<u32> { (0..MASK_BITS as u32).find(|v| self.test(*v)) }
    pub(crate) fn single(&self) -> bool { self.0.iter().map(|w| w.count_ones()).sum::<u32>() == 1 }
    /// `snd_mask_refine`: intersect with `v`. # C: O(words)
    pub(crate) fn refine(&mut self, v: &Mask) -> Result<bool, Errno> {
        let old = *self;
        for (word, other) in self.0.iter_mut().zip(v.0.iter()) { *word &= *other; }
        if self.empty() { return Err(Errno::Einval); }
        Ok(*self != old)
    }
    /// Keep only the lowest member. # C: O(bits)
    pub(crate) fn refine_first(&mut self) -> Result<bool, Errno> {
        let first = self.min().ok_or(Errno::Einval)?;
        if self.single() { return Ok(false); }
        *self = Self::none(); self.0[first as usize / 32] = 1 << (first % 32);
        Ok(true)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Interval { pub min: u32, pub max: u32, pub openmin: bool, pub openmax: bool, pub integer: bool, pub empty: bool }

fn div32(a: u32, b: u32) -> (u32, u32) { if b == 0 { (u32::MAX, 0) } else { (a / b, a % b) } }
fn mul(a: u32, b: u32) -> u32 { a.checked_mul(b).unwrap_or(u32::MAX) }
fn muldiv32(a: u32, b: u32, c: u32) -> (u32, u32) {
    if c == 0 { return (u32::MAX, 0); }
    let n = a as u64 * b as u64;
    let (q, r) = (n / c as u64, (n % c as u64) as u32);
    if q >= u32::MAX as u64 { (u32::MAX, 0) } else { (q as u32, r) }
}

impl Interval {
    pub(crate) const fn any() -> Self { Interval { min: 0, max: u32::MAX, openmin: false, openmax: false, integer: false, empty: false } }
    pub(crate) const fn range(min: u32, max: u32, integer: bool) -> Self { Interval { min, max, openmin: false, openmax: false, integer, empty: false } }
    const fn none() -> Self { Interval { min: 0, max: 0, openmin: false, openmax: false, integer: false, empty: true } }
    pub(crate) fn decode(min: u32, max: u32, flags: u32) -> Self {
        Interval { min, max, openmin: flags & IV_OPENMIN != 0, openmax: flags & IV_OPENMAX != 0, integer: flags & IV_INTEGER != 0, empty: flags & IV_EMPTY != 0 }
    }
    pub(crate) fn flags(&self) -> u32 {
        (self.openmin as u32) * IV_OPENMIN | (self.openmax as u32) * IV_OPENMAX | (self.integer as u32) * IV_INTEGER | (self.empty as u32) * IV_EMPTY
    }
    fn check_empty(&self) -> bool { self.min > self.max || (self.min == self.max && (self.openmin || self.openmax)) }
    pub(crate) fn single(&self) -> bool { self.min == self.max || (self.min.wrapping_add(1) == self.max && (self.openmin || self.openmax)) }
    /// `snd_interval_value`: the one member of a single interval. # C: O(1)
    pub(crate) fn value(&self) -> u32 { if self.openmin && !self.openmax { self.max } else { self.min } }
    /// `snd_interval_test`. # C: O(1)
    pub(crate) fn test(&self, v: u32) -> bool {
        !(self.min > v || (self.min == v && self.openmin) || self.max < v || (self.max == v && self.openmax))
    }

    /// `snd_interval_refine`: intersect with `v`. # C: O(1)
    pub(crate) fn refine(&mut self, v: &Interval) -> Result<bool, Errno> {
        if self.empty { return Err(Errno::Einval); }
        let mut changed = false;
        if self.min < v.min { self.min = v.min; self.openmin = v.openmin; changed = true; }
        else if self.min == v.min && !self.openmin && v.openmin { self.openmin = true; changed = true; }
        if self.max > v.max { self.max = v.max; self.openmax = v.openmax; changed = true; }
        else if self.max == v.max && !self.openmax && v.openmax { self.openmax = true; changed = true; }
        if !self.integer && v.integer { self.integer = true; changed = true; }
        if self.integer {
            if self.openmin { self.min = self.min.wrapping_add(1); self.openmin = false; }
            if self.openmax { self.max = self.max.wrapping_sub(1); self.openmax = false; }
        } else if !self.openmin && !self.openmax && self.min == self.max { self.integer = true; }
        if self.check_empty() { *self = Self::none(); return Err(Errno::Einval); }
        Ok(changed)
    }

    /// `snd_interval_step`: narrow to multiples of `step`. # C: O(1)
    pub(crate) fn step(&mut self, step: u32) -> Result<bool, Errno> {
        if self.empty { return Err(Errno::Einval); }
        if step <= 1 { return Ok(false); }
        let mut changed = false;
        let n = self.min % step;
        if n != 0 || self.openmin { self.min = self.min.saturating_add(step - n); self.openmin = false; changed = true; }
        let n = self.max % step;
        if n != 0 || self.openmax { self.max -= n; self.openmax = false; changed = true; }
        if self.check_empty() { *self = Self::none(); return Err(Errno::Einval); }
        Ok(changed)
    }

    /// `snd_interval_refine_first`. # C: O(1)
    pub(crate) fn refine_first(&mut self) -> Result<bool, Errno> {
        if self.empty { return Err(Errno::Einval); }
        if self.single() { return Ok(false); }
        let last_max = self.max;
        self.max = self.min;
        if self.openmin { self.max = self.max.wrapping_add(1); }
        self.openmax = self.openmax && self.max >= last_max;
        Ok(true)
    }

    /// `snd_interval_refine_last`. # C: O(1)
    pub(crate) fn refine_last(&mut self) -> Result<bool, Errno> {
        if self.empty { return Err(Errno::Einval); }
        if self.single() { return Ok(false); }
        let last_min = self.min;
        self.min = self.max;
        if self.openmax { self.min = self.min.wrapping_sub(1); }
        self.openmin = self.openmin && self.min <= last_min;
        Ok(true)
    }

    /// `snd_interval_list`: narrow to the members of `list` it contains. # C: O(list)
    pub(crate) fn refine_list(&mut self, list: impl Iterator<Item = u32>) -> Result<bool, Errno> {
        let (mut lo, mut hi, mut any) = (u32::MAX, 0, false);
        for v in list.filter(|v| self.test(*v)) { lo = lo.min(v); hi = hi.max(v); any = true; }
        if !any { *self = Self::none(); return Err(Errno::Einval); }
        self.refine(&Interval::range(lo, hi, false))
    }
}

/// `snd_interval_mul`. # C: O(1)
pub(crate) fn iv_mul(a: &Interval, b: &Interval) -> Interval {
    if a.empty || b.empty { return Interval::none(); }
    Interval { min: mul(a.min, b.min), openmin: a.openmin || b.openmin, max: mul(a.max, b.max), openmax: a.openmax || b.openmax,
        integer: a.integer && b.integer, empty: false }
}

/// `snd_interval_div`. # C: O(1)
pub(crate) fn iv_div(a: &Interval, b: &Interval) -> Interval {
    if a.empty || b.empty { return Interval::none(); }
    let (min, r) = div32(a.min, b.max);
    let mut c = Interval { min, openmin: r != 0 || a.openmin || b.openmax, max: u32::MAX, openmax: false, integer: false, empty: false };
    if b.min > 0 {
        let (max, r) = div32(a.max, b.min);
        if r != 0 { c.max = max.wrapping_add(1); c.openmax = true; } else { c.max = max; c.openmax = a.openmax || b.openmin; }
    }
    c
}

/// `snd_interval_muldivk`: a × b / k. # C: O(1)
pub(crate) fn iv_muldivk(a: &Interval, b: &Interval, k: u32) -> Interval {
    if a.empty || b.empty { return Interval::none(); }
    let (min, r) = muldiv32(a.min, b.min, k);
    let mut c = Interval { min, openmin: r != 0 || a.openmin || b.openmin, max: 0, openmax: false, integer: false, empty: false };
    let (max, r) = muldiv32(a.max, b.max, k);
    if r != 0 { c.max = max.wrapping_add(1); c.openmax = true; } else { c.max = max; c.openmax = a.openmax || b.openmax; }
    c
}

/// `snd_interval_mulkdiv`: a × k / b. # C: O(1)
pub(crate) fn iv_mulkdiv(a: &Interval, k: u32, b: &Interval) -> Interval {
    if a.empty || b.empty { return Interval::none(); }
    let (min, r) = muldiv32(a.min, k, b.max);
    let mut c = Interval { min, openmin: r != 0 || a.openmin || b.openmax, max: u32::MAX, openmax: false, integer: false, empty: false };
    if b.min > 0 {
        let (max, r) = muldiv32(a.max, k, b.min);
        if r != 0 { c.max = max.wrapping_add(1); c.openmax = true; } else { c.max = max; c.openmax = a.openmax || b.openmin; }
    }
    c
}
