// Clocksource descriptions and the two selections over them (`20§12`):
// current = highest rating not marked unstable; watchdog = highest rating
// among sources that need no verification. Pure.

/// Registered x86 clocksources, indexed by `Cs as usize`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Cs { Tsc = 0, Hpet = 1, AcpiPm = 2 }

pub const N_CS: usize = 3;
pub const ALL: [Cs; N_CS] = [Cs::Tsc, Cs::Hpet, Cs::AcpiPm];

pub const RATING_TSC: u16 = 300;
pub const RATING_HPET: u16 = 250;
pub const RATING_ACPI_PM: u16 = 200;
/// Counter widths: TSC 64 bits, HPET main counter read as 32, PM timer 24.
pub const MASK_TSC: u64 = u64::MAX;
pub const MASK_HPET: u64 = 0xffff_ffff;
pub const MASK_ACPI_PM: u64 = 0x00ff_ffff;
/// ACPI PM timer rate.
pub const PMTMR_HZ: u64 = 3_579_545;
const NS_PER_SEC: u64 = 1_000_000_000;

impl Cs {
    /// # C: O(1)
    pub const fn from_u8(v: u8) -> Cs { match v { 1 => Cs::Hpet, 2 => Cs::AcpiPm, _ => Cs::Tsc } }
    /// `/sys/devices/system/clocksource` name. # C: O(1)
    pub const fn name(self) -> &'static str { match self { Cs::Tsc => "tsc", Cs::Hpet => "hpet", Cs::AcpiPm => "acpi_pm" } }
    /// # C: O(1)
    pub const fn bit(self) -> u8 { 1 << self as u8 }
}

/// One registered clocksource.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Desc {
    pub rating: u16,
    pub hz: u64,
    pub mask: u64,
    /// Watched by the watchdog rather than eligible to be one.
    pub must_verify: bool,
    /// Frequency is a hardware constant (500 ppm watchdog allowance).
    pub calibrated: bool,
}

impl Desc {
    /// # C: O(1)
    pub const fn hpet(hz: u64) -> Desc { Desc { rating: RATING_HPET, hz, mask: MASK_HPET, must_verify: false, calibrated: true } }
    /// # C: O(1)
    pub const fn acpi_pm() -> Desc { Desc { rating: RATING_ACPI_PM, hz: PMTMR_HZ, mask: MASK_ACPI_PM, must_verify: false, calibrated: true } }
    /// # C: O(1)
    pub const fn tsc(hz: u64, must_verify: bool) -> Desc { Desc { rating: RATING_TSC, hz, mask: MASK_TSC, must_verify, calibrated: false } }

    /// Nanoseconds for a masked cycle delta. # C: O(1)
    pub fn cyc2ns(&self, from: u64, to: u64) -> u64 {
        if self.hz == 0 { return 0; }
        (((to.wrapping_sub(from) & self.mask) as u128 * NS_PER_SEC as u128) / self.hz as u128) as u64
    }

    /// Longest interval a delta can cover safely: half the counter range.
    /// # C: O(1)
    pub fn max_idle_ns(&self) -> u64 {
        if self.hz == 0 { return 0; }
        ((self.mask as u128 * NS_PER_SEC as u128 / self.hz as u128).min(u64::MAX as u128) as u64) >> 1
    }
}

/// Highest-rated usable source; `unstable` is a `Cs::bit` set. # C: O(N_CS)
pub fn best(descs: &[Option<Desc>; N_CS], unstable: u8) -> Option<Cs> {
    ALL.into_iter()
        .filter(|cs| unstable & cs.bit() == 0)
        .filter_map(|cs| descs[cs as usize].filter(|d| d.rating != 0).map(|d| (cs, d.rating)))
        .max_by_key(|&(_, r)| r).map(|(cs, _)| cs)
}

/// Highest-rated source that needs no verification. # C: O(N_CS)
pub fn watchdog(descs: &[Option<Desc>; N_CS]) -> Option<Cs> {
    ALL.into_iter()
        .filter_map(|cs| descs[cs as usize].filter(|d| !d.must_verify).map(|d| (cs, d.rating)))
        .max_by_key(|&(_, r)| r).map(|(cs, _)| cs)
}

/// TSC properties the trust decisions read.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TscTrust {
    pub constant: bool,
    pub nonstop: bool,
    pub tsc_adjust: bool,
    pub reliable: bool,
    pub intel: bool,
    pub packages: u32,
}

/// Packages above which a constant, non-stop TSC is still watched.
const MAX_UNWATCHED_PACKAGES: u32 = 4;

/// Whether the TSC goes under the watchdog. # C: O(1)
pub fn tsc_must_verify(t: TscTrust) -> bool {
    if t.reliable { return false; }
    !(t.constant && t.nonstop && t.tsc_adjust && t.packages <= MAX_UNWATCHED_PACKAGES)
}

/// Whether the TSCs of different CPUs cannot be assumed synchronized:
/// without a constant rate or reliability claim, multi-package non-Intel
/// systems are assumed unsynchronized. # C: O(1)
pub fn tsc_unsynchronized(t: TscTrust) -> bool {
    if t.constant || t.reliable { return false; }
    !t.intel && t.packages > 1
}
