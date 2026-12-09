//! FADT CMOS RTC register indexes: the extended alarm and century bytes the
//! CMOS clock driver reads.

use core::sync::atomic::{AtomicU32, Ordering};

/// FADT revision that introduced the century register.
pub const FADT2_REVISION: u8 = 2;
/// CMOS RAM indexes at or above this are not RTC registers.
const CMOS_INDEX_LIMIT: u8 = 128;

/// FADT RTC register indexes as published.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RtcRegisters { pub revision: u8, pub day_alarm: u8, pub month_alarm: u8, pub century: u8 }

impl RtcRegisters {
    /// Century register the clock reads and writes: only from a revision-2
    /// table that names one. # C: O(1)
    pub fn century_reg(&self) -> Option<u8> {
        (self.revision >= FADT2_REVISION && self.century != 0).then_some(self.century)
    }
    /// The driver's view: an index past CMOS RAM is treated as absent.
    /// # C: O(1)
    pub fn sanitized(self) -> Self {
        let keep = |r: u8| if r >= CMOS_INDEX_LIMIT { 0 } else { r };
        Self { day_alarm: keep(self.day_alarm), month_alarm: keep(self.month_alarm), century: keep(self.century), ..self }
    }
}

/// Packed `revision | day << 8 | month << 16 | century << 24`; 0 = no FADT.
static PUBLISHED: AtomicU32 = AtomicU32::new(0);

/// Retain the decoded indexes. # C: O(1)
pub(crate) fn publish(r: RtcRegisters) {
    PUBLISHED.store(u32::from_le_bytes([r.revision, r.day_alarm, r.month_alarm, r.century]), Ordering::Release);
}

/// The published indexes; all zero before the FADT is decoded. # C: O(1)
pub fn registers() -> RtcRegisters {
    let [revision, day_alarm, month_alarm, century] = PUBLISHED.load(Ordering::Acquire).to_le_bytes();
    RtcRegisters { revision, day_alarm, month_alarm, century }
}
