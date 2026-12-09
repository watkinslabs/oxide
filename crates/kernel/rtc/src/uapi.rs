//! `<linux/rtc.h>` ABI: ioctl numbers, record layouts, event and parameter
//! constants, class limits.

use timekeeper::rtc::{RtcTime, RtcWkalrm};

const IOC_NONE: u32 = 0;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;
/// ioctl type byte of the RTC interface.
const RTC_MAGIC: u32 = b'p' as u32;

const fn ioc(dir: u32, nr: u32, size: usize) -> u32 { (dir << 30) | ((size as u32) << 16) | (RTC_MAGIC << 8) | nr }

/// `struct rtc_time`: nine `int`s.
pub const RTC_TIME_SIZE: usize = 36;
/// `struct rtc_wkalrm`: two flag bytes, padding, `rtc_time`.
pub const RTC_WKALRM_SIZE: usize = 40;
/// Offset of `rtc_wkalrm.time`.
const WKALRM_TIME: usize = 4;
/// `struct rtc_param`: `param`, value union, `index`, padding.
pub const RTC_PARAM_SIZE: usize = 24;
/// `unsigned long`.
pub const ULONG_SIZE: usize = 8;
/// `unsigned int`.
pub const UINT_SIZE: usize = 4;
/// `struct rtc_pll_info`: six `int`s and a `long`.
const RTC_PLL_SIZE: usize = 32;

pub const RTC_AIE_ON: u32 = ioc(IOC_NONE, 0x01, 0);
pub const RTC_AIE_OFF: u32 = ioc(IOC_NONE, 0x02, 0);
pub const RTC_UIE_ON: u32 = ioc(IOC_NONE, 0x03, 0);
pub const RTC_UIE_OFF: u32 = ioc(IOC_NONE, 0x04, 0);
pub const RTC_PIE_ON: u32 = ioc(IOC_NONE, 0x05, 0);
pub const RTC_PIE_OFF: u32 = ioc(IOC_NONE, 0x06, 0);
pub const RTC_WIE_ON: u32 = ioc(IOC_NONE, 0x0f, 0);
pub const RTC_WIE_OFF: u32 = ioc(IOC_NONE, 0x10, 0);
pub const RTC_ALM_SET: u32 = ioc(IOC_WRITE, 0x07, RTC_TIME_SIZE);
pub const RTC_ALM_READ: u32 = ioc(IOC_READ, 0x08, RTC_TIME_SIZE);
pub const RTC_RD_TIME: u32 = ioc(IOC_READ, 0x09, RTC_TIME_SIZE);
pub const RTC_SET_TIME: u32 = ioc(IOC_WRITE, 0x0a, RTC_TIME_SIZE);
pub const RTC_IRQP_READ: u32 = ioc(IOC_READ, 0x0b, ULONG_SIZE);
pub const RTC_IRQP_SET: u32 = ioc(IOC_WRITE, 0x0c, ULONG_SIZE);
pub const RTC_EPOCH_READ: u32 = ioc(IOC_READ, 0x0d, ULONG_SIZE);
pub const RTC_EPOCH_SET: u32 = ioc(IOC_WRITE, 0x0e, ULONG_SIZE);
pub const RTC_WKALM_SET: u32 = ioc(IOC_WRITE, 0x0f, RTC_WKALRM_SIZE);
pub const RTC_WKALM_RD: u32 = ioc(IOC_READ, 0x10, RTC_WKALRM_SIZE);
pub const RTC_PLL_GET: u32 = ioc(IOC_READ, 0x11, RTC_PLL_SIZE);
pub const RTC_PLL_SET: u32 = ioc(IOC_WRITE, 0x12, RTC_PLL_SIZE);
pub const RTC_PARAM_GET: u32 = ioc(IOC_WRITE, 0x13, RTC_PARAM_SIZE);
pub const RTC_PARAM_SET: u32 = ioc(IOC_WRITE, 0x14, RTC_PARAM_SIZE);
pub const RTC_VL_READ: u32 = ioc(IOC_READ, 0x13, UINT_SIZE);
pub const RTC_VL_CLR: u32 = ioc(IOC_NONE, 0x14, 0);

/// Event flags in the read word: any event, then its kind.
pub const RTC_IRQF: u8 = 0x80;
pub const RTC_PF: u8 = 0x40;
pub const RTC_AF: u8 = 0x20;
pub const RTC_UF: u8 = 0x10;
/// Event count shift in the read word.
pub const RTC_COUNT_SHIFT: u32 = 8;

/// `rtc_param.param`.
pub const RTC_PARAM_FEATURES: u64 = 0;
pub const RTC_PARAM_CORRECTION: u64 = 1;
pub const RTC_PARAM_BACKUP_SWITCH_MODE: u64 = 2;

/// Highest periodic rate.
pub const RTC_MAX_FREQ: i32 = 8192;
/// Minors in the class region.
pub const RTC_DEV_MAX: u32 = 16;
/// `max_user_freq` a new class device starts with.
pub const DEFAULT_MAX_USER_FREQ: i32 = 64;
/// `max_user_freq` store bound (exclusive).
pub const MAX_USER_FREQ_LIMIT: u64 = 4096;
/// Class name: `/sys/class/rtc`, `/proc/devices`, uevent SUBSYSTEM.
pub const CLASS_NAME: &str = "rtc";

/// Encode `struct rtc_time`. # C: O(1)
pub fn tm_bytes(tm: &RtcTime) -> [u8; RTC_TIME_SIZE] {
    let mut b = [0u8; RTC_TIME_SIZE];
    let f = [tm.sec, tm.min, tm.hour, tm.mday, tm.mon, tm.year, tm.wday, tm.yday, tm.isdst];
    for (i, v) in f.iter().enumerate() { b[i * 4..i * 4 + 4].copy_from_slice(&v.to_ne_bytes()); }
    b
}

/// Decode `struct rtc_time`. # C: O(1)
pub fn tm_from(b: &[u8; RTC_TIME_SIZE]) -> RtcTime {
    let f = |i: usize| i32::from_ne_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
    RtcTime { sec: f(0), min: f(1), hour: f(2), mday: f(3), mon: f(4), year: f(5), wday: f(6), yday: f(7), isdst: f(8) }
}

/// Encode `struct rtc_wkalrm` (padding zero). # C: O(1)
pub fn wkalrm_bytes(a: &RtcWkalrm) -> [u8; RTC_WKALRM_SIZE] {
    let mut b = [0u8; RTC_WKALRM_SIZE];
    b[0] = a.enabled; b[1] = a.pending;
    b[WKALRM_TIME..].copy_from_slice(&tm_bytes(&a.time));
    b
}

/// Decode `struct rtc_wkalrm`. # C: O(1)
pub fn wkalrm_from(b: &[u8; RTC_WKALRM_SIZE]) -> RtcWkalrm {
    let mut t = [0u8; RTC_TIME_SIZE];
    t.copy_from_slice(&b[WKALRM_TIME..]);
    RtcWkalrm { enabled: b[0], pending: b[1], time: tm_from(&t) }
}

/// `struct rtc_param`.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RtcParam { pub param: u64, pub value: u64, pub index: u32 }

impl RtcParam {
    /// # C: O(1)
    pub fn from_bytes(b: &[u8; RTC_PARAM_SIZE]) -> Self {
        let u = |o: usize| u64::from_ne_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]]);
        Self { param: u(0), value: u(8), index: u32::from_ne_bytes([b[16], b[17], b[18], b[19]]) }
    }
    /// # C: O(1)
    pub fn to_bytes(&self) -> [u8; RTC_PARAM_SIZE] {
        let mut b = [0u8; RTC_PARAM_SIZE];
        b[..8].copy_from_slice(&self.param.to_ne_bytes());
        b[8..16].copy_from_slice(&self.value.to_ne_bytes());
        b[16..20].copy_from_slice(&self.index.to_ne_bytes());
        b
    }
}
