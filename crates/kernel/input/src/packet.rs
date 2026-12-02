use alloc::vec::Vec;

use crate::registry::VirtioInputDev;
use crate::state::AcceptedEvent;
use crate::uapi::{
    ABS_CNT, ABS_MT_FIRST, ABS_MT_LAST, ABS_MT_POSITION_X, ABS_MT_SLOT, ABS_MT_TRACKING_ID,
    EV_ABS, EV_KEY, EV_REL, EV_SYN, REL_CNT, SYN_REPORT, SYNTHETIC_SYNC_VALUE,
};

/// Room beyond the hint for one staged value and its synthetic report.
const PACKET_TAIL_VALUES: usize = 2;
/// Packet allowance for key and miscellaneous values on every device.
const KEY_MSC_PACKET_VALUES: usize = 7;
/// Tracking-ID-derived slot count bounds for a device without slot axis.
const MT_TRACKING_SLOTS_MIN: usize = 2;
const MT_TRACKING_SLOTS_MAX: usize = 32;
/// Slot count assumed for a device advertising positions without tracking.
const MT_POSITION_SLOTS: usize = 2;

fn bit_is_set(bits: &[u8], bit: usize) -> bool {
    bits.get(bit / 8).is_some_and(|byte| byte & (1u8 << (bit % 8)) != 0)
}

const fn is_mt_axis(code: usize) -> bool {
    code == ABS_MT_SLOT as usize || (code >= ABS_MT_FIRST as usize && code <= ABS_MT_LAST as usize)
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct InputValue {
    pub ev_type: u16,
    pub code: u16,
    pub value: i32,
}

impl InputValue {
    pub(crate) const fn new(ev_type: u16, code: u16, value: i32) -> Self {
        Self { ev_type, code, value }
    }
}

impl VirtioInputDev {
    /// Allocate event-path buffers before publication.
    /// # C: O(packet capacity)
    pub(crate) fn reserve_packets(&mut self) {
        self.pending_values.reserve(self.hint_events_per_packet + PACKET_TAIL_VALUES);
        self.raw_events.reserve(crate::raw::RAW_INPUT_QUEUE_LIMIT);
    }

    /// # C: O(1)
    pub(crate) fn recycle_report(&mut self, mut values: Vec<InputValue>) {
        values.clear();
        self.pending_values = values;
    }

    fn stage_value(&mut self, ev_type: u16, code: u16, value: i32) {
        self.pending_values.push(InputValue::new(ev_type, code, value));
    }

    fn take_report(&mut self) -> Option<Vec<InputValue>> {
        (!self.pending_values.is_empty())
            .then(|| core::mem::take(&mut self.pending_values))
    }

    /// # C: O(1) amortized
    pub(crate) fn stage_accepted(
        &mut self,
        ev_type: u16,
        code: u16,
        accepted: AcceptedEvent,
    ) -> Option<Vec<InputValue>> {
        if let Some(slot) = accepted.slot {
            self.stage_value(EV_ABS, ABS_MT_SLOT, slot);
        }
        self.stage_value(ev_type, code, accepted.value);
        if ev_type == EV_SYN && code == SYN_REPORT {
            return self.take_report();
        }
        // The staged-value array holds hint + 2 entries; at the hint a
        // synthetic report closes the frame (Linux input core max_vals).
        if self.pending_values.len() >= self.hint_events_per_packet {
            self.stage_value(EV_SYN, SYN_REPORT, SYNTHETIC_SYNC_VALUE);
            return self.take_report();
        }
        None
    }

    /// Registration-time values-per-frame estimate: one report plus one
    /// per MT slot, each absolute axis (MT axes once per slot), each relative
    /// axis, and a fixed key/misc allowance.
    /// # C: O(ABS_CNT + REL_CNT)
    pub(crate) fn estimate_events_per_packet(&self) -> usize {
        let abs = &self.abs_bits.bits;
        let mt_slots = if let Some(mt) = self.mt_state.as_ref() {
            mt.slot_count()
        } else if bit_is_set(abs, ABS_MT_TRACKING_ID as usize) {
            self.abs_info[ABS_MT_TRACKING_ID as usize].map_or(MT_TRACKING_SLOTS_MIN, |info| {
                let span = i64::from(info.max as i32) - i64::from(info.min as i32) + 1;
                span.clamp(MT_TRACKING_SLOTS_MIN as i64, MT_TRACKING_SLOTS_MAX as i64) as usize
            })
        } else if bit_is_set(abs, ABS_MT_POSITION_X as usize) {
            MT_POSITION_SLOTS
        } else {
            0
        };
        let mut events = mt_slots + 1;
        if bit_is_set(&self.ev_bits, EV_ABS as usize) {
            events += (0..ABS_CNT).filter(|code| bit_is_set(abs, *code))
                .map(|code| if is_mt_axis(code) { mt_slots } else { 1 })
                .sum::<usize>();
        }
        if bit_is_set(&self.ev_bits, EV_REL as usize) {
            events += (0..REL_CNT).filter(|code| bit_is_set(&self.rel_bits.bits, *code)).count();
        }
        events + KEY_MSC_PACKET_VALUES
    }

    /// # C: O(KEY_CNT)
    pub(crate) fn release_keys_to_pending(&mut self) -> Vec<u16> {
        let keys = self.take_pressed_keys();
        for code in keys.iter().copied() {
            self.stage_value(EV_KEY, code, 0);
        }
        keys
    }

    /// # C: O(MT slots)
    pub(crate) fn release_mt_to_pending(&mut self) -> bool {
        let values = self.release_mt_values();
        let released = !values.is_empty();
        self.pending_values.extend(values);
        released
    }

    /// # C: O(1) amortized
    pub(crate) fn flush_synthetic_report(&mut self) -> Option<Vec<InputValue>> {
        self.stage_value(EV_SYN, SYN_REPORT, SYNTHETIC_SYNC_VALUE);
        self.take_report()
    }
}
