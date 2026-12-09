//! XWayland backend for native Windows HWND presentation.
//!
//! The transport adapter is intentionally supplied by the shared syscall
//! protocol owner. This crate owns X11 objects and translation only.

mod bridge;
mod eventloop;
mod ffi;
mod geometry;
mod keyboard;
mod keymap;
mod managed;
mod styles;
mod pointer;
mod protocol;
mod readiness;
mod x11;
mod caret;
mod coverage;
mod retained;
mod extent;
mod first_frame;
mod frame_material;
mod raw_motion;

pub use geometry::{decode_cardinals, decode_work_area, MonitorSnapshot, Rect};
pub use pointer::{buttons_from_state, button_mask, wheel_for, MK_ALL, MK_LBUTTON, WHEEL_DELTA};
pub use keyboard::{evdev_x11_scan, key_flags, lock_bits};
pub use keymap::{describe as describe_keymap, rules_layout_names};
pub use readiness::{parse_args, publish_then_notify, Options, UsageError, READY_TOKEN};
pub use protocol::{BridgeCommand, BridgeEvent, Frame, Inbound, InputEvent, NativeTransport, StreamTransport, TransportError};
pub use managed::{at_creation, Managed};
pub use extent::notified as notified_extent;
pub use x11::{Backend, BackendError, Xid};
pub use bridge::{describe, run, Bridge};
pub use eventloop::{wait_readable, EventSource, WAIT_FOREVER};

/// Environment switch that turns the per-record bridge trace on.
pub const TRACE_ENV: &str = "OXIDE_COMPOSITOR_TRACE";

/// Whether every outbound bridge record is written to stderr.
///
/// The launcher streams this process's stderr to the serial console, and one
/// line of it is about a hundred bytes: an input record per keystroke and a
/// pointer record per motion event turn every burst of input into serial
/// writes, inside the same loop that delivers that input. An instrument that
/// stalls what it measures answers nothing, so it is off unless asked for.
/// Read once; the value cannot change under a running compositor.
pub fn trace_events() -> bool {
    use std::sync::OnceLock;
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os(TRACE_ENV).is_some_and(|value| value != "0"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workarea_uses_current_desktop_and_rejects_short_data() {
        let values = [0u32, 0, 1920, 1040, 1920, 0, 1920, 1040];
        assert_eq!(decode_work_area(&values, 1), Some(Rect { left: 1920, top: 0, right: 3840, bottom: 1040 }));
        assert_eq!(decode_work_area(&values[..7], 1), None);
    }

    #[test]
    fn cardinal_properties_require_exactly_one_value() {
        assert_eq!(decode_cardinals(&[3]), Some(3));
        assert_eq!(decode_cardinals(&[]), None);
        assert_eq!(decode_cardinals(&[3, 4]), None);
    }

    #[test]
    fn frame_validation_rejects_overflow_and_bad_damage() {
        let pixels = vec![0u32; 16];
        assert!(Frame::new(4, 4, 4, pixels.clone(), Rect { left: 0, top: 0, right: 4, bottom: 4 }).is_ok());
        assert!(Frame::new(4, 4, 3, pixels.clone(), Rect { left: 0, top: 0, right: 4, bottom: 4 }).is_err());
        assert!(Frame::new(4, 4, 4, pixels, Rect { left: 3, top: 0, right: 5, bottom: 4 }).is_err());
    }

    #[test]
    fn event_decoder_rejects_unknown_and_decodes_close() {
        assert_eq!(x11::decode_event(&[255, 0, 0, 0]), None);
        let mut event = [0u8; 32];
        event[0] = ffi::CLIENT_MESSAGE;
        event[1] = 32;
        event[4..8].copy_from_slice(&9u32.to_ne_bytes());
        event[8..12].copy_from_slice(&7u32.to_ne_bytes());
        event[12..16].copy_from_slice(&11u32.to_ne_bytes());
        assert_eq!(x11::decode_event(&event), Some(BridgeEvent::Close { hwnd: 9 }));
    }

    #[test]
    fn key_event_wire_contains_the_scan_code_previous_state_and_locks() {
        use syscall::nt_compositor::keymap::LOCK_NUM;
        let event = BridgeEvent::Input(InputEvent::Scan { hwnd: 9, press: true, scan: 0x148, modifiers: keyboard::KEY_PREVIOUS, locks: LOCK_NUM });
        let (opcode, hwnd, payload, _) = protocol::encode_event(&event, 1).unwrap();
        assert_eq!(opcode, syscall::nt_compositor::Opcode::Key);
        assert_eq!(hwnd, 9);
        assert_eq!(syscall::nt_compositor::u32_at(&payload, 0), Ok(0x148));
        assert_eq!(syscall::nt_compositor::u32_at(&payload, 4), Ok(1));
        assert_eq!(syscall::nt_compositor::u32_at(&payload, 8), Ok(keyboard::KEY_PREVIOUS));
        assert_eq!(syscall::nt_compositor::u32_at(&payload, 12), Ok(LOCK_NUM));
        // The X form never reaches the wire, nor a scan code naming no key.
        let raw = BridgeEvent::Input(InputEvent::Key { hwnd: 9, press: true, keycode: 38, state: 0 });
        assert!(protocol::encode_event(&raw, 1).is_err());
        let invalid = BridgeEvent::Input(InputEvent::Scan { hwnd: 9, press: true, scan: 0x100, modifiers: 0, locks: 0 });
        assert!(protocol::encode_event(&invalid, 1).is_err());
    }

    #[test]
    fn pointer_boundary_and_grab_focus_events_are_not_activation_changes() {
        let focus = |detail: u8, mode: u8| { let mut event = [0u8; 32]; event[0] = ffi::FOCUS_IN; event[1] = detail; event[4..8].copy_from_slice(&9u32.to_ne_bytes()); event[8] = mode; x11::decode_event(&event) };
        assert_eq!(focus(0, 0), Some(BridgeEvent::Input(InputEvent::Focus { hwnd: 9, focused: true })));
        assert_eq!(focus(ffi::NOTIFY_POINTER, 0), None);
        assert_eq!(focus(0, ffi::NOTIFY_GRAB), None);
        assert_eq!(focus(0, ffi::NOTIFY_UNGRAB), None);
        // A focus event delivered while a grab is held still names the real
        // keyboard owner and is not dropped.
        assert_eq!(focus(0, 3), Some(BridgeEvent::Input(InputEvent::Focus { hwnd: 9, focused: true })));
    }

    #[test]
    fn focus_event_wire_uses_shared_bool_opcode() {
        let event = BridgeEvent::Input(InputEvent::Focus { hwnd: 9, focused: true });
        let (opcode, hwnd, payload, _) = protocol::encode_event(&event, 1).unwrap();
        assert_eq!(opcode, syscall::nt_compositor::Opcode::Focus);
        assert_eq!(hwnd, 9);
        assert_eq!(payload, 1u32.to_le_bytes());
        assert!(protocol::encode_event(&BridgeEvent::Input(InputEvent::Focus { hwnd: 0, focused: true }), 1).is_err());
    }
}

#[cfg(test)]
#[path = "tests/xvfb_harness.rs"]
mod xvfb_harness;
#[cfg(test)]
#[path = "tests/xvfb_integration.rs"]
mod xvfb_integration;
#[cfg(test)]
#[path = "tests/xvfb_windows.rs"]
mod xvfb_windows;
#[cfg(test)]
#[path = "tests/xvfb_icon.rs"]
mod xvfb_icon;
#[cfg(test)]
#[path = "tests/xvfb_title.rs"]
mod xvfb_title;
#[cfg(test)]
#[path = "tests/xvfb_size_hints.rs"]
mod xvfb_size_hints;
#[cfg(test)]
#[path = "tests/xvfb_partial.rs"]
mod xvfb_partial;

#[cfg(test)]
#[path = "tests/xvfb_empty.rs"]
mod xvfb_empty;

#[cfg(test)]
#[path = "tests/xvfb_stacking.rs"]
mod xvfb_stacking;

#[cfg(test)]
#[path = "tests/xvfb_reparent.rs"]
mod xvfb_reparent;

#[cfg(test)]
#[path = "tests/xvfb_first_frame.rs"]
mod xvfb_first_frame;

#[cfg(test)]
#[path = "tests/xvfb_managed_children.rs"]
mod xvfb_managed_children;

#[cfg(test)]
#[path = "tests/xvfb_drain.rs"]
mod xvfb_drain;

#[cfg(test)]
#[path = "tests/xvfb_puzzles.rs"]
mod xvfb_puzzles;
#[cfg(test)]
#[path = "tests/xvfb_extended_frame.rs"]
mod xvfb_extended_frame;
#[cfg(test)]
#[path = "tests/xvfb_client_surface.rs"]
mod xvfb_client_surface;

#[cfg(test)]
#[path = "tests/xvfb_clip.rs"]
mod xvfb_clip;

#[cfg(test)]
#[path = "tests/xvfb_key_repeat.rs"]
mod xvfb_key_repeat;

#[cfg(test)]
#[path = "tests/xvfb_managed_switch.rs"]
mod xvfb_managed_switch;
