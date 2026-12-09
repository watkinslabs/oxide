// Standard three-byte PS/2 relative packet assembly. This stays outside the
// kernel-target gate so byte framing has a fast hosted verification path.

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct Packet {
    pub(crate) dx: i16,
    pub(crate) dy: i16,
    pub(crate) left: bool,
    pub(crate) right: bool,
    pub(crate) middle: bool,
    pub(crate) wheel: i16,
    pub(crate) hwheel: i16,
    /// `None`: this packet carries no side/extra state; the last one stands.
    pub(crate) side: Option<bool>,
    pub(crate) extra: Option<bool>,
}

/// Negotiated PS/2 packet layout. The device-ID reply, not a controller or
/// platform identifier, selects this layout.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum PacketMode {
    Bare,
    Wheel,
    Explorer,
    /// 3-byte frames only announce queued backdoor packets (`vmmouse`).
    VmMouse,
}

/// evdev `id.vendor` of every generic-protocol PS/2 mouse.
pub(crate) const PSMOUSE_VENDOR: u16 = 0x0002;
/// evdev `phys` of the device on the i8042 auxiliary port.
pub(crate) const AUX_PHYS: &[u8] = b"isa0060/serio1/input0";

impl PacketMode {
    pub(crate) const fn packet_len(self) -> u8 {
        match self { Self::Bare | Self::VmMouse => 3, Self::Wheel | Self::Explorer => 4 }
    }

    /// evdev name: `<protocol> <vendor> <model>`. # C: O(1)
    pub(crate) const fn name(self) -> &'static [u8] {
        match self {
            Self::Bare => b"PS/2 Generic Mouse",
            Self::Wheel => b"ImPS/2 Generic Wheel Mouse",
            Self::Explorer => b"ImExPS/2 Generic Explorer Mouse",
            Self::VmMouse => crate::vmmouse::NAME,
        }
    }

    /// evdev `id.product`: the protocol's number in the PS/2 mouse protocol table. # C: O(1)
    pub(crate) const fn product(self) -> u16 {
        match self { Self::Bare => 1, Self::Wheel => 5, Self::Explorer => 6, Self::VmMouse => crate::vmmouse::PRODUCT }
    }
}

const FLAG_LEFT: u8 = 0x01;
const FLAG_RIGHT: u8 = 0x02;
const FLAG_MIDDLE: u8 = 0x04;
/// Always-one bit of the first packet byte; the assembler's framing anchor.
const FLAG_SYNC: u8 = 0x08;
const FLAG_X_SIGN: u8 = 0x10;
const FLAG_Y_SIGN: u8 = 0x20;
const AXIS_SIGN_BIAS: i16 = 256;
const EXPLORER_KIND_MASK: u8 = 0xc0;
const EXPLORER_VERTICAL: u8 = 0x80;
const EXPLORER_HORIZONTAL: u8 = 0x40;
const EXPLORER_SIDE: u8 = 0x10;
const EXPLORER_EXTRA: u8 = 0x20;

const fn sign_extend_4(value: u8) -> i16 {
    let value = value & 0x0f;
    if value & 0x08 != 0 { value as i16 - 0x10 } else { value as i16 }
}

const fn sign_extend_6(value: u8) -> i16 {
    let value = value & 0x3f;
    if value & 0x20 != 0 { value as i16 - 0x40 } else { value as i16 }
}

/// Nine-bit two's-complement axis; a zero magnitude byte is zero motion
/// whatever its sign bit. Overflow bits are not consulted.
const fn axis(byte: u8, negative: bool) -> i16 {
    if byte == 0 { 0 } else if negative { byte as i16 - AXIS_SIGN_BIAS } else { byte as i16 }
}

/// Decode one standard, IntelliMouse, or Explorer PS/2 packet. # C: O(1)
pub(crate) fn decode(bytes: [u8; 4], mode: PacketMode) -> Packet {
    let flags = bytes[0];
    let mut packet = Packet {
        dx: axis(bytes[1], flags & FLAG_X_SIGN != 0),
        dy: -axis(bytes[2], flags & FLAG_Y_SIGN != 0),
        left: flags & FLAG_LEFT != 0,
        right: flags & FLAG_RIGHT != 0,
        middle: flags & FLAG_MIDDLE != 0,
        wheel: 0,
        hwheel: 0,
        side: None,
        extra: None,
    };
    match mode {
        PacketMode::Bare | PacketMode::VmMouse => {}
        PacketMode::Wheel => packet.wheel = -i16::from(bytes[3] as i8),
        PacketMode::Explorer => match bytes[3] & EXPLORER_KIND_MASK {
            EXPLORER_VERTICAL => packet.wheel = -sign_extend_6(bytes[3]),
            EXPLORER_HORIZONTAL => packet.hwheel = -sign_extend_6(bytes[3]),
            _ => {
                packet.wheel = -sign_extend_4(bytes[3]);
                packet.side = Some(bytes[3] & EXPLORER_SIDE != 0);
                packet.extra = Some(bytes[3] & EXPLORER_EXTRA != 0);
            }
        },
    }
    packet
}

#[derive(Copy, Clone)]
pub(crate) struct Assembler {
    bytes: [u8; 4],
    len: u8,
    mode: PacketMode,
}

impl Assembler {
    pub(crate) const fn new(mode: PacketMode) -> Self { Self { bytes: [0; 4], len: 0, mode } }

    /// Consume one auxiliary byte and return a packet only at packet boundary.
    /// # C: O(1)
    pub(crate) fn push(&mut self, byte: u8) -> Option<Packet> {
        if self.len == 0 && byte & FLAG_SYNC == 0 { return None; }
        self.bytes[self.len as usize] = byte;
        self.len += 1;
        if self.len != self.mode.packet_len() { return None; }
        self.len = 0;
        Some(decode(self.bytes, self.mode))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_packet_converts_nine_bit_axes_and_buttons() {
        let packet = decode([0x39, 0xfe, 0x02, 0], PacketMode::Bare);
        assert_eq!((packet.dx, packet.dy), (-2, 254));
        assert!(packet.left && !packet.right && !packet.middle);
        assert_eq!((packet.side, packet.extra), (None, None));
    }

    #[test]
    fn zero_magnitude_is_zero_motion_whatever_the_sign_bit() {
        let packet = decode([0x38, 0, 0, 0], PacketMode::Bare);
        assert_eq!((packet.dx, packet.dy), (0, 0));
    }

    #[test]
    fn overflow_bits_do_not_suppress_the_packet() {
        let packet = decode([0xc9, 1, 2, 0], PacketMode::Bare);
        assert_eq!((packet.dx, packet.dy, packet.left), (1, -2, true));
    }

    #[test]
    fn assembler_discards_desynchronized_prefix() {
        let mut assembler = Assembler::new(PacketMode::Bare);
        assert_eq!(assembler.push(0x01), None);
        assert_eq!(assembler.push(0x08), None);
        assert_eq!(assembler.push(3), None);
        assert_eq!(assembler.push(4).map(|packet| (packet.dx, packet.dy)), Some((3, -4)));
    }

    #[test]
    fn wheel_packets_consume_the_fourth_byte_and_invert_the_axis() {
        let mut assembler = Assembler::new(PacketMode::Wheel);
        assert_eq!(assembler.push(0x08), None);
        assert_eq!(assembler.push(0), None);
        assert_eq!(assembler.push(0), None);
        assert_eq!(assembler.push(2).map(|packet| packet.wheel), Some(-2));
        assert_eq!(decode([0x08, 0, 0, 0x80], PacketMode::Wheel).wheel, 128);
    }

    #[test]
    fn explorer_scroll_packets_leave_side_buttons_unreported() {
        let packet = decode([0x08, 0, 0, 0x41], PacketMode::Explorer);
        assert_eq!((packet.wheel, packet.hwheel), (0, -1));
        assert_eq!((packet.side, packet.extra), (None, None));
        let packet = decode([0x08, 0, 0, 0xa0], PacketMode::Explorer);
        assert_eq!((packet.wheel, packet.hwheel, packet.side), (32, 0, None));
    }

    #[test]
    fn explorer_nibble_wheel_carries_both_side_buttons() {
        let packet = decode([0x08, 0, 0, 0x3f], PacketMode::Explorer);
        assert_eq!(packet.wheel, 1);
        assert_eq!((packet.side, packet.extra), (Some(true), Some(true)));
        let packet = decode([0x08, 0, 0, 0xc1], PacketMode::Explorer);
        assert_eq!((packet.wheel, packet.side, packet.extra), (-1, Some(false), Some(false)));
    }

    #[test]
    fn identity_follows_negotiated_protocol() {
        assert_eq!(PacketMode::Bare.name(), b"PS/2 Generic Mouse");
        assert_eq!(PacketMode::Wheel.name(), b"ImPS/2 Generic Wheel Mouse");
        assert_eq!(PacketMode::Explorer.name(), b"ImExPS/2 Generic Explorer Mouse");
        assert_eq!([PacketMode::Bare.product(), PacketMode::Wheel.product(), PacketMode::Explorer.product()], [1, 5, 6]);
        assert_eq!(PacketMode::VmMouse.name(), b"VirtualPS/2 VMware VMMouse");
        assert_eq!((PacketMode::VmMouse.product(), PacketMode::VmMouse.packet_len()), (19, 3));
    }
}
