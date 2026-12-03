use super::*;
use super::client_surface::{ClientSurface, PAYLOAD_BYTES, STATE_DETACH, STATE_PLACE};

const RECT: Rect = Rect { x: 8, y: 31, width: 640, height: 480 };

#[test]
fn client_surface_round_trips_place_and_detach_as_a_kernel_record() {
    assert_eq!(Opcode::decode(13), Ok(Opcode::ClientSurface));
    assert!(!Opcode::ClientSurface.from_backend());
    assert!(!Opcode::ClientSurface.desktop_scoped());
    for value in [ClientSurface::Place { xid: 0x0260_0002, rect: RECT },
                  ClientSurface::Place { xid: 7, rect: Rect { x: 0, y: 0, width: 0, height: 0 } },
                  ClientSurface::Detach { xid: 0x0260_0002 }] {
        let record = Record::new(Opcode::ClientSurface, 3, 0x20, value.encode().unwrap()).unwrap();
        assert_eq!(Header::decode(&record.encode().unwrap()[..HEADER_LEN]), Ok(record.header));
        assert_eq!(ClientSurface::decode(&record.payload), Ok(value));
        assert_eq!(record.payload.len(), PAYLOAD_BYTES);
    }
}

#[test]
fn client_surface_refuses_null_xid_unknown_state_stray_detach_rect_and_bad_lengths() {
    let place = ClientSurface::Place { xid: 9, rect: RECT }.encode().unwrap();
    let mut null = place.clone(); null[..4].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(Record::new(Opcode::ClientSurface, 1, 7, null), Err(Error::Payload));
    let mut state = place.clone(); state[4..8].copy_from_slice(&2u32.to_le_bytes());
    assert_eq!(Record::new(Opcode::ClientSurface, 1, 7, state), Err(Error::Payload));
    let mut stray = place.clone(); stray[4..8].copy_from_slice(&STATE_DETACH.to_le_bytes());
    assert_eq!(Record::new(Opcode::ClientSurface, 1, 7, stray), Err(Error::Payload));
    let mut huge = place.clone(); huge[16..20].copy_from_slice(&(MAX_DIMENSION + 1).to_le_bytes());
    assert_eq!(Record::new(Opcode::ClientSurface, 1, 7, huge), Err(Error::Payload));
    let mut wraps = place; wraps[8..12].copy_from_slice(&(i32::MAX as u32).to_le_bytes());
    wraps[4..8].copy_from_slice(&STATE_PLACE.to_le_bytes());
    assert_eq!(Record::new(Opcode::ClientSurface, 1, 7, wraps), Err(Error::Overflow));
    for len in [0, 8, 23, 25] { assert_eq!(Record::new(Opcode::ClientSurface, 1, 7, alloc::vec![1; len]), Err(Error::Length)); }
}
