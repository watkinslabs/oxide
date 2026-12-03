use super::*;
use crate::nt_compositor::{Opcode, Record};

fn layout() -> Layout {
    Layout { name: b"de".to_vec(),
        keys: alloc::vec![Key { scan: 0x10, plain: [b'q' as u32, b'Q' as u32, b'@' as u32, 0], caps: [b'Q' as u32, b'q' as u32, b'@' as u32, 0] },
            Key { scan: 0x0d, plain: [DEAD | 0xb4, DEAD | b'`' as u32, 0, 0], caps: [DEAD | 0xb4, DEAD | b'`' as u32, 0, 0] }],
        dead: alloc::vec![DeadTrans { accent: 0xb4, base: b'e' as u32, composed: 0xe9 }] }
}

#[test]
fn a_keymap_round_trips_through_its_record() {
    let map = Keymap { active: 1, layouts: alloc::vec![layout(), Layout { name: b"us".to_vec(), keys: Vec::new(), dead: Vec::new() }] };
    let bytes = map.encode().unwrap();
    assert_eq!(Keymap::decode(&bytes), Ok(map));
    let record = Record::new(Opcode::Keymap, 1, 0, bytes.clone()).unwrap();
    assert_eq!(record.encode().unwrap().len(), crate::nt_compositor::HEADER_LEN + bytes.len());
    assert_eq!(Record::new(Opcode::Keymap, 1, 4, bytes).err(), Some(Error::Payload));
}

#[test]
fn a_malformed_keymap_is_refused() {
    let base = Keymap { active: 0, layouts: alloc::vec![layout()] };
    let mut bad = base.clone(); bad.active = 1; assert_eq!(bad.encode(), Err(Error::Payload));
    let mut bad = base.clone(); bad.layouts.clear(); assert_eq!(bad.encode(), Err(Error::Payload));
    let mut bad = base.clone(); bad.layouts[0].name = b"d e".to_vec(); assert_eq!(bad.encode(), Err(Error::Payload));
    let mut bad = base.clone(); bad.layouts[0].keys[1].scan = 0x10; assert_eq!(bad.encode(), Err(Error::Payload));
    let mut bad = base.clone(); bad.layouts[0].keys[0].scan = 0x300; assert_eq!(bad.encode(), Err(Error::Payload));
    let mut bad = base.clone(); bad.layouts[0].keys[0].plain[0] = 0x11_0000; assert_eq!(bad.encode(), Err(Error::Payload));
    let mut bad = base.clone(); bad.layouts[0].dead[0].composed = 0; assert_eq!(bad.encode(), Err(Error::Payload));
    let mut bytes = base.encode().unwrap(); bytes.push(0);
    assert_eq!(Keymap::decode(&bytes), Err(Error::Length));
    let bytes = base.encode().unwrap();
    assert_eq!(Keymap::decode(&bytes[..bytes.len() - 1]), Err(Error::Length));
}
