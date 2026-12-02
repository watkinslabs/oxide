use super::*;
use crate::nt_compositor::{Header, Opcode, Record, HEADER_LEN};
use alloc::vec;

fn image(width: u32, height: u32) -> Image { Image { width, height, argb: (0..width * height).map(|i| 0xff00_0000 | i).collect() } }

#[test]
fn icon_is_a_kernel_record_whose_images_round_trip() {
    assert_eq!(Opcode::decode(11), Ok(Opcode::Icon));
    assert!(!Opcode::Icon.from_backend());
    let images = vec![image(32, 32), image(16, 16)];
    let payload = encode(&images).unwrap();
    assert_eq!(payload.len(), 2 * IMAGE_HEADER_BYTES + (32 * 32 + 16 * 16) * 4);
    assert_eq!(&payload[..8], &[32, 0, 0, 0, 32, 0, 0, 0]);
    let record = Record::new(Opcode::Icon, 1, 7, payload).unwrap();
    assert_eq!(Header::decode(&record.encode().unwrap()[..HEADER_LEN]), Ok(record.header));
    assert_eq!(decode(&record.payload).unwrap(), images);
}

#[test]
fn an_empty_icon_record_removes_the_icon() {
    let record = Record::new(Opcode::Icon, 1, 7, Vec::new()).unwrap();
    assert_eq!(decode(&record.payload).unwrap(), Vec::new());
}

#[test]
fn malformed_images_are_refused() {
    let good = encode(&[image(2, 2)]).unwrap();
    assert_eq!(Record::new(Opcode::Icon, 1, 7, good[..good.len() - 1].to_vec()), Err(crate::nt_compositor::Error::Length));
    let mut zero = good.clone(); zero[0] = 0;
    assert_eq!(validate_payload(&zero), Err(crate::nt_compositor::Error::Payload));
    let mut huge = good.clone(); huge[0..4].copy_from_slice(&(MAX_DIMENSION + 1).to_le_bytes());
    assert_eq!(validate_payload(&huge), Err(crate::nt_compositor::Error::Payload));
    let five: Vec<u8> = (0..MAX_IMAGES + 1).flat_map(|_| good.clone()).collect();
    assert_eq!(validate_payload(&five), Err(crate::nt_compositor::Error::Payload));
    assert_eq!(encode(&[Image { width: 2, height: 2, argb: vec![0; 3] }]), Err(crate::nt_compositor::Error::Length));
}

#[test]
fn a_small_icon_of_the_large_icons_size_is_not_a_second_image() {
    assert_eq!(window_images(image(32, 32), Some(image(16, 16))), vec![image(32, 32), image(16, 16)]);
    assert_eq!(window_images(image(32, 32), Some(image(32, 32))), vec![image(32, 32)]);
    assert_eq!(window_images(image(32, 32), None), vec![image(32, 32)]);
}
