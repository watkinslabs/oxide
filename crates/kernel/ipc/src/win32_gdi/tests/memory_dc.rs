use super::*;

#[test]
fn validate_row_alignment_pitch_and_size_before_pinning() {
    for (format,depth) in [(R8G8B8,24),(A8R8G8B8,32),(X8R8G8B8,32),(R5G6B5,16),
        (X1R5G5B5,16),(A1R5G5B5,16),(A4R4G4B4,16),(X4R4G4B4,16),(P8,8)] {
        let row = dib_stride(9,depth).unwrap() as u32;
        assert!(MemoryDcLayout::new(format,9,7,row-1).is_none());
        assert_eq!(MemoryDcLayout::new(format,9,7,row).unwrap().byte_len(),row as usize*7);
        assert!(MemoryDcLayout::new(format,9,7,48).is_some());
    }
    for (w,h,pitch) in [(0,4,16),(4,0,16),(1,4,0),(1,u32::MAX,16),(u32::MAX,1,16)] {
        assert!(MemoryDcLayout::new(A8R8G8B8,w,h,pitch).is_none());
    }
    assert!(MemoryDcLayout::new(0,1,1,4).is_none());
}

#[test]
fn pitched_memory_dc_has_fixed_selection_and_a_single_lifetime() {
    let mut g = GdiManager::new();
    let parent = g.create_dc(1,1).unwrap();
    let layout = MemoryDcLayout::new(A8R8G8B8,2,2,20).unwrap();
    let mut bits = CallerPixels(alloc::vec![0xaa;40]);
    bits[20..24].copy_from_slice(&0x112233u32.to_le_bytes());
    let address = bits.address();
    let (dc,bmp) = g.create_memory_dc(parent,layout,bits,Vec::new()).unwrap();
    assert_eq!(g.get_pixel(dc,0,1).unwrap(),0x112233);
    assert_eq!(g.bitmap(bmp).unwrap().user_bits(),address);
    assert_eq!(g.bitmap(bmp).unwrap().stride(),20);
    let bytes = g.bitmap(bmp).unwrap().object_record(104,true).bytes;
    assert_eq!(&bytes[12..16],&8i32.to_le_bytes());
    // COLORREF 0x00bbggrr is stored in B,G,R order.
    g.set_pixel(dc,1,1,0x563412).unwrap();
    assert_eq!(&g.bitmap(bmp).unwrap().bits()[24..27],&[0x56,0x34,0x12]);
    assert_eq!(&g.bitmap(bmp).unwrap().bits()[8..20],&[0xaa;12]);
    let other = g.create_bitmap(2,2,1,32,None).unwrap();
    assert!(g.select_bitmap(dc,other).is_err());
    assert!(g.destroy_memory_dc(dc,other).is_err());
    assert!(g.destroy_memory_dc(parent,bmp).is_err());
    assert_eq!(g.dc_bitmap(dc),Some(bmp));
    g.destroy_memory_dc(dc,bmp).unwrap();
    assert!(g.destroy_memory_dc(dc,bmp).is_err());
    assert!(!g.contains_object(bmp) && !g.contains_object(dc));
    assert!(g.contains_object(parent) && g.contains_object(other));
}

#[test]
fn indexed_memory_uses_caller_palette() {
    let mut g = GdiManager::new();
    let parent = g.create_dc(1,1).unwrap();
    let layout = MemoryDcLayout::new(P8,1,1,4).unwrap();
    let mut table = alloc::vec![Rgb::default();256];
    table[5] = Rgb { red:1,green:2,blue:3 };
    let (dc,_) = g.create_memory_dc(parent,layout,CallerPixels(alloc::vec![5;4]),table).unwrap();
    assert_eq!(g.get_pixel(dc,0,0).unwrap(),0x010203);
}
