use super::*;
use crate::win32_gdi::GdiManager;

fn header(height: i32) -> DibHeader {
    DibHeader { width: 1, height, planes: 1, bit_count: 32, compression: 0, size_image: height.unsigned_abs()*4,
        x_ppm: 0, y_ppm: 0, clr_used: 0, clr_important: 0, masks: [0;3] }
}

#[test]
fn device_bands_have_their_own_row_origin_and_size() {
    let src = BltCoords { x: 0, y: 0, width: 1, height: 8 };
    for (height,start,lines,actual,y,answer) in [(16,1,12,7,0,7), (8,1,5,5,-2,5),
        (-16,1,12,-12,5,12), (-5,1,12,-5,5,12)] {
        let band = header(height).device_band(src,start,lines);
        if height == -5 { assert_eq!(band, DeviceBand::Empty(0)); continue; }
        assert_eq!(band, DeviceBand::Copy { header: header(actual), source: BltCoords { y, ..src }, reported: answer });
    }
    assert_eq!(header(8).device_band(src,8,1), DeviceBand::Empty(0));
    let above = BltCoords { y: -8, ..src };
    assert_eq!(header(-8).device_band(above,1,3), DeviceBand::Empty(3));
    assert_eq!(header(8).device_band(above,1,3), DeviceBand::Empty(0));
}

#[test]
fn readback_pads_the_band_only_and_counts_rows_from_the_bitmap() {
    let mut gdi = GdiManager::new();
    let bmp = gdi.create_bitmap(1,2,1,32,None).unwrap();
    gdi.bitmap_mut(bmp).unwrap().put_pixel(0,0,1).unwrap();
    gdi.bitmap_mut(bmp).unwrap().put_pixel(0,1,2).unwrap();
    for (height,start,lines,count,expected) in [(4,0,4,2,[0,0,2,1]), (-4,0,4,2,[1,2,0,0]),
        (-2,1,8,1,[1,99,99,99]), (4,0,2,0,[0,0,99,99])] {
        let mut data = [99;20];
        assert_eq!(gdi.take_dib_rows(bmp,&header(height),&[],[0;3],&mut data,start,lines),Ok(count));
        assert_eq!([data[0],data[4],data[8],data[12]],expected);
        assert_eq!(&data[16..], &[99;4]);
    }
}
