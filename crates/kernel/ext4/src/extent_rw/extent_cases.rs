//! Native extent encoding, conversion and zeroout checks over a real in-memory filesystem.
use super::records::extent_run;
use crate::{inode, Mount};
use alloc::{vec, vec::Vec};
use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;

#[test]
fn test_ext_pblock_48bit() {
    for (phys, hi, lo) in [
        (0, 0, 0), (0xffffffff, 0, 0xffffffff), (0x123456789abc, 0x1234, 0x56789abc),
        (0xffffffffffff, 0xffff, 0xffffffff),
    ] {
        let extent = Mount::extent_for(0, phys);
        assert_eq!((extent.start_lba(), extent.start_hi, extent.start_lo), (phys, hi, lo));
        let index = Mount::idx_for_lba(0, phys);
        assert_eq!((index.leaf_lba(), index.leaf_hi, index.leaf_lo), (phys, hi, lo));
    }
}

#[test]
fn test_ext_unwritten_len_encoding() {
    for (length, unwritten, encoding) in [
        (1, false, 1), (1, true, 0x8001), (32767, true, 0xffff),
        (32767, false, 0x7fff), (32768, false, 0x8000),
    ] {
        let extent = extent_run(0, 100, length, unwritten);
        assert_eq!((extent.real_len(), extent.is_unwritten(), extent.len), (length, unwritten, encoding));
    }
}

#[test]
fn test_can_extents_be_merged() {
    let left = extent_run(10, 100, 5, false);
    let unwritten_left = extent_run(10, 100, 5, true);
    assert!(Mount::can_merge(&left, &extent_run(15, 105, 5, false)));
    assert!(!Mount::can_merge(&left, &extent_run(15, 105, 5, true)));
    assert!(Mount::can_merge(&unwritten_left, &extent_run(15, 105, 5, true)));
    assert!(!Mount::can_merge(&left, &extent_run(15, 200, 5, false)));
    assert!(!Mount::can_merge(&left, &extent_run(16, 105, 5, false)));
    for (unwritten, len, expected) in [(false, 8, true), (false, 9, false), (true, 7, true), (true, 8, false)] {
        assert_eq!(Mount::can_merge(&extent_run(0, 100, 32760, unwritten),
            &extent_run(32760, 32860, len, unwritten)), expected);
    }
}

type Run = (u32, u64, u32, bool);

struct Image { mount: Mount, ino: u32 }

impl Image {
    fn new(runs: &[Run], size_blocks: u64) -> Self {
        let image = include_bytes!("../../tests/mini.img");
        let disk = MemDisk::<TaskList>::new(512, (image.len() / 512) as u64);
        disk.submit_sync(&mut BlockRequest { op: BlockOp::Write, start_block: 0,
            len_blocks: (image.len() / 512) as u32, buffer: image.to_vec(), ..Default::default() }).unwrap();
        let mount = Mount::open(disk).unwrap();
        let ino = mount.create_file(2, b"extents", 0o644, 0, 0).unwrap();
        let bs = u64::from(mount.sb.block_size);
        if size_blocks != 0 { mount.truncate_inode(ino, size_blocks * bs).unwrap(); }
        let extents: Vec<_> = runs.iter().map(|&(lblk, phys, len, unwritten)| {
            assert_eq!(mount.set_assigned_blocks(phys, len, true).unwrap(), len);
            mount.write_data_byte_range(crate::DataMode::Writeback, phys * bs,
                &vec![b'X'; (u64::from(len) * bs) as usize]).unwrap();
            extent_run(lblk, phys, len, unwritten)
        }).collect();
        if !extents.is_empty() {
            mount.run_journaled(crate::JournalCredits::ZERO, |m| {
                let mut raw = m.read_inode_bytes(ino)?.0;
                m.write_extent_tree(ino, &mut raw, &extents, None).map(|_| ())
            }).unwrap();
        }
        let instance = Self { mount, ino };
        instance.expect(runs);
        instance
    }

    fn expect(&self, expected: &[Run]) {
        assert_eq!(self.mount.extent_map(self.ino).unwrap(), expected);
    }
}

const POSITIONS: [(u32, u32); 3] = [(10, 1), (11, 2), (11, 1)];

fn expected_split(index: usize, initially_unwritten: bool) -> Vec<Run> {
    let old = initially_unwritten;
    match index {
        0 => vec![(10,100,1,!old), (11,101,2,old)],
        1 => vec![(10,100,1,old), (11,101,2,!old)],
        2 => vec![(10,100,1,old), (11,101,1,!old), (12,102,1,old)],
        _ => unreachable!(),
    }
}

#[test]
fn test_split_convert_param_init() {
    for unwritten in [false, true] {
        for (i, range) in POSITIONS.into_iter().enumerate() {
            let f = Image::new(&[(10,100,3,unwritten)], 23);
            f.mount.run_journaled(crate::JournalCredits::ZERO, |m| m.set_extent_state(f.ino, &[range], !unwritten, None)).unwrap();
            f.expect(&expected_split(i, unwritten));
        }
    }
}

#[test]
fn test_convert_initialized_param_init() {
    for (i, (start, len)) in POSITIONS.into_iter().enumerate() {
        let f = Image::new(&[(10,100,3,false)], 23);
        let bs = u64::from(f.mount.sb.block_size);
        f.mount.zero_range_inode(f.ino, u64::from(start) * bs, u64::from(len) * bs, true, false).unwrap();
        f.expect(&expected_split(i, false));
    }
}

#[test]
fn test_handle_unwritten_init() {
    for (i, range) in POSITIONS.into_iter().enumerate() {
        let f = Image::new(&[(10,100,3,true)], 23);
        f.mount.convert_unwritten_range(f.ino, &[range]).unwrap();
        f.expect(&expected_split(i, true));
    }
}

#[test]
fn dax_style_cached_conversion_opens_its_own_handle() {
    let f = Image::new(&[(10, 100, 3, true)], 23);
    let raw = f.mount.read_inode(f.ino).unwrap();

    assert!(!f.mount.current_handle());
    assert_eq!(f.mount.convert_unwritten_at_cached(f.ino, 11, &raw), Ok(true));
    assert!(!f.mount.current_handle());
    f.expect(&[(10, 100, 3, false)]);

    let bs = usize::try_from(f.mount.sb.block_size).unwrap();
    let disk = crate::mount::read_byte_range_pub(&*f.mount.dev, 100 * bs as u64, 3 * bs).unwrap();
    assert!(disk.iter().all(|&byte| byte == 0), "DAX conversion must initialize stale media before publication");
}

#[test]
fn test_convert_unwritten_extents_and_io_end() {
    let f = Image::new(&[(0,200,6,true)], 23);
    f.mount.convert_unwritten_range(f.ino, &[(2,2)]).unwrap();
    f.expect(&[(0,200,2,true), (2,202,2,false), (4,204,2,true)]);
    let f = Image::new(&[(0,200,2,true), (2,300,3,true)], 23);
    f.mount.convert_unwritten_range(f.ino, &[(0,5)]).unwrap();
    f.expect(&[(0,200,2,false), (2,300,3,false)]);
    let f = Image::new(&[(0,200,8,true)], 23);
    f.mount.convert_unwritten_range(f.ino, &[(1,2),(5,2)]).unwrap();
    f.expect(&[(0,200,1,true), (1,201,2,false), (3,203,2,true), (5,205,2,false), (7,207,1,true)]);
}

#[test]
fn test_ext_tree_init_and_check_inode() {
    let f = Image::new(&[], 0);
    let raw = f.mount.read_inode(f.ino).unwrap();
    let h = inode::parse_extent_header(&raw.i_block).unwrap();
    assert_eq!((h.magic, h.depth, h.entries, h.max, h.generation), (inode::EXT4_EXT_MAGIC, 0, 0, 4, 0));
    let f = Image::new(&[(10,100,5,false)], 23);
    assert_eq!(f.mount.resolve_pblock(&f.mount.read_inode(f.ino).unwrap(), 10).unwrap(), 100);
}

fn full_image(unwritten: bool, size_blocks: u64) -> Image {
    // Three disjoint neighbors fill the inline root. A partial conversion of
    // the fourth extent now needs an actual metadata block for the split.
    let f = Image::new(&[(0,80,1,false),(2,82,1,false),(4,84,1,false),(10,100,3,unwritten)], size_blocks);
    while f.mount.alloc_block_nofail(0).is_ok() {}
    assert_eq!(f.mount.alloc_block_nofail(0), Err(crate::MountError::NoSpace));
    f
}

#[test]
fn split_convert_zeroout_enospc_preserves_each_data_segment() {
    for unwritten in [false, true] {
        for (i, range) in POSITIONS.into_iter().enumerate() {
            let f = full_image(unwritten, 23);
            f.mount.run_journaled(crate::JournalCredits::ZERO, |m| m.set_extent_state(f.ino, &[range], !unwritten, None)).unwrap();
            expect_zeroout(&f, unwritten, i);
        }
    }
}

#[test]
fn split_convert_enospc_leaves_preallocation_crossing_eof_unwritten() {
    let f = full_image(true, 11);
    assert_eq!(f.mount.convert_unwritten_range(f.ino, &[(10, 1)]), Err(crate::MountError::NoSpace));
    f.expect(&[(0,80,1,false),(2,82,1,false),(4,84,1,false),(10,100,3,true)]);
}

#[test]
fn zeroout_limit_zero_splits_instead_of_initializing_the_whole_extent() {
    let f = Image::new(&[(10, 100, 3, true)], 23);
    let raw = f.mount.read_inode(f.ino).unwrap();
    f.mount.set_extent_max_zeroout_kb(0);
    assert_eq!(f.mount.convert_unwritten_at_cached(f.ino, 10, &raw), Ok(true));
    f.expect(&[(10, 100, 1, false), (11, 101, 2, true)]);
}

mod tree;

fn expect_zeroout(f: &Image, initially_unwritten: bool, i: usize) {
    f.expect(&[(0,80,1,false),(2,82,1,false),(4,84,1,false),(10,100,3,false)]);
    let bytes = if initially_unwritten { [[b'X',0,0],[0,b'X',b'X'],[0,b'X',0]] }
                else { [[0,b'X',b'X'],[b'X',0,0],[b'X',0,b'X']] };
    let bs = u64::from(f.mount.sb.block_size);
    let disk = crate::mount::read_byte_range_pub(&*f.mount.dev, 100 * bs, (3 * bs) as usize).unwrap();
    for (block, expected) in disk.chunks_exact(bs as usize).zip(bytes[i]) {
        assert!(block.iter().all(|&byte| byte == expected), "range {:?}, initially unwritten={initially_unwritten}", POSITIONS[i]);
    }
}

#[test]
fn create_blocks_zeroout_preserves_data_for_each_conversion_direction() {
    for (i, (start, len)) in POSITIONS.into_iter().enumerate() {
        let f = full_image(false, 23);
        let bs = u64::from(f.mount.sb.block_size);
        f.mount.zero_range_inode(f.ino, u64::from(start)*bs, u64::from(len)*bs, true, false).unwrap();
        expect_zeroout(&f, false, i);

        let f = full_image(true, 23);
        f.mount.convert_unwritten_range(f.ino, &[(start,len)]).unwrap();
        expect_zeroout(&f, true, i);

        let f = full_image(true, 23);
        f.mount.write_at(f.ino, u64::from(start)*bs, &vec![b'X'; (u64::from(len)*bs) as usize]).unwrap();
        expect_zeroout(&f, true, i);
    }
}
