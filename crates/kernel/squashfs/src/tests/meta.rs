//! The metadata stream's block cache: a structure read takes the bytes it
//! asked for out of a block the cache shares, and readers on several threads
//! resolve names with no filesystem-wide lock between them.

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::opts::Options;
use crate::test_image::Builder;
use crate::volume::Volume;

fn mounted() -> Volume<sectors::MemImage> {
    let mut b = Builder::new();
    for i in 0..64 { b = b.file(&alloc::format!("f{i:03}"), b"x"); }
    Volume::mount_with(b.build(), Options::defaults()).unwrap()
}

/// A directory walk re-reads one block per entry; a copy per read made a
/// lookup in a large directory copy the whole block hundreds of times.
#[test]
fn a_cached_metadata_block_is_shared_not_copied() {
    let vol = mounted();
    let at = vol.superblock().inode_table_start + (vol.root_reference() >> 16);
    let first = vol.read_meta_block(at).unwrap();
    let again = vol.read_meta_block(at).unwrap();
    assert!(Arc::ptr_eq(&first.data, &again.data), "a cache hit copied the block");
}

#[test]
fn lookups_on_several_threads_resolve_every_name() {
    let vol = Arc::new(mounted());
    let root = vol.read_inode(vol.root_reference()).unwrap();
    let workers: Vec<_> = (0..4).map(|t| {
        let (vol, root) = (vol.clone(), root.clone());
        std::thread::spawn(move || {
            for round in 0..50 {
                let name = alloc::format!("f{:03}", (t * 17 + round) % 64);
                let hit = vol.lookup(&root, &name).unwrap();
                assert_eq!(hit.name, name);
                assert_eq!(vol.read_whole(&vol.read_inode(hit.reference).unwrap()).unwrap(), b"x");
            }
        })
    }).collect();
    for w in workers { w.join().unwrap(); }
}
