//! A mapping of a merged file is made of the real object's pages: the
//! overlay names the open backing file a mapping maps, and copies the object
//! up first when the description may write it.

use super::*;
use vfs::{Dentry, File, FileRef, OpenFlags};

fn open(f: &InodeHold, flags: OpenFlags) -> FileRef {
    File::new(f.inode().clone(), Dentry::new(None, "f".to_string(), f.inode().clone()), flags)
}

fn backing(file: &FileRef) -> FileRef {
    file.f_op().mmap_backing_file(file).unwrap().expect("an overlay file maps through a backing file")
}

#[test]
fn a_read_only_mapping_maps_the_lower_file_and_copies_nothing() {
    let (l, up, lo) = image();
    mkfile(&lo, "f", b"image");
    let fs = OverlayFs::open(OPTS, &l.resolve(), true).unwrap();
    let f = fs.root_inode().lookup("f").unwrap();
    let real = backing(&open(&f, OpenFlags::O_RDONLY));
    assert!(Arc::ptr_eq(real.inode(), find_path(&lo, "f").unwrap().inode()), "not the lower object");
    assert!(real.inode().i_fop_ref().as_ptr() != f.inode().i_fop_ref().as_ptr(), "still the overlay's operations");
    assert!(find_path(&up, "f").is_none(), "a read-only mapping copied up");
}

#[test]
fn a_writable_description_maps_the_upper_copy() {
    let (l, up, lo) = image();
    mkfile(&lo, "f", b"image");
    let fs = OverlayFs::open(OPTS, &l.resolve(), true).unwrap();
    let f = fs.root_inode().lookup("f").unwrap();
    let real = backing(&open(&f, OpenFlags::O_RDWR));
    let upper = find_path(&up, "f").expect("copied up before mapping");
    assert!(Arc::ptr_eq(real.inode(), upper.inode()), "not the upper object");
    assert_eq!(slurp(&upper), b"image".to_vec());
    real.inode().write(0, b"local").unwrap();
    assert_eq!(slurp(&find_path(&lo, "f").unwrap()), b"image".to_vec(), "the image changed");
}

#[test]
fn a_metadata_only_object_maps_the_layer_holding_its_data() {
    let (l, up, lo) = image();
    mkfile(&lo, "f", b"image");
    let fs = OverlayFs::open("lowerdir=/lower,upperdir=/upper,workdir=/work,metacopy=on",
                             &l.resolve(), true).unwrap();
    let f = fs.root_inode().lookup("f").unwrap();
    f.setattr(&vfs::IDENTITY, &Iattr { valid: ATTR_MODE, mode: 0o600, ..Iattr::default() }).unwrap();
    assert!(find_path(&up, "f").is_some(), "the chmod made a metadata-only copy");
    let real = backing(&open(&f, OpenFlags::O_RDONLY));
    assert!(Arc::ptr_eq(real.inode(), find_path(&lo, "f").unwrap().inode()), "not the data owner");
}
