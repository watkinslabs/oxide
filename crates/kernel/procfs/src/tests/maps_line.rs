// Expected lines are the Linux rendering of the same mappings, captured from a
// running Linux `/proc/self/maps` (SysV segments created with keys 0 and 0x2a,
// a `MAP_SHARED|MAP_ANONYMOUS` page and an executable image), so column
// placement, zero padding and the pseudo-file names are checked byte for byte.

use super::*;
use alloc::sync::Arc;
use alloc::vec::Vec;
use vmm::{FileBacking, FileBackingError, Vma, VmaBacking, VmaFlags, VmaProt};

struct Obj { path: Option<&'static [u8]>, dev: u64, ino: u64 }

impl FileBacking for Obj {
    fn read_at(&self, _off: u64, _dst: &mut [u8]) -> Result<usize, FileBackingError> { Ok(0) }
    fn size_hint(&self) -> u64 { 0 }
    fn ino(&self) -> u64 { self.ino }
    fn dev(&self) -> u64 { self.dev }
    fn map_path(&self) -> Option<&[u8]> { self.path }
}

fn uva(a: u64) -> hal::UserVirtAddr { hal::UserVirtAddr::new(a).expect("test VA") }

fn file_vma(start: u64, end: u64, prot: VmaProt, flags: VmaFlags, off: u64, obj: Obj) -> Vma {
    Vma::new(uva(start), uva(end), prot, flags, VmaBacking::File { backing: Arc::new(obj), off })
}

fn line(vma: &Vma, mm: MmFacts) -> alloc::string::String {
    let mut out = Vec::new();
    render_vma(&mut out, vma, mm);
    alloc::string::String::from_utf8(out).unwrap()
}

fn dev(major: u32, minor: u32) -> u64 { vfs::Devt::new(major, minor).raw() as u64 }

const RW: VmaProt = VmaProt::READ.union(VmaProt::WRITE);
const SHM: VmaFlags = VmaFlags::SHARED.union(VmaFlags::ANONYMOUS).union(VmaFlags::SYSVSHM);

#[test]
fn sysv_attachment_names_its_segment() {
    let v = file_vma(0x7f32_c061_a000, 0x7f32_c061_b000, RW, SHM, 0,
        Obj { path: Some(b"/SYSV00000000 (deleted)"), dev: dev(0, 1), ino: 2490410 });
    assert_eq!(line(&v, MmFacts::default()),
        "7f32c061a000-7f32c061b000 rw-s 00000000 00:01 2490410                    /SYSV00000000 (deleted)\n");
    let v = file_vma(0x7f32_c061_a000, 0x7f32_c061_b000, RW, SHM, 0,
        Obj { path: Some(b"/SYSV0000002a (deleted)"), dev: dev(0, 1), ino: 2490411 });
    assert_eq!(line(&v, MmFacts::default()),
        "7f32c061a000-7f32c061b000 rw-s 00000000 00:01 2490411                    /SYSV0000002a (deleted)\n");
}

#[test]
fn shared_anonymous_is_dev_zero() {
    let v = file_vma(0x7f32_c061_a000, 0x7f32_c061_b000, RW,
        VmaFlags::SHARED | VmaFlags::ANONYMOUS, 0,
        Obj { path: Some(b"/dev/zero (deleted)"), dev: dev(0, 1), ino: 159559 });
    assert_eq!(line(&v, MmFacts::default()),
        "7f32c061a000-7f32c061b000 rw-s 00000000 00:01 159559                     /dev/zero (deleted)\n");
}

#[test]
fn file_mapping_reports_offset_device_inode_and_path() {
    let v = file_vma(0x5614_1adf_3000, 0x5614_1adf_6000, VmaProt::READ, VmaFlags::PRIVATE, 0x7000,
        Obj { path: Some(b"/usr/bin/head"), dev: dev(0, 0x22), ino: 55771952 });
    assert_eq!(line(&v, MmFacts::default()),
        "56141adf3000-56141adf6000 r--p 00007000 00:22 55771952                   /usr/bin/head\n");
}

/// Addresses below 2^32 are zero-padded to eight digits; an unnamed VMA ends at
/// the space after the inode with no padding.
#[test]
fn low_addresses_pad_and_unnamed_lines_end_after_inode() {
    let v = Vma::new(uva(0x40_0000), uva(0x40_1000), RW, VmaFlags::PRIVATE, VmaBacking::Anonymous);
    assert_eq!(line(&v, MmFacts::default()), "00400000-00401000 rw-p 00000000 00:00 0 \n");
}

#[test]
fn heap_tag_is_padded_to_the_name_column() {
    let v = Vma::new(uva(0x5614_1c00_0000), uva(0x5614_1c02_1000), RW, VmaFlags::PRIVATE, VmaBacking::Anonymous);
    let mm = MmFacts { start_brk: 0x5614_1c00_0000, brk: 0x5614_1c02_1000, start_stack: 0 };
    assert_eq!(line(&v, mm),
        "56141c000000-56141c021000 rw-p 00000000 00:00 0                          [heap]\n");
}

/// A newline in a mapped path cannot split the line.
#[test]
fn newline_in_path_is_octal_escaped() {
    let v = file_vma(0x1000_0000, 0x1000_1000, VmaProt::READ, VmaFlags::PRIVATE, 0,
        Obj { path: Some(b"/tmp/a\nb"), dev: dev(8, 1), ino: 12 });
    assert_eq!(line(&v, MmFacts::default()),
        "10000000-10001000 r--p 00000000 08:01 12                                 /tmp/a\\012b\n");
}
