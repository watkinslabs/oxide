use super::*;
use std::path::Path;

#[test]
fn a_boot_leaves_the_built_root_image_untouched_by_default() {
    let spec = root_drive_spec_for(Path::new("/b/root-x86_64.img"), root_persists_for(None));
    assert_eq!(spec, "if=none,id=root,format=raw,file=/b/root-x86_64.img,snapshot=on");
}

#[test]
fn persistence_is_opt_in_and_writes_the_image() {
    for v in ["1", "yes", "true"] { assert!(root_persists_for(Some(v))); }
    for v in ["0", "", "no", "on"] { assert!(!root_persists_for(Some(v))); }
    let spec = root_drive_spec_for(Path::new("/b/root.img"), true);
    assert_eq!(spec, "if=none,id=root,format=raw,file=/b/root.img");
}

#[test]
fn x86_defaults_to_four_cpus_and_aarch64_to_one() {
    assert_eq!(smp_for(None, "x86_64"), "4");
    assert_eq!(smp_for(None, "aarch64"), "1");
    assert_eq!(smp_for(Some("2".into()), "x86_64"), "2");
    assert_eq!(smp_for(Some("0".into()), "x86_64"), "4");
    assert_eq!(smp_for(Some("x".into()), "aarch64"), "1");
}

#[test]
fn smp_carries_a_qemu_socket_core_thread_topology() {
    let t = "16,sockets=2,cores=4,threads=2";
    assert_eq!(smp_for(Some(t.into()), "x86_64"), t);
    assert_eq!(smp_for(Some("8,dies=2,maxcpus=8".into()), "x86_64"), "8,dies=2,maxcpus=8");
    assert_eq!(smp_for(Some("16,sockets=2,bogus=1".into()), "x86_64"), "4", "unknown key rejected");
    assert_eq!(smp_for(Some("16,sockets=0".into()), "x86_64"), "4", "zero count rejected");
    assert_eq!(smp_for(Some("16,sockets".into()), "x86_64"), "4", "key without value rejected");
}
