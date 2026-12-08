// Topology attribute rendering for QEMU `-smp 16,sockets=2,cores=4,threads=2`.

use super::*;
use alloc::string::String;

fn mask(r: core::ops::Range<usize>) -> cpu::CpuMask {
    let mut m = cpu::CpuMask::empty();
    for c in r { m.insert(c); }
    m
}

/// CPU 13: socket 1, core 2, threads 12-13.
fn cpu13() -> CpuTopo {
    CpuTopo { pkg: 1, die: 1, cluster: 12, core: 2, apicid: 13, booted_cores: 4, thread: mask(12..14),
              cluster_cpus: mask(12..14), die_cpus: mask(8..16), package: mask(8..16) }
}

fn get(name: &str) -> String { String::from_utf8(attr(&cpu13(), X86_FILES, name, 16).unwrap()).unwrap() }

#[test]
fn sysfs_topology_attributes_follow_the_owner() {
    assert_eq!(get("physical_package_id"), "1\n");
    assert_eq!(get("die_id"), "1\n");
    assert_eq!(get("core_id"), "2\n");
    assert_eq!(get("cluster_id"), "12\n");
    assert_eq!(get("thread_siblings"), "3000\n");
    assert_eq!(get("core_cpus_list"), "12-13\n");
    assert_eq!(get("core_siblings"), "ff00\n");
    assert_eq!(get("package_cpus_list"), "8-15\n");
    assert_eq!(get("die_cpus_list"), "8-15\n");
    assert_eq!(get("cluster_cpus_list"), "12-13\n");
    assert!(attr(&cpu13(), X86_FILES, "ppin", 16).is_none());
    assert!(attr(&cpu13(), &["core_id"], "die_id", 16).is_none(), "outside the arch's set");
}

#[test]
fn cpuinfo_core_lines_name_the_package_and_core() {
    let mut v = alloc::vec::Vec::new();
    cpuinfo_core(&mut v, &cpu13());
    assert_eq!(String::from_utf8(v).unwrap(),
        "physical id\t: 1\nsiblings\t: 8\ncore id\t\t: 2\ncpu cores\t: 4\napicid\t\t: 13\ninitial apicid\t: 13\n");
}
