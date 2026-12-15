extern crate alloc;
use alloc::vec::Vec;
use crate::nt_info::records as r;
use crate::nt_info::status::*;
use crate::nt_info::system_process as list;
use crate::nt_info::system_records as s;

fn u32_at(bytes: &[u8], at: usize) -> u32 { u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) }
fn u64_at(bytes: &[u8], at: usize) -> u64 { u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) }

#[test]
fn process_basic_places_every_field() {
    let out = r::process_basic(r::STILL_ACTIVE, 0x7000, 0b11, 8, 42, 7);
    assert_eq!((u32_at(&out, 0), u64_at(&out, 8), u64_at(&out, 16)), (0x103, 0x7000, 0b11));
    assert_eq!((u32_at(&out, 24), u64_at(&out, 32), u64_at(&out, 40)), (8, 42, 7));
}

#[test]
fn thread_basic_reports_effective_then_relative_priority() {
    let out = r::thread_basic(r::STILL_ACTIVE, 0x9000, 4, 5, 1, 10, -2);
    assert_eq!((u64_at(&out, 16), u64_at(&out, 24), u64_at(&out, 32)), (4, 5, 1));
    assert_eq!((u32_at(&out, 40), u32_at(&out, 44) as i32), (10, -2));
}

#[test]
fn native_execute_flags_are_permanent_no_execute() {
    assert_eq!(r::NATIVE_EXECUTE_FLAGS, 0xd);
}

#[test]
fn cycle_time_scales_cpu_time_by_the_counter_frequency() {
    assert_eq!(u64_at(&r::cycle_time(2_000_000_000, 3_000_000_000), 0), 6_000_000_000);
}

#[test]
fn a_cookie_is_stable_per_process_never_zero_and_not_the_block_address() {
    let seed = 0x0123_4567_89ab_cdef;
    for peb in [0x1000u64, 0x7fff_0000_0000, 0, u64::MAX] {
        assert_eq!(r::cookie(seed, peb), r::cookie(seed, peb));
        assert_ne!(r::cookie(seed, peb), 0);
        assert_ne!(r::cookie(seed, peb) as u64, peb);
    }
    assert_ne!(r::cookie(seed, 0x140_0000), r::cookie(seed, 0x141_0000));
}

#[test]
fn system_basic_numbers_physical_pages_from_one() {
    let out = s::basic(s::Basic { increment: 100_000, page: 4096, physical_pages: 1000, highest_user: 0x7fff_ffff_ffff, affinity: 0b1111, processors: 4 });
    assert_eq!((u32_at(&out, 4), u32_at(&out, 8), u32_at(&out, 12), u32_at(&out, 16), u32_at(&out, 20)), (100_000, 4096, 999, 1, 1000));
    assert_eq!((u64_at(&out, 24), u64_at(&out, 32), u64_at(&out, 48), out[56]), (0x1_0000, 0x1_0000, 0b1111, 4));
}

#[test]
fn module_information_uses_the_x64_fixed_record_and_path_offset() {
    let out = s::module_list(&[s::ModuleImage {
        base: 0x1_0000,
        size: 0x2400,
        name: b"\\SystemRoot\\system32\\ntoskrnl.exe".to_vec(),
    }]);
    assert_eq!(out.len(), 8 + s::MODULE_RECORD_BYTES);
    assert_eq!(u32_at(&out, 0), 1);
    assert_eq!(u64_at(&out, 24), 0x1_0000);
    assert_eq!(u32_at(&out, 32), 0x2400);
    assert_eq!(u16::from_le_bytes(out[46..48].try_into().unwrap()), 21);
    assert_eq!(&out[48 + 21..48 + 21 + 12], b"ntoskrnl.exe");
}

#[test]
fn module_information_ex_uses_linked_records_and_terminator() {
    let out = s::module_list_ex(&[s::ModuleImage {
        base: 0x1_0000,
        size: 0x2400,
        name: b"\\SystemRoot\\system32\\ntoskrnl.exe".to_vec(),
    }]);
    assert_eq!(out.len(), s::MODULE_EX_RECORD_BYTES + 2);
    assert_eq!(u16::from_le_bytes(out[0..2].try_into().unwrap()) as usize, s::MODULE_EX_RECORD_BYTES);
    assert_eq!(u64_at(&out, 24), 0x1_0000);
    assert_eq!(u32_at(&out, 32), 0x2400);
    assert_eq!(u16::from_le_bytes(out[46..48].try_into().unwrap()), 21);
    assert_eq!(&out[48 + 21..48 + 21 + 12], b"ntoskrnl.exe");
    assert_eq!(&out[s::MODULE_EX_RECORD_BYTES..s::MODULE_EX_RECORD_BYTES + 2], &[0, 0]);
}

#[test]
fn cpu_record_and_emulated_architecture() {
    let out = s::cpu(s::ARCHITECTURE_AMD64, 6, 0x5503, 8, 0x2001_3dfe);
    assert_eq!(out[..8], [9, 0, 6, 0, 3, 0x55, 8, 0]);
    assert_eq!(s::emulated(s::ARCHITECTURE_AMD64), s::ARCHITECTURE_INTEL);
    assert_eq!(s::emulated(s::ARCHITECTURE_ARM64), s::ARCHITECTURE_ARM);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn x86_feature_word_reads_the_published_vector_and_vendor() {
    let mut vector = [0u8; 64];
    vector[14] = 1; vector[28] = 1;
    let bits = crate::nt_info::arch::x86_features(&vector, hal_x86_64::cpucaps::Vendor::Intel);
    assert_eq!(bits & 0x2001_3dfe, 0x2001_3dfe);
    assert_ne!(bits & 0x0010_0000, 0);
    assert_ne!(bits & 0x1_0000_0000, 0);
    assert_ne!(bits & 0x0100_0000, 0);
    assert_eq!(bits & 0x0020_0000, 0);
}

#[test]
fn performance_places_memory_and_switch_counts() {
    let out = s::performance(s::Performance { idle: 5, available_pages: 6, committed_pages: 7, commit_limit: 8, page_faults: 9, context_switches: 10 });
    assert_eq!(out.len(), 312);
    assert_eq!((u64_at(&out, 0), u32_at(&out, 44), u32_at(&out, 48), u32_at(&out, 52), u32_at(&out, 60), u32_at(&out, 296)), (5, 6, 7, 8, 9, 10));
}

#[test]
fn processor_performance_needs_room_for_one_record_and_folds_idle_into_kernel() {
    assert_eq!(s::processor_performance(&[(1, 2, 3)], 47), Err((INFO_LENGTH_MISMATCH, 0)));
    let out = s::processor_performance(&[(1, 2, 3), (4, 5, 6)], 48).unwrap();
    assert_eq!(out.len(), 48);
    assert_eq!((u64_at(&out, 0), u64_at(&out, 8), u64_at(&out, 16)), (1, 3, 3));
}

#[test]
fn numa_map_header_only_and_full() {
    assert_eq!(s::numa(0b11, 3), Err((INFO_LENGTH_MISMATCH, 4)));
    assert_eq!(s::numa(0b11, 8).unwrap().len(), 4);
    let full = s::numa(0b11, 24).unwrap();
    assert_eq!((full.len(), u64_at(&full, 8)), (24, 0b11));
}

#[test]
fn logical_processors_list_cores_then_package_then_node() {
    let out = s::logical_processors(2);
    assert_eq!(out.len(), 4 * 32);
    assert_eq!((u64_at(&out, 0), u32_at(&out, 8)), (1, s::RELATION_CORE));
    assert_eq!((u64_at(&out, 64), u32_at(&out, 72)), (0b11, s::RELATION_PACKAGE));
    assert_eq!(u32_at(&out, 104), s::RELATION_NUMA_NODE);
}

#[test]
fn logical_processors_ex_records_carry_their_size_and_filter_by_relation() {
    let all = s::logical_processors_ex(2, s::RELATION_ALL);
    assert_eq!(all.len(), 2 * 48 + 48 + 48 + 80);
    assert_eq!((u32_at(&all, 0), u32_at(&all, 4), u64_at(&all, 32)), (s::RELATION_CORE, 48, 1));
    let cores = s::logical_processors_ex(2, s::RELATION_CORE);
    assert_eq!(cores.len(), 96);
    let group = s::logical_processors_ex(2, s::RELATION_GROUP);
    assert_eq!((u32_at(&group, 4), group[32], u64_at(&group, 72)), (80, 2, 0b11));
}

#[test]
fn cpu_sets_number_from_0x100() {
    let out = s::cpu_sets(2);
    assert_eq!((u32_at(&out, 0), u32_at(&out, 8), u32_at(&out, 40), out[46]), (32, 0x100, 0x101, 1));
}

#[test]
fn extended_query_inputs_and_buffer_rules() {
    assert_eq!(s::idle_cycle_query(0, 2, 0), Err(INVALID_PARAMETER));
    assert_eq!(s::idle_cycle_query(0x1000, 1, 0), Err(INVALID_PARAMETER));
    assert_eq!(s::idle_cycle_query(0x1000, 2, 1), Err(INVALID_PARAMETER));
    assert_eq!(s::idle_cycle_query(0x1000, 2, 0), Ok(()));
    assert_eq!(s::ex_fits(16, 8), Err(BUFFER_TOO_SMALL));
    let arch = s::architectures(s::MACHINE_AMD64, s::MACHINE_AMD64);
    assert_eq!(u32_at(&arch, 0), 0x8664 | 0xf << 16);
    assert_eq!(u32_at(&arch, 4), 0);
    assert_eq!(u32_at(&s::architectures(s::MACHINE_AMD64, 0), 0) & (1 << 19), 0);
}

#[test]
fn amd64_architecture_query_advertises_the_i386_guest() {
    let bytes = s::architectures(s::MACHINE_AMD64, s::MACHINE_AMD64);
    assert_eq!(bytes.len(), 24);
    assert_eq!(u32_at(&bytes, 0) & 0xffff, s::MACHINE_AMD64 as u32);
    assert_eq!(u32_at(&bytes, 8) & 0xffff, s::MACHINE_I386 as u32);
    assert_ne!(u32_at(&bytes, 8) & (1 << 20), 0);
    assert_eq!(u32_at(&bytes, 16), 0);
}

#[test]
fn version_payload_has_four_terminated_fields() {
    let payload = s::wine_version_payload();
    let fields: Vec<&[u8]> = payload.split(|b| *b == 0).collect();
    assert_eq!(fields[..4], [b"oxide-nt".as_slice(), b"native", syscall::uts::UTS_SYSNAME.as_bytes(), syscall::uts::UTS_RELEASE.as_bytes()]);
    assert!(payload.ends_with(&[0]));
}

fn process(pid: u64, threads: usize) -> list::Process {
    list::Process { create: 1, user: 2, kernel: 3, base_priority: 8, pid, parent: 1, handles: 4, session: 0,
        vm: [0u8; 96], io: [0u8; 48], name: "a.exe".encode_utf16().collect(),
        threads: (0..threads).map(|tid| list::Thread { tid: tid as u64 + 100, ..Default::default() }).collect() }
}

#[test]
fn process_list_chains_records_and_points_names_past_the_threads() {
    let processes = [process(10, 2), process(20, 1)];
    let (out, len, status) = list::encode_list(&processes, false, 0x10_0000, 4096);
    assert_eq!(status, SUCCESS);
    assert_eq!(len as usize, out.len());
    let first = (0x100 + 2 * 0x50 + 10 + 2 + 7) & !7;
    assert_eq!(u32_at(&out, 0) as usize, first);
    assert_eq!(u32_at(&out, first), 0, "the last record ends the chain");
    assert_eq!((u32_at(&out, 4), u64_at(&out, 0x50)), (2, 10));
    assert_eq!(u64_at(&out, 0x40), 0x10_0000 + 0x100 + 2 * 0x50);
    assert_eq!((out[0x38], out[0x3a]), (10, 12));
    assert_eq!((u64_at(&out, 0x100 + 0x28), u64_at(&out, 0x100 + 0x30)), (10, 100));
}

#[test]
fn process_list_too_large_reports_its_size_and_writes_nothing() {
    let (out, len, status) = list::encode_list(&[process(10, 1)], true, 0, 64);
    assert_eq!((out.len(), status), (0, INFO_LENGTH_MISMATCH));
    assert_eq!(len as usize, (0x100 + 0x88 + 12 + 7) & !7);
}

#[test]
fn process_id_request_order_is_size_then_string_then_id() {
    assert_eq!(list::process_id_request(23, 2, 0), Err(INFO_LENGTH_MISMATCH));
    assert_eq!(list::process_id_request(24, 2, 0), Err(INVALID_PARAMETER));
    assert_eq!(list::process_id_request(24, 0, 0), Err(INVALID_CID));
    assert_eq!(list::process_id_request(24, 0, 4), Ok(()));
    assert_eq!(list::process_id_fit(10, 11), (12, Err(INFO_LENGTH_MISMATCH)));
    assert_eq!(list::process_id_fit(10, 12), (12, Ok(())));
    assert_eq!(list::file_part(&"C:\\x\\a.exe".encode_utf16().collect::<Vec<u16>>()), "a.exe".encode_utf16().collect::<Vec<u16>>());
}

#[test]
fn interrupt_information_is_one_record_per_processor_filled_from_the_random_source() {
    // The shipped runtime's RtlGenRandom reads this class as its random source;
    // a constant answer gave every RPC context handle the same UUID.
    let mut calls = 0;
    let bytes = s::interrupts(3, |out| { calls += 1; for (i, b) in out.iter_mut().enumerate() { *b = i as u8 ^ 0x5a; } });
    assert_eq!(bytes.len(), 3 * s::INTERRUPT_BYTES as usize);
    assert_eq!(calls, 1);
    assert!(bytes.iter().enumerate().all(|(i, b)| *b == i as u8 ^ 0x5a), "every byte comes from the source");
}
