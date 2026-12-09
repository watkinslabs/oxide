//! nt-host's initial link set is the NT process's global symbol scope; the C
//! math library must be in it (`build.rs`).

use elf::dynamic::{parse_dynamic, read_strtab};
use elf::parser::{parse, EM_AARCH64, EM_X86_64};

fn needed(bytes: &[u8]) -> Vec<String> {
    let machine = if cfg!(target_arch = "x86_64") { EM_X86_64 } else { EM_AARCH64 };
    let parsed = parse(bytes, machine).expect("nt-host is an ELF executable");
    let (off, size) = parsed.dynamic.expect("nt-host is dynamically linked");
    let info = parse_dynamic(bytes, off as usize, size as usize).expect("dynamic section");
    let strtab = info.strtab_addr.expect("DT_STRTAB");
    let load = parsed.loads.iter().find(|load| strtab >= load.vaddr && strtab < load.vaddr + load.file_sz).expect("DT_STRTAB is file-backed");
    let start = (load.file_off + (strtab - load.vaddr)) as usize;
    let table = &bytes[start..start + info.strtab_size.expect("DT_STRSZ") as usize];
    info.needed.iter().map(|&at| read_strtab(table, at).expect("DT_NEEDED name")).collect()
}

#[test]
fn nt_host_carries_libm_in_the_global_scope() {
    let bytes = std::fs::read(env!("CARGO_BIN_EXE_nt-host")).expect("built nt-host");
    let names = needed(&bytes);
    assert!(names.iter().any(|name| name == "libm.so.6"), "DT_NEEDED {names:?}");
}
