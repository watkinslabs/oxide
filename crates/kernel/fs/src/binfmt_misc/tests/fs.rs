//! The filesystem view: stable inode numbers, listing, file modes, entry text,
//! and the control-file commands.

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::binfmt_misc::fs_impl::{entry_command, register, status_command, BinfmtMiscFs, BINFMT_REGISTER,
    BINFMT_STATUS};
use crate::binfmt_misc::instance::Instance;
use vfs::{DirContext, FileType, InodeRef, VfsError};

fn rule_line(name: &str) -> Vec<u8> {
    let mut v = Vec::new();
    v.push(b':');
    v.extend_from_slice(name.as_bytes());
    v.extend_from_slice(b":M::\\x7fELF::/usr/bin/interp:OC\n");
    v
}

struct Collect { seen: Vec<(String, u64)> }
impl vfs::DirEmit for Collect {
    fn emit(&mut self, name: &str, ino: u64, _t: FileType, _next_pos: u64) -> bool {
        self.seen.push((name.to_string(), ino));
        true
    }
}

fn root_with(names: &[&str]) -> (Arc<Instance>, InodeRef) {
    let inst = Arc::new(Instance::new());
    for n in names { register(&inst, &rule_line(n), &vfs::Cred::root()).expect("register"); }
    let fs = BinfmtMiscFs::new(inst.clone());
    (inst, fs.root_inode())
}

fn readdir(root: &InodeRef) -> Vec<(String, u64)> {
    let mut c = Collect { seen: Vec::new() };
    let mut ctx = DirContext::new(0, &mut c);
    root.i_fop().iterate(root, &mut ctx).expect("iterate");
    c.seen
}

fn read_all(root: &InodeRef, name: &str) -> Vec<u8> {
    let inode = root.lookup(name).expect("lookup");
    let mut buf = [0u8; 512];
    let n = inode.read(0, &mut buf).expect("read");
    buf[..n].to_vec()
}

#[test]
fn repeated_lookups_return_one_ino() {
    let (_i, root) = root_with(&["qemu-arm"]);
    for n in ["qemu-arm", BINFMT_STATUS, BINFMT_REGISTER] {
        assert_eq!(root.lookup(n).unwrap().ino(), root.lookup(n).unwrap().ino(), "{n}");
    }
}

#[test]
fn readdir_lists_control_files_then_handlers_with_their_stat_inos() {
    let (_i, root) = root_with(&["qemu-arm", "jar"]);
    let seen = readdir(&root);
    let names: Vec<&str> = seen.iter().map(|(n, _)| n.as_str()).collect();
    for n in [BINFMT_STATUS, BINFMT_REGISTER, "qemu-arm", "jar"] { assert!(names.contains(&n), "{n}"); }
    for (name, ino) in &seen {
        assert_eq!(*ino, root.lookup(name).unwrap().ino(), "{name}");
        assert!(vfs::pseudo_ino::BINFMT_MISC.contains(*ino), "{name} left the region");
    }
    let mut inos: Vec<u64> = seen.iter().map(|(_, i)| *i).collect();
    inos.sort_unstable();
    inos.dedup();
    assert_eq!(inos.len(), 4);
}

#[test]
fn control_files_and_handlers_carry_the_reference_modes() {
    let (_i, root) = root_with(&["x"]);
    assert_eq!(root.lookup(BINFMT_STATUS).unwrap().i_mode() & 0o7777, 0o644);
    assert_eq!(root.lookup(BINFMT_REGISTER).unwrap().i_mode() & 0o7777, 0o200);
    assert_eq!(root.lookup("x").unwrap().i_mode() & 0o7777, 0o644);
    assert_eq!(root.i_mode() & 0o7777, 0o755);
}

#[test]
fn a_handler_file_reports_interpreter_flags_and_magic_in_hex() {
    let (inst, root) = root_with(&[]);
    assert!(register(&inst, b":m:M:4:\\x7fEL:\\xff\\xff\\xfe:/usr/bin/run:PF\n", &vfs::Cred::root()).is_err());
    register(&inst, b":m:M:4:\\x7fEL:\\xff\\xff\\xfe:/usr/bin/run:PC\n", &vfs::Cred::root()).unwrap();
    register(&inst, b":e:E::jar::/usr/bin/jexec:\n", &vfs::Cred::root()).unwrap();
    assert_eq!(read_all(&root, "m"),
        b"enabled\ninterpreter /usr/bin/run\nflags: POC\noffset 4\nmagic 7f454c\nmask fffffe\n");
    assert_eq!(read_all(&root, "e"), b"enabled\ninterpreter /usr/bin/jexec\nflags: \nextension .jar\n");
}

/// `F` opens the interpreter before the name is checked: with no exec-open
/// path installed the open fails first, and a duplicate name is reported only
/// for a line whose open succeeded.
#[test]
fn an_open_file_handler_fails_on_its_interpreter_before_its_name() {
    let (inst, _root) = root_with(&["dup"]);
    let line = b":dup:M::MZ::/no/such:F\n";
    assert_eq!(register(&inst, line, &vfs::Cred::root()).err(), Some(VfsError::Enoent));
}

#[test]
fn registering_a_taken_name_is_eexist_and_keeps_the_first() {
    let (inst, root) = root_with(&["qemu-arm"]);
    let before = root.lookup("qemu-arm").unwrap().ino();
    assert_eq!(register(&inst, &rule_line("qemu-arm"), &vfs::Cred::root()).err(), Some(VfsError::Eexist));
    assert_eq!(register(&inst, &rule_line(BINFMT_STATUS), &vfs::Cred::root()).err(), Some(VfsError::Eexist));
    assert_eq!(root.lookup("qemu-arm").unwrap().ino(), before);
}

#[test]
fn status_commands_switch_and_clear_the_instance() {
    let (inst, root) = root_with(&["a", "b"]);
    assert_eq!(status_command(&inst, b"0\n"), Ok(2));
    assert_eq!(read_all(&root, BINFMT_STATUS), b"disabled\n");
    assert_eq!(status_command(&inst, b"1"), Ok(1));
    assert_eq!(read_all(&root, BINFMT_STATUS), b"enabled\n");
    assert_eq!(status_command(&inst, b""), Ok(0));
    assert_eq!(status_command(&inst, b"-1"), Ok(2));
    assert!(root.lookup("a").is_err() && root.lookup("b").is_err());
    assert_eq!(status_command(&inst, b"9"), Err(VfsError::Einval));
}

#[test]
fn an_entry_command_switches_or_unlinks_one_handler() {
    let (inst, root) = root_with(&["a", "b"]);
    let a = inst.lookup("a").unwrap();
    assert_eq!(entry_command(&inst, &a, b"0"), Ok(1));
    assert!(read_all(&root, "a").starts_with(b"disabled\n"));
    assert_eq!(entry_command(&inst, &a, b"-1\n"), Ok(3));
    assert!(root.lookup("a").is_err());
    assert_eq!(entry_command(&inst, &a, b"-1"), Ok(2), "removing an unlinked handler is a no-op");
    let names: Vec<String> = readdir(&root).into_iter().map(|(n, _)| n).collect();
    assert!(names.iter().any(|n| n == "b") && !names.iter().any(|n| n == "a"));
}

#[test]
fn mounting_re_enables_a_disabled_instance() {
    let inst = Arc::new(Instance::new());
    inst.set_enabled(false);
    let _fs = BinfmtMiscFs::new(inst.clone());
    assert!(inst.enabled());
}

/// A shell's `echo ... > register` opens with `O_TRUNC`; the truncate must
/// succeed for the write to happen at all.
#[test]
fn every_file_accepts_the_truncate_a_redirect_opens_with() {
    let (_i, root) = root_with(&["x"]);
    for name in [BINFMT_STATUS, BINFMT_REGISTER, "x"] {
        assert_eq!(root.lookup(name).unwrap().truncate(0), Ok(()), "{name}");
    }
}
