//! The rewrite loop against an in-memory file table: argument splicing per
//! handler, flag effects, the rewrite bound and the error order.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::*;

/// Files by path; a file is its path plus content.
#[derive(Clone, Debug, PartialEq)]
struct F(Vec<u8>);

#[derive(Default)]
struct Env {
    files: BTreeMap<Vec<u8>, Vec<u8>>,
    /// `(magic, interpreter, flags)`; flags: P O C F letters.
    rules: Vec<(Vec<u8>, Vec<u8>, &'static str)>,
    disabled: bool,
    opened: Vec<Vec<u8>>,
}

impl Env {
    fn file(mut self, path: &str, body: &[u8]) -> Self { self.files.insert(path.into(), body.to_vec()); self }
    fn rule(mut self, magic: &[u8], interp: &str, flags: &'static str) -> Self {
        self.rules.push((magic.to_vec(), interp.into(), flags)); self
    }
}

impl BinprmEnv for Env {
    type File = F;
    type Pinned = Vec<u8>;
    type Error = Errno;
    fn head(&self, file: &F) -> [u8; BINPRM_BUF_SIZE] {
        let mut buf = [0u8; BINPRM_BUF_SIZE];
        let body = &self.files[&file.0];
        let n = body.len().min(BINPRM_BUF_SIZE);
        buf[..n].copy_from_slice(&body[..n]);
        buf
    }
    fn open_exec(&mut self, path: &[u8]) -> Result<F, Errno> {
        self.opened.push(path.to_vec());
        if self.files.contains_key(path) { Ok(F(path.to_vec())) } else { Err(Errno::Enoent) }
    }
    fn clone_open(&mut self, pinned: &Vec<u8>) -> Result<F, Errno> { Ok(F(pinned.clone())) }
    fn built_in(&self, file: &F) -> bool { crate::format::pe_x86_64(&self.files[&file.0]) }
    fn misc(&mut self, head: &[u8; BINPRM_BUF_SIZE], _interp: &[u8]) -> Option<MiscRule<Vec<u8>>> {
        if self.disabled { return None; }
        let (_, interp, flags) = self.rules.iter().find(|(m, _, _)| head.starts_with(m))?;
        Some(MiscRule { interpreter: interp.clone(), preserve_argv0: flags.contains('P'),
            open_binary: flags.contains('O') || flags.contains('C'), credentials: flags.contains('C'),
            fixed: flags.contains('F').then(|| interp.clone()) })
    }
}

const ELF: &[u8] = b"\x7fELF";

/// An x86-64 PE32+ header: the built-in PE format.
fn pe64() -> Vec<u8> {
    let mut blob = vec![0u8; 0x80 + 4 + 20 + 2];
    blob[..2].copy_from_slice(b"MZ");
    blob[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    blob[0x80..0x84].copy_from_slice(b"PE\0\0");
    blob[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    blob[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
    blob
}

fn args(list: &[&str]) -> Vec<Vec<u8>> { list.iter().map(|a| a.as_bytes().to_vec()).collect() }
fn text(v: &[Vec<u8>]) -> Vec<String> { v.iter().map(|a| String::from_utf8_lossy(a).into_owned()).collect() }

fn run(env: &mut Env, path: &str, argv: &[&str]) -> Result<Binprm<F>, Errno> {
    let file = env.open_exec(path.as_bytes())?;
    let mut bprm = Binprm::new(path.into(), file, args(argv), false);
    exec_binprm(&mut bprm, env).map(|()| bprm)
}

#[test]
fn a_native_image_is_left_alone() {
    let mut env = Env::default().file("/bin/true", ELF);
    let b = run(&mut env, "/bin/true", &["true"]).unwrap();
    assert_eq!(b.file, F(b"/bin/true".to_vec()));
    assert_eq!(text(&b.argv), ["true"]);
}

/// The binary path replaces argv[0]; the interpreter is prepended.
#[test]
fn a_misc_handler_runs_the_interpreter_with_the_binary_path() {
    let mut env = Env::default().file("./app.exe", b"MZ..").file("/bin/wine", ELF).rule(b"MZ", "/bin/wine", "");
    let b = run(&mut env, "./app.exe", &["app", "-x"]).unwrap();
    assert_eq!(text(&b.argv), ["/bin/wine", "./app.exe", "-x"]);
    assert_eq!(b.file, F(b"/bin/wine".to_vec()));
    assert_eq!(b.filename, b"./app.exe", "the task is still named for what was asked");
    assert_eq!(b.interp, b"/bin/wine");
    assert!(b.executable.is_none() && !b.have_execfd && !b.preserve_argv0);
}

#[test]
fn preserve_argv0_keeps_the_callers_name_after_the_path() {
    let mut env = Env::default().file("/x", b"MZ").file("/bin/wine", ELF).rule(b"MZ", "/bin/wine", "P");
    let b = run(&mut env, "/x", &["name", "a"]).unwrap();
    assert_eq!(text(&b.argv), ["/bin/wine", "/x", "name", "a"]);
    assert!(b.preserve_argv0);
}

#[test]
fn open_binary_keeps_the_binary_for_the_interpreter() {
    let mut env = Env::default().file("/x", b"MZ").file("/bin/wine", ELF).rule(b"MZ", "/bin/wine", "O");
    let b = run(&mut env, "/x", &["x"]).unwrap();
    assert!(b.have_execfd && !b.execfd_creds);
    assert_eq!(b.executable, Some(F(b"/x".to_vec())));
}

#[test]
fn credentials_take_the_binary_and_imply_an_open_binary() {
    let mut env = Env::default().file("/x", b"MZ").file("/bin/wine", ELF).rule(b"MZ", "/bin/wine", "C");
    let b = run(&mut env, "/x", &["x"]).unwrap();
    assert!(b.have_execfd && b.execfd_creds);
    assert_eq!(b.executable, Some(F(b"/x".to_vec())));
}

#[test]
fn a_pinned_interpreter_is_not_opened_by_path() {
    let mut env = Env::default().file("/x", b"MZ").rule(b"MZ", "/gone/wine", "F");
    env.files.insert(b"/gone/wine".to_vec(), ELF.to_vec());
    let b = run(&mut env, "/x", &["x"]).unwrap();
    assert_eq!(b.file, F(b"/gone/wine".to_vec()));
    assert_eq!(env.opened, [b"/x".to_vec()], "only the binary was opened by name");
}

#[test]
fn a_disabled_instance_leaves_the_file_to_the_native_loader() {
    let mut env = Env::default().file("/x", b"MZ").file("/bin/wine", ELF).rule(b"MZ", "/bin/wine", "");
    env.disabled = true;
    assert_eq!(run(&mut env, "/x", &["x"]).unwrap().file, F(b"/x".to_vec()));
}

/// A script's interpreter line becomes argv[0..]; the script path replaces the
/// caller's argv[0].
#[test]
fn a_script_runs_its_interpreter_with_its_argument() {
    let mut env = Env::default().file("/s", b"#!/bin/sh -e\nexit\n").file("/bin/sh", ELF);
    let b = run(&mut env, "/s", &["s", "1"]).unwrap();
    assert_eq!(text(&b.argv), ["/bin/sh", "-e", "/s", "1"]);
}

/// A misc handler may name a script; the script's rewrite then sees the
/// interpreter's name as the file being loaded.
#[test]
fn a_misc_interpreter_may_itself_be_a_script() {
    let mut env = Env::default().file("/a.exe", b"MZ").file("/usr/bin/run", b"#!/bin/sh\n").file("/bin/sh", ELF)
        .rule(b"MZ", "/usr/bin/run", "");
    let b = run(&mut env, "/a.exe", &["a", "q"]).unwrap();
    assert_eq!(text(&b.argv), ["/bin/sh", "/usr/bin/run", "/a.exe", "q"]);
    assert_eq!(b.filename, b"/a.exe");
}

#[test]
fn misc_handlers_are_consulted_before_the_script_format() {
    let mut env = Env::default().file("/s", b"#!/bin/sh\n").file("/bin/sh", ELF).file("/bin/hook", ELF)
        .rule(b"#!", "/bin/hook", "");
    assert_eq!(run(&mut env, "/s", &["s"]).unwrap().file, F(b"/bin/hook".to_vec()));
}

#[test]
fn five_rewrites_succeed_and_a_sixth_is_eloop() {
    let mut env = Env::default().file("/bin/sh", ELF);
    let mut prev = String::from("/bin/sh");
    for i in 0..6 {
        let name = alloc::format!("/s{i}");
        env.files.insert(name.as_bytes().to_vec(), alloc::format!("#!{prev}\n").into_bytes());
        prev = name;
    }
    assert!(run(&mut env, "/s4", &["s"]).is_ok(), "five rewrites");
    assert_eq!(run(&mut env, "/s5", &["s"]).err(), Some(Errno::Eloop));
}

/// A second rewrite after an open-binary handler would lose the descriptor it
/// promised; the exec is refused.
#[test]
fn a_rewrite_after_an_open_binary_handler_is_enoexec() {
    let mut env = Env::default().file("/x", b"MZ").file("/usr/bin/run", b"#!/bin/sh\n").file("/bin/sh", ELF)
        .rule(b"MZ", "/usr/bin/run", "O");
    assert_eq!(run(&mut env, "/x", &["x"]).err(), Some(Errno::Enoexec));
}

#[test]
fn an_inaccessible_path_cannot_be_handed_to_an_interpreter() {
    for (body, rule) in [(&b"MZ"[..], true), (&b"#!/bin/sh\n"[..], false)] {
        let mut env = Env::default().file("/dev/fd/3", body).file("/bin/sh", ELF).file("/bin/wine", ELF);
        if rule { env = env.rule(b"MZ", "/bin/wine", ""); }
        let file = env.open_exec(b"/dev/fd/3").unwrap();
        let mut bprm = Binprm::new(b"/dev/fd/3".to_vec(), file, vec![], true);
        assert_eq!(exec_binprm(&mut bprm, &mut env), Err(Errno::Enoent));
    }
}

#[test]
fn a_missing_interpreter_is_the_opens_error() {
    let mut env = Env::default().file("/x", b"MZ").rule(b"MZ", "/bin/wine", "");
    assert_eq!(run(&mut env, "/x", &["x"]).err(), Some(Errno::Enoent));
    let mut env = Env::default().file("/s", b"#!/no/sh\n");
    assert_eq!(run(&mut env, "/s", &["s"]).err(), Some(Errno::Enoent));
}

#[test]
fn a_malformed_interpreter_line_is_enoexec() {
    let mut env = Env::default().file("/s", b"#!   \n");
    assert_eq!(run(&mut env, "/s", &["s"]).err(), Some(Errno::Enoexec));
}

#[test]
fn an_empty_argv_gains_only_the_interpreter_and_path() {
    let mut env = Env::default().file("/x", b"MZ").file("/bin/wine", ELF).rule(b"MZ", "/bin/wine", "");
    assert_eq!(text(&run(&mut env, "/x", &[]).unwrap().argv), ["/bin/wine", "/x"]);
}

/// A registered `MZ` handler never sees a built-in PE: the image stays the
/// native loader's, argv untouched, nothing opened besides the image.
#[test]
fn a_built_in_pe_is_claimed_before_any_registered_handler() {
    let mut env = Env::default().file("/c/app.exe", &pe64()).file("/bin/wine", ELF).rule(b"MZ", "/bin/wine", "");
    let b = run(&mut env, "/c/app.exe", &["app.exe", "-x"]).unwrap();
    assert_eq!(b.file, F(b"/c/app.exe".to_vec()));
    assert_eq!(text(&b.argv), ["app.exe", "-x"]);
    assert_eq!(env.opened, [b"/c/app.exe".to_vec()]);
}

/// A script whose interpreter is a PE runs that PE natively.
#[test]
fn a_script_interpreter_that_is_a_pe_is_built_in() {
    let mut env = Env::default().file("/s", b"#!/c/tool.exe -q\n").file("/c/tool.exe", &pe64())
        .file("/bin/wine", ELF).rule(b"MZ", "/bin/wine", "");
    let b = run(&mut env, "/s", &["s"]).unwrap();
    assert_eq!(b.file, F(b"/c/tool.exe".to_vec()));
    assert_eq!(text(&b.argv), ["/c/tool.exe", "-q", "/s"]);
}
