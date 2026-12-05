//! The exec rewrite loop: a binary whose format names another program (a `#!`
//! script, a binfmt_misc-registered format) is replaced by that program, the
//! argument vector rewritten, until a native image is reached.
//!
//! A built-in format other than ELF (an x86-64 PE, `31e§1`) is claimed first
//! and ends the loop: no registration can route it. Then handlers are tried in
//! registration order: the miscellaneous-format handlers, then the script
//! format; a file neither claims is the native loader's to accept or refuse. A handler answers "not mine" and the
//! next is tried; any other refusal ends the exec with that error. At most
//! five rewrites succeed; the sixth is `ELOOP`.
//!
//! Generic over the file and the open path so the decisions run hosted.

extern crate alloc;

use alloc::vec::Vec;

use syscall::errno::Errno;

use crate::uapi::BINPRM_BUF_SIZE;

/// Rewrites allowed before `ELOOP`.
pub const MAX_REWRITES: usize = 5;

/// What the miscellaneous-format search answered for one binary.
pub struct MiscRule<P> {
    /// Program to run instead.
    pub interpreter: Vec<u8>,
    /// Keep the caller's argv[0] after the interpreter and binary path.
    pub preserve_argv0: bool,
    /// Hand the interpreter an open descriptor for the binary.
    pub open_binary: bool,
    /// Compute credentials from the binary rather than the interpreter.
    pub credentials: bool,
    /// The interpreter pinned at registration, reused instead of a path open.
    pub fixed: Option<P>,
}

/// The kernel services the loop needs.
pub trait BinprmEnv {
    /// An opened executable.
    type File;
    /// A registration-time pinned interpreter.
    type Pinned;
    /// Errors the opens report; the loop's own refusals convert into it.
    type Error: From<Errno>;
    /// The file's first `BINPRM_BUF_SIZE` bytes, zero-padded.
    fn head(&self, file: &Self::File) -> [u8; BINPRM_BUF_SIZE];
    /// The file is a built-in format the native loader claims before any
    /// handler (`format::BinaryFormat::Pe` where the kernel runs PE).
    fn built_in(&self, file: &Self::File) -> bool;
    /// Open `path` for execution (`do_open_execat`).
    fn open_exec(&mut self, path: &[u8]) -> Result<Self::File, Self::Error>;
    /// Open a pinned interpreter again (`file_clone_open`).
    fn clone_open(&mut self, pinned: &Self::Pinned) -> Result<Self::File, Self::Error>;
    /// The handler registered for this binary, `None` when the instance is
    /// disabled or nothing matches.
    fn misc(&mut self, head: &[u8; BINPRM_BUF_SIZE], interp: &[u8]) -> Option<MiscRule<Self::Pinned>>;
}

/// Linux `linux_binprm`, the part the rewrite loop owns.
pub struct Binprm<F> {
    /// The name the exec was asked to run: the task's new name and `AT_EXECFN`.
    pub filename: Vec<u8>,
    /// The name of the file currently being loaded; handlers rewrite it.
    pub interp: Vec<u8>,
    /// The file currently being loaded; the native image once the loop ends.
    pub file: F,
    pub argv: Vec<Vec<u8>>,
    /// The original binary, kept open for an interpreter that asked for it.
    pub executable: Option<F>,
    pub have_execfd: bool,
    pub execfd_creds: bool,
    pub preserve_argv0: bool,
    /// The name will not resolve after exec (a close-on-exec descriptor path).
    pub path_inaccessible: bool,
    /// The caller named no path (an empty-path descriptor exec): the task is
    /// named for the loaded file, not for the made-up descriptor path.
    pub comm_from_dentry: bool,
}

impl<F> Binprm<F> {
    /// # C: O(1)
    pub fn new(filename: Vec<u8>, file: F, argv: Vec<Vec<u8>>, path_inaccessible: bool) -> Self {
        Self { interp: filename.clone(), filename, file, argv, executable: None, have_execfd: false,
            execfd_creds: false, preserve_argv0: false, path_inaccessible, comm_from_dentry: false }
    }

    /// Drop argv[0] (Linux `remove_arg_zero`). # C: O(argc)
    fn remove_arg_zero(&mut self) { if !self.argv.is_empty() { self.argv.remove(0); } }
}

/// One handler's answer.
enum Outcome<F> { NotMine, Rewrite(F) }

/// Linux `load_misc_binary`. # C: O(handlers)
fn load_misc<E: BinprmEnv>(bprm: &mut Binprm<E::File>, env: &mut E, head: &[u8; BINPRM_BUF_SIZE])
    -> Result<Outcome<E::File>, E::Error>
{
    let Some(rule) = env.misc(head, &bprm.interp) else { return Ok(Outcome::NotMine) };
    if bprm.path_inaccessible { return Err(Errno::Enoent.into()); }
    if rule.preserve_argv0 { bprm.preserve_argv0 = true; } else { bprm.remove_arg_zero(); }
    if rule.open_binary { bprm.have_execfd = true; }
    let path = core::mem::replace(&mut bprm.interp, rule.interpreter.clone());
    bprm.argv.insert(0, path);
    bprm.argv.insert(0, rule.interpreter);
    let file = match &rule.fixed {
        Some(pinned) => env.clone_open(pinned)?,
        None => env.open_exec(&bprm.interp)?,
    };
    if rule.credentials { bprm.execfd_creds = true; }
    Ok(Outcome::Rewrite(file))
}

/// Linux `load_script`. # C: O(BINPRM_BUF_SIZE)
fn load_script<E: BinprmEnv>(bprm: &mut Binprm<E::File>, env: &mut E, head: &[u8; BINPRM_BUF_SIZE])
    -> Result<Outcome<E::File>, E::Error>
{
    if head[0] != b'#' || head[1] != b'!' { return Ok(Outcome::NotMine); }
    let Some(line) = crate::shebang::parse(head) else { return Err(Errno::Enoexec.into()) };
    if bprm.path_inaccessible { return Err(Errno::Enoent.into()); }
    let (name, arg) = (line.interp.to_vec(), line.arg.map(<[u8]>::to_vec));
    bprm.remove_arg_zero();
    let script = core::mem::replace(&mut bprm.interp, name.clone());
    bprm.argv.insert(0, script);
    if let Some(arg) = arg { bprm.argv.insert(0, arg); }
    bprm.argv.insert(0, name);
    let file = env.open_exec(&bprm.interp)?;
    Ok(Outcome::Rewrite(file))
}

/// Linux `exec_binprm`: rewrite until no handler claims the file. On `Ok` the
/// file left in `bprm.file` is for the native loader. # C: O(rewrites)
pub fn exec_binprm<E: BinprmEnv>(bprm: &mut Binprm<E::File>, env: &mut E) -> Result<(), E::Error> {
    for depth in 0.. {
        if depth > MAX_REWRITES { return Err(Errno::Eloop.into()); }
        if env.built_in(&bprm.file) { return Ok(()); }
        let head = env.head(&bprm.file);
        let next = match load_misc(bprm, env, &head)? {
            Outcome::Rewrite(file) => file,
            Outcome::NotMine => match load_script(bprm, env, &head)? {
                Outcome::Rewrite(file) => file,
                Outcome::NotMine => return Ok(()),
            },
        };
        let exec = core::mem::replace(&mut bprm.file, next);
        if bprm.have_execfd {
            if bprm.executable.is_some() { return Err(Errno::Enoexec.into()); }
            bprm.executable = Some(exec);
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "binprm/tests.rs"]
mod tests;
