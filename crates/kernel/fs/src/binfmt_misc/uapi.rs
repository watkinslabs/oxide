//! binfmt_misc registration limits and handler flag bits.

/// Longest registration write accepted, delimiter-separated fields included.
pub const MAX_REGISTER_LENGTH: usize = 1920;
/// Shortest registration write accepted (`:n:E::x::i:` is eleven bytes).
pub const MIN_REGISTER_LENGTH: usize = 11;
/// Bytes of an executable's head a magic rule can test; `offset + size` of a
/// magic rule must fit inside it.
pub const BINPRM_BUF_SIZE: usize = 256;
/// Longest command a `status` or entry write carries (`-1\n`).
pub const MAX_COMMAND_LENGTH: usize = 3;

/// `P`: keep the caller's argv[0] after the interpreter and binary path.
pub const MISC_FMT_PRESERVE_ARGV0: u32 = 1 << 31;
/// `O`: hand the interpreter an open descriptor for the binary (`AT_EXECFD`).
pub const MISC_FMT_OPEN_BINARY: u32 = 1 << 30;
/// `C`: credentials come from the binary, not the interpreter; implies `O`.
pub const MISC_FMT_CREDENTIALS: u32 = 1 << 29;
/// `F`: the interpreter is opened at registration and reused at every exec.
pub const MISC_FMT_OPEN_FILE: u32 = 1 << 28;

/// Mode of the `status` control file (`S_IWUSR | S_IRUGO`).
pub const STATUS_MODE: u16 = 0o644;
/// Mode of the `register` control file (`S_IWUSR`).
pub const REGISTER_MODE: u16 = 0o200;
/// Mode of a registered entry file.
pub const ENTRY_MODE: u16 = 0o644;
/// Mode of the filesystem root.
pub const ROOT_MODE: u16 = 0o755;
/// `simple_statfs` block size.
pub const STATFS_BSIZE: u32 = 4096;
