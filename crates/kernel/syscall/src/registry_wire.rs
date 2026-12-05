//! Shared wire vocabulary for the native registry service.

#![allow(dead_code)]

pub const OPEN: u8 = 1;
pub const CREATE: u8 = 2;
pub const SET: u8 = 3;
pub const QUERY: u8 = 4;
pub const CLOSE: u8 = 5;
pub const ENUM_KEYS: u8 = 6;
pub const ENUM_VALUES: u8 = 7;
pub const OPEN_RELATIVE: u8 = 8;
pub const CREATE_RELATIVE: u8 = 9;
pub const RENAME: u8 = 10;
pub const FLUSH: u8 = 11;
pub const QUERY_KEY: u8 = 12;
pub const DELETE_KEY: u8 = 14;
pub const DELETE_VALUE: u8 = 13;
pub const SAVE_HIVE: u8 = 15;
pub const LOAD_HIVE_ROOT: u8 = 16;
pub const QUERY_PATH: u8 = 17;
pub const SUBSCRIBE: u8 = 18;
/// `token u64` -> nothing: this new connection becomes the push-only
/// notification stream of the connection that was issued `token`
/// (`NOTIFY_TOKEN`). The service writes `token` back first, then the 8-byte
/// little-endian id of each of that connection's subscriptions as it fires;
/// a fired subscription is gone. The peer sends nothing more.
pub const NOTIFY_ATTACH: u8 = 30;
pub const UNSUBSCRIBE: u8 = 20;
pub const LOAD_HIVE_RELATIVE: u8 = 21;
/// `key u64, info u32` -> `RESPONSE_BYTES` self-relative descriptor.
pub const QUERY_SECURITY: u8 = 22;
/// `key u64, info u32, descriptor bytes` -> `RESPONSE_SUCCESS`.
pub const SET_SECURITY: u8 = 23;
/// `root u8, name` -> `RESPONSE_SUCCESS`: unload the hive loaded there.
pub const UNLOAD_ROOT: u8 = 24;
/// `key u64, name` -> `RESPONSE_SUCCESS`.
pub const UNLOAD_RELATIVE: u8 = 25;
/// `key u64, time u64` -> `RESPONSE_SUCCESS`: set the last-write time.
pub const SET_WRITE_TIME: u8 = 26;
/// `key u64, hive bytes` -> `RESPONSE_SUCCESS`: replace the key's contents.
pub const RESTORE: u8 = 27;
/// `subject bytes, request bytes` -> the request's reply: run the enclosed
/// request with the subject (`ntsec::Subject::encode`), which the
/// connection's own identity must be able to assert; otherwise
/// `ERROR_ACCESS_DENIED`.
pub const AS_SUBJECT: u8 = 28;
/// -> `RESPONSE_TOKEN`: a fresh token that pairs one notification stream
/// (`NOTIFY_ATTACH`) with this connection.
pub const NOTIFY_TOKEN: u8 = 29;

// Frame layouts that carry access (`31ac§3`): OPEN `root u8, name, access
// u32, options u32`; OPEN_RELATIVE `key u64, name, access u32, options u32`;
// CREATE `root u8, name, options u32, access u32, descriptor bytes, class`;
// CREATE_RELATIVE `key u64, name, options u32, access u32, descriptor bytes,
// class`. An empty descriptor is none, an empty class no class text.
// `REG_OPTION_OPEN_LINK` in an open's or a create's options opens a link
// key itself. RESPONSE_HANDLE is `handle u64, granted u32`; RESPONSE_CREATED
// `handle u64, created u8, granted u32`; RESPONSE_REPARSE `target, rest`.

pub const RESPONSE_SUCCESS: u8 = 0;
pub const RESPONSE_HANDLE: u8 = 1;
pub const RESPONSE_VALUE: u8 = 2;
pub const RESPONSE_FAILURE: u8 = 3;
pub const RESPONSE_KEYS: u8 = 4;
pub const RESPONSE_VALUES: u8 = 5;
pub const RESPONSE_KEY_INFO: u8 = 6;
pub const RESPONSE_BYTES: u8 = 7;
pub const RESPONSE_TEXT: u8 = 8;
pub const RESPONSE_SUBSCRIPTION: u8 = 9;
/// `token u64` answering `NOTIFY_TOKEN`.
pub const RESPONSE_TOKEN: u8 = 10;
/// A create reply: the handle, whether the key was created (1) or opened
/// (0), and the rights granted.
pub const RESPONSE_CREATED: u8 = 11;
/// The name crossed a symbolic-link key: `target` (the link's absolute
/// object path) and `rest` (the elements after the link, possibly empty)
/// name the key to look up instead.
pub const RESPONSE_REPARSE: u8 = 12;

pub const ERROR_INVALID_PATH: u8 = 1;
pub const ERROR_MISSING_KEY: u8 = 2;
pub const ERROR_MISSING_VALUE: u8 = 3;
pub const ERROR_INVALID_FILE: u8 = 4;
pub const ERROR_IO: u8 = 5;
pub const ERROR_DELETED: u8 = 6;
/// The key's descriptor or the handle's grant refuses the access (`31ac§3`).
pub const ERROR_ACCESS_DENIED: u8 = 7;
/// A non-volatile key cannot be created below a volatile one.
pub const ERROR_CHILD_MUST_BE_VOLATILE: u8 = 8;
/// Hive save or load without the backup or restore privilege.
pub const ERROR_PRIVILEGE_NOT_HELD: u8 = 9;
/// A descriptor that does not decode, or lacks a part the operation needs.
pub const ERROR_INVALID_SECURITY: u8 = 10;
/// An owner the caller may not assign.
pub const ERROR_INVALID_OWNER: u8 = 11;
/// A rename onto an existing sibling, or an unload of a key still open.
pub const ERROR_CANNOT_DELETE: u8 = 12;
/// A link create of a name that exists.
pub const ERROR_NAME_COLLISION: u8 = 13;

/// `REG_OPTION_VOLATILE`: the key is never written to the hive file.
pub const REG_OPTION_VOLATILE: u32 = 0x1;
/// `REG_OPTION_CREATE_LINK`: create a symbolic-link key.
pub const REG_OPTION_CREATE_LINK: u32 = 0x2;
/// `REG_OPTION_OPEN_LINK`: open a symbolic-link key, not its target.
pub const REG_OPTION_OPEN_LINK: u32 = 0x8;
/// Name of the one value a link key holds, of type `REG_LINK`.
pub const SYMBOLIC_LINK_VALUE: &str = "SymbolicLinkValue";
/// `REG_LINK` value type.
pub const REG_LINK: u32 = 6;

pub const MAX_FRAME: usize = 1 << 24;
/// Most link reparses one key name may cross; one more refuses the name
/// with `STATUS_INVALID_PARAMETER`.
pub const MAX_REPARSE: usize = 32;

/// Value kind of a NUL-terminated UTF-16 string.
pub const REG_SZ: u32 = 1;
/// Value kind of a string whose `%NAME%` references expand against the environment.
pub const REG_EXPAND_SZ: u32 = 2;
